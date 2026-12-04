package com.ffni.inspector.capture

import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.ffni.inspector.core.Attribution
import com.ffni.inspector.core.CaptureSettings
import com.ffni.inspector.core.ConnectionSnapshot
import com.ffni.inspector.core.Dir
import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.Proto
import com.ffni.inspector.core.StatsSnapshot
import com.ffni.inspector.core.TunnelConfig
import com.ffni.inspector.core.net.DnsCache
import com.ffni.inspector.core.net.PacketCodec
import com.ffni.inspector.core.net.ProtocolClassifier
import com.ffni.inspector.capture.net.DnsForwarder
import com.ffni.inspector.capture.net.FlowKey
import com.ffni.inspector.capture.net.RelayHost
import com.ffni.inspector.capture.net.TcpRelay
import com.ffni.inspector.capture.net.UdpRelay
import com.ffni.inspector.data.EventEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

interface EngineSink {
    fun isRecording(): Boolean
    fun onEvent(event: EventEntity)
    fun onStatsUpdated(stats: StatsSnapshot)
    fun onConnectionsUpdated(connections: List<ConnectionSnapshot>)
}

/**
 * Reads IP packets from the TUN interface, classifies metadata, terminates
 * TCP/UDP in userspace, and re-injects responses. Runs entirely off the UI
 * thread with bounded queues.
 */
class TunnelEngine(
    private val vpn: VpnService,
    tun: ParcelFileDescriptor,
    private val sink: EngineSink,
    override val sessionId: Long,
    private val packages: List<String>,
    private val settings: CaptureSettings,
    upstreamDns: List<InetAddress>,
    private val onTerminated: (String) -> Unit
) : RelayHost {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val input = FileInputStream(tun.fileDescriptor)
    private val output = FileOutputStream(tun.fileDescriptor)
    private val sendQueue = Channel<ByteArray>(2048)
    private val running = AtomicBoolean(true)
    private val terminated = AtomicBoolean(false)

    private val tcpFlows = ConcurrentHashMap<FlowKey, TcpRelay>()
    private val udpFlows = ConcurrentHashMap<FlowKey, UdpRelay>()
    override val dnsCache: DnsCache = DnsCache()
    private val dnsForwarder = DnsForwarder(
        host = this,
        protectSocket = { socket: DatagramSocket -> vpn.protect(socket) },
        upstreamResolvers = upstreamDns,
        scope = scope
    )

    private val ipId = AtomicInteger(1)
    private val startedAt = System.currentTimeMillis()
    private val packetsOut = AtomicLong()
    private val packetsIn = AtomicLong()
    private val tcpPackets = AtomicLong()
    private val udpPackets = AtomicLong()
    private val dnsQueries = AtomicLong()
    private val tlsHandshakes = AtomicLong()
    private val uploadBytes = AtomicLong()
    private val downloadBytes = AtomicLong()
    private val connectionsTotal = AtomicLong()
    private val droppedPackets = AtomicLong()

    override val localIp: String = TunnelConfig.ADDRESS
    override val localIpBytes: ByteArray = PacketCodec.ipv4ToBytes(TunnelConfig.ADDRESS)!!
    override val attributionPackages: String = packages.joinToString(",")
    override val recordPacketEvents: Boolean = settings.recordPacketEvents
    override val storePacketBytes: Boolean = settings.storePacketBytes

    fun start() {
        scope.launch { writerLoop() }
        scope.launch { readLoop() }
        scope.launch { statsLoop() }
    }

    /** Stops capture; safe to call from any thread. */
    fun stop(reason: String) {
        if (!terminated.compareAndSet(false, true)) return
        running.set(false)
        val tcp = tcpFlows.values.toList()
        val udp = udpFlows.values.toList()
        tcp.forEach { runCatching { it.close("capture stopped") } }
        udp.forEach { runCatching { it.close("capture stopped") } }
        tcpFlows.clear()
        udpFlows.clear()
        runCatching { input.close() }
        runCatching { output.close() }
        sendQueue.close()
        scope.cancel()
        onTerminated(reason)
    }

    private suspend fun writerLoop() {
        for (packet in sendQueue) {
            if (!running.get()) return
            try {
                output.write(packet)
            } catch (_: Throwable) {
                stop("tunnel write failed")
                return
            }
        }
    }

    private fun readLoop() {
        val buffer = ByteArray(65536)
        try {
            while (running.get() && scope.isActive) {
                val read = input.read(buffer)
                if (read <= 0) {
                    if (read < 0) break
                    continue
                }
                val packet = buffer.copyOf(read)
                try {
                    handlePacket(packet)
                } catch (_: Throwable) {
                    // A malformed packet must never take the tunnel down.
                }
            }
        } catch (_: Throwable) {
            // TUN closed.
        } finally {
            stop("tunnel closed")
        }
    }

    private fun handlePacket(packet: ByteArray) {
        val ip = PacketCodec.parseIpv4(packet) ?: return
        if (ip.isFragmented) {
            droppedPackets.incrementAndGet()
            return
        }
        when (ip.protocol) {
            PacketCodec.PROTOCOL_TCP -> handleTcp(packet, ip)
            PacketCodec.PROTOCOL_UDP -> handleUdp(packet, ip)
            PacketCodec.PROTOCOL_ICMP -> {
                countPacket(Proto.OTHER, true)
                addUploaded(ip.payloadLength)
            }

            else -> countPacket(Proto.OTHER, true)
        }
    }

    private fun handleTcp(packet: ByteArray, ip: PacketCodec.Ipv4Packet) {
        val tcp = PacketCodec.parseTcp(packet, ip.payloadOffset, ip.payloadOffset + ip.payloadLength)
            ?: return

        val classification = ProtocolClassifier.classify(
            ip.protocol,
            tcp.sourcePort,
            tcp.destinationPort
        )
        countPacket(classification.first, outgoing = true)
        addUploaded(tcp.payloadLength)

        val payload = if (tcp.payloadLength > 0) {
            packet.copyOfRange(tcp.payloadOffset, tcp.payloadOffset + tcp.payloadLength)
        } else {
            ByteArray(0)
        }
        val pureAck = payload.isEmpty() && tcp.flags == PacketCodec.ACK
        if (settings.recordPacketEvents && !pureAck) {
            recordPacket(
                packet = packet,
                ip = ip,
                protocol = classification.first,
                direction = Dir.OUT,
                localPort = tcp.sourcePort,
                remotePort = tcp.destinationPort,
                connectionId = "tcp:${tcp.sourcePort}-${ip.destinationIp}:${tcp.destinationPort}",
                detail = buildString {
                    append("TCP ").append(PacketCodec.flagsToString(tcp.flags))
                    append(" payload=").append(tcp.payloadLength).append(" B")
                    if (classification.second != Attribution.VERIFIED) {
                        append(" (").append(classification.first).append(" inferred from port)")
                    }
                },
                attribution = classification.second,
                headerLength = ip.headerLength + tcp.headerLength
            )
        }

        val key = FlowKey(Proto.TCP, tcp.sourcePort, ip.destinationIp, tcp.destinationPort)
        val existing = tcpFlows[key]
        if (existing != null) {
            existing.onPacket(tcp, payload)
            return
        }

        if (tcp.has(PacketCodec.SYN) && !tcp.has(PacketCodec.ACK)) {
            val relay = TcpRelay(
                host = this,
                key = key,
                clientIpBytes = ip.sourceBytes,
                clientPort = tcp.sourcePort,
                serverIpBytes = ip.destinationBytes,
                serverIp = ip.destinationIp,
                serverPort = tcp.destinationPort,
                initialClientSequence = tcp.sequence,
                clientMss = tcp.mss ?: PacketCodec.DEFAULT_MSS,
                protectSocket = { socket: Socket -> vpn.protect(socket) },
                scope = scope
            )
            val previous = tcpFlows.putIfAbsent(key, relay)
            if (previous != null) {
                previous.onPacket(tcp, payload)
            }
        } else {
            // No flow for this segment: tell the app the connection is gone.
            val acknowledgement = tcp.sequence + tcp.payloadLength +
                (if (tcp.has(PacketCodec.SYN)) 1L else 0L) +
                (if (tcp.has(PacketCodec.FIN)) 1L else 0L)
            val reset = PacketCodec.buildTcpIpv4(
                sourceIp = ip.destinationBytes,
                destinationIp = ip.sourceBytes,
                sourcePort = tcp.destinationPort,
                destinationPort = tcp.sourcePort,
                sequence = tcp.acknowledgement,
                acknowledgement = acknowledgement,
                flags = PacketCodec.RST or PacketCodec.ACK,
                window = 0,
                payload = ByteArray(0),
                identification = nextIpId()
            )
            enqueuePacket(reset)
        }
    }

    private fun handleUdp(packet: ByteArray, ip: PacketCodec.Ipv4Packet) {
        val udp = PacketCodec.parseUdp(
            packet,
            ip.payloadOffset,
            ip.payloadOffset + ip.payloadLength
        ) ?: return

        val isDns = udp.destinationPort == 53
        val classification = ProtocolClassifier.classify(
            ip.protocol,
            udp.sourcePort,
            udp.destinationPort
        )
        countPacket(classification.first, outgoing = true)
        addUploaded(udp.payloadLength)

        if (isDns) {
            recordPacket(
                packet = packet,
                ip = ip,
                protocol = Proto.DNS,
                direction = Dir.OUT,
                localPort = udp.sourcePort,
                remotePort = udp.destinationPort,
                connectionId = "dns:${udp.sourcePort}",
                detail = "DNS over UDP, payload=${udp.payloadLength} B",
                attribution = Attribution.VERIFIED,
                headerLength = ip.headerLength + 8
            )
            dnsForwarder.handle(
                rawPacket = packet.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength),
                length = udp.payloadLength,
                clientIpBytes = ip.sourceBytes,
                clientIp = ip.sourceIp,
                clientPort = udp.sourcePort,
                serverIpBytes = ip.destinationBytes,
                serverIp = ip.destinationIp
            )
            return
        }

        recordPacket(
            packet = packet,
            ip = ip,
            protocol = classification.first,
            direction = Dir.OUT,
            localPort = udp.sourcePort,
            remotePort = udp.destinationPort,
            connectionId = "udp:${udp.sourcePort}-${ip.destinationIp}:${udp.destinationPort}",
            detail = buildString {
                append("UDP payload=").append(udp.payloadLength).append(" B")
                if (classification.second != Attribution.VERIFIED) {
                    append(" (").append(classification.first).append(" inferred from port)")
                }
            },
            attribution = classification.second,
            headerLength = ip.headerLength + 8
        )

        val key = FlowKey(Proto.UDP, udp.sourcePort, ip.destinationIp, udp.destinationPort)
        val relay = udpFlows[key] ?: run {
            val created = UdpRelay(
                host = this,
                key = key,
                clientIpBytes = ip.sourceBytes,
                clientPort = udp.sourcePort,
                serverIpBytes = ip.destinationBytes,
                serverIp = ip.destinationIp,
                serverPort = udp.destinationPort,
                protectSocket = { socket: DatagramSocket -> vpn.protect(socket) },
                scope = scope
            )
            val previous = udpFlows.putIfAbsent(key, created)
            if (previous != null) {
                created.close("duplicate flow")
                previous
            } else {
                created
            }
        }
        if (udp.payloadLength > 0) {
            relay.send(packet.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength))
        }
    }

    private fun recordPacket(
        packet: ByteArray,
        ip: PacketCodec.Ipv4Packet,
        protocol: String,
        direction: String,
        localPort: Int,
        remotePort: Int,
        connectionId: String,
        detail: String,
        attribution: String,
        headerLength: Int
    ) {
        if (!settings.recordPacketEvents || !sink.isRecording()) return
        sink.onEvent(
            EventEntity(
                sessionId = sessionId,
                timestamp = System.currentTimeMillis(),
                kind = Kind.PACKET,
                protocol = protocol,
                direction = direction,
                localIp = ip.sourceIp,
                localPort = localPort,
                remoteIp = ip.destinationIp,
                remotePort = remotePort,
                sizeBytes = ip.totalLength,
                connectionId = connectionId,
                hostname = dnsCache.hostnameFor(ip.destinationIp),
                state = null,
                attribution = attribution,
                appPackage = attributionPackages,
                detail = detail,
                headerHex = PacketCodec.headerPrefix(packet, minOf(packet.size, headerLength)),
                packetHex = if (settings.storePacketBytes) {
                    PacketCodec.packetPrefix(packet)
                } else {
                    null
                }
            )
        )
    }

    private suspend fun statsLoop() {
        var previousPackets = 0L
        var lastWatchdog = System.currentTimeMillis()
        while (scope.isActive && running.get()) {
            delay(1_000)
            val now = System.currentTimeMillis()
            val out = packetsOut.get()
            val incoming = packetsIn.get()
            val total = out + incoming
            val pps = (total - previousPackets).coerceAtLeast(0L)
            previousPackets = total

            if (now - lastWatchdog >= 10_000) {
                lastWatchdog = now
                tcpFlows.values.forEach { runCatching { it.watchdog(now) } }
                udpFlows.values.forEach { runCatching { it.watchdog(now) } }
            }

            val connections = buildList {
                tcpFlows.values.forEach { add(runCatching { it.snapshot() }.getOrNull()) }
                udpFlows.values.forEach { add(runCatching { it.snapshot() }.getOrNull()) }
            }.filterNotNull().sortedByDescending { it.lastSeenAt }.take(100)

            runCatching {
                sink.onStatsUpdated(
                    StatsSnapshot(
                        uploadBytes = uploadBytes.get(),
                        downloadBytes = downloadBytes.get(),
                        outgoingPackets = out,
                        incomingPackets = incoming,
                        tcpPackets = tcpPackets.get(),
                        udpPackets = udpPackets.get(),
                        dnsQueries = dnsQueries.get(),
                        tlsHandshakes = tlsHandshakes.get(),
                        connectionsTotal = connectionsTotal.get(),
                        activeConnections = connections.size,
                        packetsPerSecond = pps,
                        startedAt = startedAt
                    )
                )
                sink.onConnectionsUpdated(connections)
            }
        }
    }

    // --- RelayHost implementation ---

    override fun enqueuePacket(packet: ByteArray) {
        if (!running.get()) return
        if (sendQueue.trySend(packet).isFailure) {
            droppedPackets.incrementAndGet()
        }
    }

    override fun recordEvent(event: EventEntity) {
        if (sink.isRecording()) {
            sink.onEvent(event)
        }
    }

    override fun isRecording(): Boolean = sink.isRecording()

    override fun addUploaded(bytes: Int) {
        if (bytes > 0) uploadBytes.addAndGet(bytes.toLong())
    }

    override fun addDownloaded(bytes: Int) {
        if (bytes > 0) downloadBytes.addAndGet(bytes.toLong())
    }

    override fun countPacket(protocol: String, outgoing: Boolean) {
        if (outgoing) packetsOut.incrementAndGet() else packetsIn.incrementAndGet()
        when (protocol) {
            Proto.TCP, Proto.TLS -> tcpPackets.incrementAndGet()
            Proto.UDP, Proto.QUIC, Proto.DNS -> udpPackets.incrementAndGet()
        }
    }

    override fun countDnsQuery() {
        dnsQueries.incrementAndGet()
    }

    override fun countTlsHandshake() {
        tlsHandshakes.incrementAndGet()
    }

    override fun connectionOpened() {
        connectionsTotal.incrementAndGet()
    }

    override fun connectionClosed() = Unit

    override fun flowClosed(key: FlowKey) {
        tcpFlows.remove(key)
        udpFlows.remove(key)
    }

    override fun nextIpId(): Int {
        val value = ipId.getAndIncrement() and 0xFFFF
        return value
    }

    fun droppedPacketCount(): Long = droppedPackets.get()
}
