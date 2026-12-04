package com.ffni.inspector.capture.net

import com.ffni.inspector.core.Attribution
import com.ffni.inspector.core.ConnectionSnapshot
import com.ffni.inspector.core.Dir
import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.Proto
import com.ffni.inspector.core.net.PacketCodec
import com.ffni.inspector.core.net.ProtocolClassifier
import com.ffni.inspector.data.EventEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Relays a single UDP flow (other than DNS) between the TUN interface and a
 * protected DatagramSocket bound to the underlying network.
 */
class UdpRelay(
    private val host: RelayHost,
    val key: FlowKey,
    private val clientIpBytes: ByteArray,
    private val clientPort: Int,
    private val serverIpBytes: ByteArray,
    private val serverIp: String,
    private val serverPort: Int,
    private val protectSocket: (DatagramSocket) -> Boolean,
    private val scope: CoroutineScope
) {

    private val socket = DatagramSocket()
    private val closed = AtomicBoolean(false)
    private val protoLabel = ProtocolClassifier
        .classify(PacketCodec.PROTOCOL_UDP, serverPort, clientPort)
        .first

    @Volatile private var lastSeenAt = System.currentTimeMillis()
    private val startedAt = System.currentTimeMillis()
    private var uploadedBytes = 0L
    private var downloadedBytes = 0L
    private var packetsOut = 0L
    private var packetsIn = 0L

    init {
        socket.soTimeout = UDP_IDLE_TIMEOUT_MS
        val protected = runCatching { protectSocket(socket) }.getOrDefault(false)
        if (!protected) {
            closed.set(true)
            runCatching { socket.close() }
        } else {
            emitOpen()
            scope.launch(Dispatchers.IO) { receiveLoop() }
        }
    }

    fun send(payload: ByteArray) {
        if (closed.get()) return
        lastSeenAt = System.currentTimeMillis()
        try {
            val packet = DatagramPacket(
                payload,
                payload.size,
                InetAddress.getByAddress(serverIpBytes),
                serverPort
            )
            socket.send(packet)
            uploadedBytes += payload.size
            packetsOut += 1
        } catch (_: Throwable) {
            close("upstream UDP send failed")
        }
    }

    private fun receiveLoop() {
        val buffer = ByteArray(65535)
        try {
            while (!closed.get() && scope.isActive) {
                val datagram = DatagramPacket(buffer, buffer.size)
                socket.receive(datagram)
                val data = datagram.data.copyOfRange(
                    datagram.offset,
                    datagram.offset + datagram.length
                )
                lastSeenAt = System.currentTimeMillis()
                downloadedBytes += data.size
                packetsIn += 1
                host.addDownloaded(data.size)
                host.countPacket(protoLabel, outgoing = false)

                val packet = PacketCodec.buildUdpIpv4(
                    sourceIp = serverIpBytes,
                    destinationIp = clientIpBytes,
                    sourcePort = serverPort,
                    destinationPort = clientPort,
                    payload = data,
                    identification = host.nextIpId()
                )
                host.enqueuePacket(packet)
                recordIncoming(packet, data.size)
            }
        } catch (_: SocketTimeoutException) {
            close("idle timeout")
        } catch (_: Throwable) {
            close("upstream UDP socket closed")
        }
    }

    private fun recordIncoming(packet: ByteArray, payloadSize: Int) {
        if (!host.isRecording() || !host.recordPacketEvents) return
        host.recordEvent(
            EventEntity(
                sessionId = host.sessionId,
                timestamp = System.currentTimeMillis(),
                kind = Kind.PACKET,
                protocol = protoLabel,
                direction = Dir.IN,
                localIp = host.localIp,
                localPort = clientPort,
                remoteIp = serverIp,
                remotePort = serverPort,
                sizeBytes = packet.size,
                connectionId = key.connectionId,
                hostname = host.dnsCache.hostnameFor(serverIp),
                state = null,
                attribution = if (protoLabel == Proto.UDP) {
                    Attribution.VERIFIED
                } else {
                    Attribution.INFERRED
                },
                appPackage = host.attributionPackages,
                detail = "UDP payload=$payloadSize B",
                headerHex = PacketCodec.headerPrefix(packet, minOf(packet.size, 20 + 8)),
                packetHex = if (host.storePacketBytes) PacketCodec.packetPrefix(packet) else null
            )
        )
    }

    private fun emitOpen() {
        host.connectionOpened()
        host.recordEvent(
            EventEntity(
                sessionId = host.sessionId,
                timestamp = System.currentTimeMillis(),
                kind = Kind.CONNECTION_OPEN,
                protocol = protoLabel,
                direction = Dir.NONE,
                localIp = host.localIp,
                localPort = clientPort,
                remoteIp = serverIp,
                remotePort = serverPort,
                sizeBytes = 0,
                connectionId = key.connectionId,
                hostname = host.dnsCache.hostnameFor(serverIp),
                state = "OPEN",
                attribution = Attribution.VERIFIED,
                appPackage = host.attributionPackages,
                detail = "UDP flow observed (connectionless)"
            )
        )
    }

    fun snapshot(): ConnectionSnapshot = ConnectionSnapshot(
        id = key.connectionId,
        protocol = protoLabel,
        localPort = clientPort,
        remoteIp = serverIp,
        remotePort = serverPort,
        hostname = host.dnsCache.hostnameFor(serverIp),
        state = if (closed.get()) "CLOSED" else "OPEN",
        uploadBytes = uploadedBytes,
        downloadBytes = downloadedBytes,
        packetsOut = packetsOut,
        packetsIn = packetsIn,
        startedAt = startedAt,
        lastSeenAt = lastSeenAt,
        attribution = Attribution.VERIFIED
    )

    fun watchdog(now: Long) {
        if (closed.get()) return
        if (now - lastSeenAt > UDP_FLOW_LIFETIME_MS) {
            close("idle timeout")
        }
    }

    fun close(reason: String) {
        if (!closed.compareAndSet(false, true)) return
        runCatching { socket.close() }
        host.flowClosed(key)
        host.connectionClosed()
        host.recordEvent(
            EventEntity(
                sessionId = host.sessionId,
                timestamp = System.currentTimeMillis(),
                kind = Kind.CONNECTION_CLOSE,
                protocol = protoLabel,
                direction = Dir.NONE,
                localIp = host.localIp,
                localPort = clientPort,
                remoteIp = serverIp,
                remotePort = serverPort,
                sizeBytes = 0,
                connectionId = key.connectionId,
                hostname = host.dnsCache.hostnameFor(serverIp),
                state = "CLOSED",
                attribution = Attribution.VERIFIED,
                appPackage = host.attributionPackages,
                detail = "closed: $reason | up=$uploadedBytes B down=$downloadedBytes B"
            )
        )
    }

    companion object {
        private const val UDP_IDLE_TIMEOUT_MS = 120_000
        private const val UDP_FLOW_LIFETIME_MS = 300_000L
    }
}
