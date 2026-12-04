package com.ffni.inspector.capture.net

import com.ffni.inspector.core.Attribution
import com.ffni.inspector.core.ConnectionSnapshot
import com.ffni.inspector.core.Dir
import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.Proto
import com.ffni.inspector.core.net.PacketCodec
import com.ffni.inspector.data.EventEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.TreeMap
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.min
import kotlin.random.Random

/**
 * Userspace TCP termination for the TUN interface.
 *
 * Android does not let an app forward raw IP packets without root, so the VPN
 * has to terminate TCP itself and relay the payload to the real destination
 * through a protected socket. This implementation honours the client's receive
 * window, ACKs promptly, supports out-of-order segments, and relays FIN/RST.
 *
 * Limitations: no window scaling negotiation, no SACK, no urgent data, and no
 * retransmission timer (the app<->TUN link is local and effectively lossless;
 * WAN loss is handled by the protected upstream socket).
 */
class TcpRelay(
    private val host: RelayHost,
    val key: FlowKey,
    private val clientIpBytes: ByteArray,
    private val clientPort: Int,
    private val serverIpBytes: ByteArray,
    private val serverIp: String,
    private val serverPort: Int,
    private val initialClientSequence: Long,
    private val clientMss: Int,
    private val protectSocket: (Socket) -> Boolean,
    private val scope: CoroutineScope
) {

    private sealed interface ToServer {
        data class Chunk(val data: ByteArray) : ToServer
        data object Finish : ToServer
    }

    private val socket = Socket()
    private val toServer = Channel<ToServer>(512)
    private val closed = AtomicBoolean(false)
    private val lock = Any()
    private val pendingClientData = TreeMap<Long, ByteArray>()

    private val serverIsn = Random.nextLong() and 0xFFFFFFFFL
    private var serverNextSeq = serverIsn + 1L
    private var serverUnacked = serverIsn + 1L
    private var clientNextSeq = initialClientSequence + 1L
    private var clientWindow = 65535

    private val mss = clientMss.coerceIn(536, PacketCodec.DEFAULT_MSS)
    @Volatile private var state = "SYN_SENT"
    @Volatile private var established = false
    private var opened = false
    private var clientFin = false

    @Volatile private var lastSeenAt = System.currentTimeMillis()
    @Volatile private var hostname: String? = host.dnsCache.hostnameFor(serverIp)
    @Volatile private var tlsChecked = false
    @Volatile private var tlsReported = false
    private val clientPrefix = ByteArrayOutputStream()

    private var uploadedBytes = 0L
    private var downloadedBytes = 0L
    private var packetsOut = 0L
    private var packetsIn = 0L
    private var retransmissions = 0L
    private var lastRetransmitNoteAt = 0L

    private val startedAt = System.currentTimeMillis()

    init {
        scope.launch(Dispatchers.IO) { connectAndServe() }
    }

    fun onPacket(segment: PacketCodec.TcpSegment, payload: ByteArray) {
        if (closed.get()) return
        lastSeenAt = System.currentTimeMillis()

        if (segment.has(PacketCodec.RST)) {
            close("reset by game app")
            return
        }

        if (segment.has(PacketCodec.SYN) && !segment.has(PacketCodec.ACK)) {
            // Duplicate SYN: re-send the cached SYN-ACK if we already answered.
            if (state == "SYN_RECV" || state == "ESTABLISHED") {
                enqueue(buildSynAck())
            }
            return
        }
        if (closed.get()) return

        synchronized(lock) {
            if (segment.has(PacketCodec.ACK)) {
                val ack = unwrap(segment.acknowledgement, serverNextSeq)
                if (ack > serverUnacked) {
                    serverUnacked = min(ack, serverNextSeq)
                }
                clientWindow = segment.window
                if (state == "SYN_RECV" && ack >= serverIsn + 1L) {
                    state = "ESTABLISHED"
                    established = true
                }
            }

            if (payload.isNotEmpty()) {
                uploadedBytes += payload.size
                packetsOut += 1
                acceptClientPayload(segment, payload)
                inspectTls(payload)
            }

            if (segment.has(PacketCodec.FIN)) {
                val finSequence = unwrap(segment.sequence, clientNextSeq) + segment.payloadLength
                if (finSequence == clientNextSeq) {
                    clientNextSeq += 1L
                    clientFin = true
                    toServer.trySend(ToServer.Finish)
                    sendAck()
                }
            }
        }
    }

    private fun acceptClientPayload(segment: PacketCodec.TcpSegment, payload: ByteArray) {
        val sequence = unwrap(segment.sequence, clientNextSeq)
        when {
            sequence == clientNextSeq -> {
                if (toServer.trySend(ToServer.Chunk(payload)).isSuccess) {
                    clientNextSeq += payload.size
                    drainPending()
                    sendAck()
                }
            }

            sequence < clientNextSeq -> {
                noteRetransmission(sequence)
                val skip = (clientNextSeq - sequence).toInt()
                if (skip < payload.size) {
                    val remainder = payload.copyOfRange(skip, payload.size)
                    if (toServer.trySend(ToServer.Chunk(remainder)).isSuccess) {
                        clientNextSeq += remainder.size
                        drainPending()
                        sendAck()
                    }
                } else {
                    sendAck()
                }
            }

            else -> {
                val offset = sequence - clientNextSeq
                if (offset in 0..65535 && pendingClientData.size < 64) {
                    pendingClientData[sequence] = payload
                }
                sendAck()
            }
        }
    }

    private fun drainPending() {
        while (true) {
            val next = pendingClientData.remove(clientNextSeq) ?: return
            if (toServer.trySend(ToServer.Chunk(next)).isSuccess) {
                clientNextSeq += next.size
            } else {
                pendingClientData[clientNextSeq] = next
                return
            }
        }
    }

    private fun noteRetransmission(sequence: Long) {
        retransmissions += 1
        val now = System.currentTimeMillis()
        if (now - lastRetransmitNoteAt < 2_000) return
        lastRetransmitNoteAt = now
        if (!host.isRecording()) return
        host.recordEvent(
            EventEntity(
                sessionId = host.sessionId,
                timestamp = now,
                kind = Kind.NOTE,
                protocol = Proto.TCP,
                direction = Dir.OUT,
                localIp = host.localIp,
                localPort = clientPort,
                remoteIp = serverIp,
                remotePort = serverPort,
                sizeBytes = 0,
                connectionId = key.connectionId,
                hostname = hostname,
                state = "RETRANSMIT",
                attribution = Attribution.VERIFIED,
                appPackage = host.attributionPackages,
                detail = "TCP retransmission/overlap observed (seq=${sequence and 0xFFFFFFFFL})"
            )
        )
    }

    private suspend fun connectAndServe() {
        try {
            protectSocket(socket)
            socket.tcpNoDelay = true
            socket.keepAlive = true
            socket.connect(
                InetSocketAddress(InetAddress.getByAddress(serverIpBytes), serverPort),
                CONNECT_TIMEOUT_MS
            )
        } catch (t: Throwable) {
            failConnect(t.message ?: t.javaClass.simpleName)
            return
        }
        if (closed.get()) return

        synchronized(lock) {
            state = "SYN_RECV"
        }
        emitOpen()
        enqueue(buildSynAck())

        val established = waitForHandshake()
        if (!established) {
            close("TCP handshake timeout", sendReset = true)
            return
        }
        if (closed.get()) return
        startWriter()
        readFromServer()
    }

    private suspend fun waitForHandshake(): Boolean {
        var waited = 0
        while (!established && !closed.get() && waited < HANDSHAKE_TIMEOUT_MS) {
            delay(10)
            waited += 10
        }
        return established && !closed.get()
    }

    private fun startWriter() {
        scope.launch(Dispatchers.IO) {
            val output: OutputStream = try {
                socket.getOutputStream()
            } catch (t: Throwable) {
                close("upstream stream unavailable")
                return@launch
            }
            try {
                for (message in toServer) {
                    when (message) {
                        is ToServer.Chunk -> {
                            output.write(message.data)
                            output.flush()
                        }

                        ToServer.Finish -> {
                            runCatching { output.flush() }
                            runCatching { socket.shutdownOutput() }
                        }
                    }
                }
            } catch (_: Throwable) {
                // Socket closed or upstream reset; the read loop closes the flow.
            }
        }
    }

    private suspend fun readFromServer() {
        val input = try {
            socket.getInputStream()
        } catch (t: Throwable) {
            close("upstream stream unavailable")
            return
        }
        val buffer = ByteArray(16384)
        try {
            while (!closed.get() && scope.isActive) {
                val read = input.read(buffer)
                if (read < 0) {
                    sendFinAndClose()
                    return
                }
                if (read > 0) {
                    lastSeenAt = System.currentTimeMillis()
                    val data = buffer.copyOf(read)
                    host.addDownloaded(read)
                    host.countPacket(Proto.TCP, outgoing = false)
                    downloadedBytes += read
                    packetsIn += 1
                    sendToClient(data)
                }
            }
        } catch (_: Throwable) {
            close("upstream connection ended")
        }
    }

    private suspend fun sendToClient(data: ByteArray) {
        var offset = 0
        while (offset < data.size && !closed.get()) {
            val chunkSize = min(mss, data.size - offset)
            var waited = 0
            while (!closed.get() && outstanding() >= clientWindow.coerceAtLeast(1)) {
                delay(5)
                waited += 5
                if (waited >= WINDOW_WAIT_MS) {
                    close("zero receive window from app", sendReset = true)
                    return
                }
            }
            if (closed.get()) return

            val chunk = if (chunkSize == data.size && offset == 0) {
                data
            } else {
                data.copyOfRange(offset, offset + chunkSize)
            }
            val packet = PacketCodec.buildTcpIpv4(
                sourceIp = serverIpBytes,
                destinationIp = clientIpBytes,
                sourcePort = serverPort,
                destinationPort = clientPort,
                sequence = serverNextSeq,
                acknowledgement = clientNextSeq,
                flags = PacketCodec.ACK or PacketCodec.PSH,
                window = ADVERTISED_WINDOW,
                payload = chunk,
                identification = host.nextIpId()
            )
            serverNextSeq += chunk.size
            packetsOut += 1
            enqueue(packet)
            recordIncoming(packet, chunk.size, "PSH,ACK")
            offset += chunkSize
        }
    }

    private fun outstanding(): Long = serverNextSeq - serverUnacked

    private fun sendAck() {
        val packet = PacketCodec.buildTcpIpv4(
            sourceIp = serverIpBytes,
            destinationIp = clientIpBytes,
            sourcePort = serverPort,
            destinationPort = clientPort,
            sequence = serverNextSeq,
            acknowledgement = clientNextSeq,
            flags = PacketCodec.ACK,
            window = ADVERTISED_WINDOW,
            payload = ByteArray(0),
            identification = host.nextIpId()
        )
        enqueue(packet)
    }

    private fun buildSynAck(): ByteArray = PacketCodec.buildTcpIpv4(
        sourceIp = serverIpBytes,
        destinationIp = clientIpBytes,
        sourcePort = serverPort,
        destinationPort = clientPort,
        sequence = serverIsn,
        acknowledgement = clientNextSeq,
        flags = PacketCodec.SYN or PacketCodec.ACK,
        window = ADVERTISED_WINDOW,
        payload = ByteArray(0),
        identification = host.nextIpId(),
        mss = PacketCodec.DEFAULT_MSS
    )

    private fun sendFinAndClose() {
        if (closed.get()) return
        val packet = PacketCodec.buildTcpIpv4(
            sourceIp = serverIpBytes,
            destinationIp = clientIpBytes,
            sourcePort = serverPort,
            destinationPort = clientPort,
            sequence = serverNextSeq,
            acknowledgement = clientNextSeq,
            flags = PacketCodec.FIN or PacketCodec.ACK,
            window = ADVERTISED_WINDOW,
            payload = ByteArray(0),
            identification = host.nextIpId()
        )
        serverNextSeq += 1L
        packetsOut += 1
        enqueue(packet)
        recordIncoming(packet, 0, "FIN,ACK")
        close(if (clientFin) "connection closed" else "remote FIN")
    }

    private fun failConnect(message: String) {
        if (!closed.compareAndSet(false, true)) return
        state = "FAILED"
        val reset = PacketCodec.buildTcpIpv4(
            sourceIp = serverIpBytes,
            destinationIp = clientIpBytes,
            sourcePort = serverPort,
            destinationPort = clientPort,
            sequence = serverNextSeq,
            acknowledgement = clientNextSeq,
            flags = PacketCodec.RST or PacketCodec.ACK,
            window = 0,
            payload = ByteArray(0),
            identification = host.nextIpId()
        )
        enqueue(reset)
        host.flowClosed(key)
        host.connectionOpened()
        host.connectionClosed()
        host.recordEvent(
            EventEntity(
                sessionId = host.sessionId,
                timestamp = System.currentTimeMillis(),
                kind = Kind.CONNECTION_CLOSE,
                protocol = Proto.TCP,
                direction = Dir.NONE,
                localIp = host.localIp,
                localPort = clientPort,
                remoteIp = serverIp,
                remotePort = serverPort,
                sizeBytes = 0,
                connectionId = key.connectionId,
                hostname = hostname,
                state = "FAILED",
                attribution = Attribution.VERIFIED,
                appPackage = host.attributionPackages,
                detail = "connection failed: $message"
            )
        )
        runCatching { socket.close() }
        toServer.close()
    }

    private fun emitOpen() {
        if (opened) return
        opened = true
        host.connectionOpened()
        host.recordEvent(
            EventEntity(
                sessionId = host.sessionId,
                timestamp = System.currentTimeMillis(),
                kind = Kind.CONNECTION_OPEN,
                protocol = Proto.TCP,
                direction = Dir.NONE,
                localIp = host.localIp,
                localPort = clientPort,
                remoteIp = serverIp,
                remotePort = serverPort,
                sizeBytes = 0,
                connectionId = key.connectionId,
                hostname = hostname,
                state = "ESTABLISHED",
                attribution = Attribution.VERIFIED,
                appPackage = host.attributionPackages,
                detail = "TCP handshake completed via userspace relay"
            )
        )
    }

    private fun recordIncoming(packet: ByteArray, payloadSize: Int, flags: String) {
        if (!host.isRecording() || !host.recordPacketEvents) return
        val headerLength = 20 + 20
        host.recordEvent(
            EventEntity(
                sessionId = host.sessionId,
                timestamp = System.currentTimeMillis(),
                kind = Kind.PACKET,
                protocol = Proto.TCP,
                direction = Dir.IN,
                localIp = host.localIp,
                localPort = clientPort,
                remoteIp = serverIp,
                remotePort = serverPort,
                sizeBytes = packet.size,
                connectionId = key.connectionId,
                hostname = hostname,
                state = null,
                attribution = Attribution.VERIFIED,
                appPackage = host.attributionPackages,
                detail = "TCP $flags payload=$payloadSize B",
                headerHex = PacketCodec.headerPrefix(packet, minOf(packet.size, headerLength)),
                packetHex = if (host.storePacketBytes) PacketCodec.packetPrefix(packet) else null
            )
        )
    }

    private fun inspectTls(data: ByteArray) {
        if (tlsChecked || tlsReported) return
        if (clientPrefix.size() < 4096) {
            val remaining = 4096 - clientPrefix.size()
            clientPrefix.write(data, 0, min(remaining, data.size))
        }
        val prefix = clientPrefix.toByteArray()
        if (!com.ffni.inspector.core.net.TlsClientHello.looksLikeTlsRecord(prefix)) {
            tlsChecked = true
            return
        }
        val sni = com.ffni.inspector.core.net.TlsClientHello.extractServerName(prefix)
        if (sni != null) {
            tlsReported = true
            hostname = sni
            host.countTlsHandshake()
            host.recordEvent(
                EventEntity(
                    sessionId = host.sessionId,
                    timestamp = System.currentTimeMillis(),
                    kind = Kind.TLS,
                    protocol = Proto.TLS,
                    direction = Dir.OUT,
                    localIp = host.localIp,
                    localPort = clientPort,
                    remoteIp = serverIp,
                    remotePort = serverPort,
                    sizeBytes = prefix.size,
                    connectionId = key.connectionId,
                    hostname = sni,
                    state = "CLIENT_HELLO",
                    attribution = Attribution.VERIFIED,
                    appPackage = host.attributionPackages,
                    detail = "TLS ClientHello SNI observed (${com.ffni.inspector.core.net.TlsClientHello.recordVersion(prefix)}); payload remains encrypted",
                    packetHex = if (host.storePacketBytes) PacketCodec.packetPrefix(prefix) else null
                )
            )
        } else if (prefix.size >= 4096) {
            tlsChecked = true
        }
    }

    fun watchdog(now: Long) {
        if (closed.get()) return
        if (now - lastSeenAt > IDLE_TIMEOUT_MS) {
            close("idle timeout", sendReset = true)
        }
    }

    fun snapshot(): ConnectionSnapshot = ConnectionSnapshot(
        id = key.connectionId,
        protocol = Proto.TCP,
        localPort = clientPort,
        remoteIp = serverIp,
        remotePort = serverPort,
        hostname = hostname,
        state = if (closed.get()) "CLOSED" else state,
        uploadBytes = uploadedBytes,
        downloadBytes = downloadedBytes,
        packetsOut = packetsOut,
        packetsIn = packetsIn,
        startedAt = startedAt,
        lastSeenAt = lastSeenAt,
        attribution = Attribution.VERIFIED
    )

    private fun enqueue(packet: ByteArray) {
        host.enqueuePacket(packet)
    }

    fun close(reason: String, sendReset: Boolean = false) {
        if (!closed.compareAndSet(false, true)) return
        val now = System.currentTimeMillis()
        synchronized(lock) {
            state = "CLOSED"
        }
        if (sendReset) {
            val reset = PacketCodec.buildTcpIpv4(
                sourceIp = serverIpBytes,
                destinationIp = clientIpBytes,
                sourcePort = serverPort,
                destinationPort = clientPort,
                sequence = serverNextSeq,
                acknowledgement = clientNextSeq,
                flags = PacketCodec.RST or PacketCodec.ACK,
                window = 0,
                payload = ByteArray(0),
                identification = host.nextIpId()
            )
            enqueue(reset)
        }
        runCatching { socket.close() }
        runCatching { toServer.close() }
        host.flowClosed(key)
        if (opened) {
            host.connectionClosed()
        }
        host.recordEvent(
            EventEntity(
                sessionId = host.sessionId,
                timestamp = now,
                kind = Kind.CONNECTION_CLOSE,
                protocol = Proto.TCP,
                direction = Dir.NONE,
                localIp = host.localIp,
                localPort = clientPort,
                remoteIp = serverIp,
                remotePort = serverPort,
                sizeBytes = 0,
                connectionId = key.connectionId,
                hostname = hostname,
                state = "CLOSED",
                attribution = Attribution.VERIFIED,
                appPackage = host.attributionPackages,
                detail = "closed: $reason | up=$uploadedBytes B down=$downloadedBytes B retrans=$retransmissions"
            )
        )
    }

    private fun unwrap(raw: Long, reference: Long): Long {
        var candidate = (reference ushr 32 shl 32) or (raw and 0xFFFFFFFFL)
        if (candidate - reference > 0x7FFFFFFFL) {
            candidate -= 0x100000000L
        } else if (reference - candidate > 0x7FFFFFFFL) {
            candidate += 0x100000000L
        }
        return candidate
    }

    companion object {
        private const val CONNECT_TIMEOUT_MS = 12_000
        private const val HANDSHAKE_TIMEOUT_MS = 15_000
        private const val IDLE_TIMEOUT_MS = 180_000L
        private const val WINDOW_WAIT_MS = 30_000
        private const val ADVERTISED_WINDOW = 65535
    }
}
