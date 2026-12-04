package com.ffni.inspector.capture.net

import com.ffni.inspector.core.Attribution
import com.ffni.inspector.core.Dir
import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.Proto
import com.ffni.inspector.core.net.DnsMessage
import com.ffni.inspector.core.net.PacketCodec
import com.ffni.inspector.core.net.PacketDecoder
import com.ffni.inspector.core.toHex
import com.ffni.inspector.data.EventEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/**
 * Forwards intercepted DNS queries to the phone's real resolvers and returns
 * the answer through the tunnel. Only question/answer metadata is retained.
 */
class DnsForwarder(
    private val host: RelayHost,
    private val protectSocket: (DatagramSocket) -> Boolean,
    private val upstreamResolvers: List<InetAddress>,
    private val scope: CoroutineScope
) {

    fun handle(
        rawPacket: ByteArray,
        length: Int,
        clientIpBytes: ByteArray,
        clientIp: String,
        clientPort: Int,
        serverIpBytes: ByteArray,
        serverIp: String
    ) {
        val query = DnsMessage.parseQuery(rawPacket, length)
        host.countDnsQuery()

        if (host.isRecording() && query != null) {
            host.recordEvent(
                EventEntity(
                    sessionId = host.sessionId,
                    timestamp = System.currentTimeMillis(),
                    kind = Kind.DNS,
                    protocol = Proto.DNS,
                    direction = Dir.OUT,
                    localIp = host.localIp,
                    localPort = clientPort,
                    remoteIp = serverIp,
                    remotePort = 53,
                    sizeBytes = length,
                    connectionId = "dns:$clientPort",
                    hostname = query.name,
                    state = "QUERY",
                    attribution = Attribution.VERIFIED,
                    appPackage = host.attributionPackages,
                    detail = "query ${DnsMessage.typeName(query.type)} ${query.name}",
                    packetHex = if (host.storePacketBytes) {
                        rawPacket.copyOfRange(0, minOf(length, PacketDecoder.MAX_STORED_BYTES)).toHex()
                    } else {
                        null
                    }
                )
            )
        }

        scope.launch(Dispatchers.IO) {
            val started = System.currentTimeMillis()
            val response = resolve(rawPacket, length)
            if (response == null) {
                val servfail = DnsMessage.buildServfail(rawPacket, length)
                if (servfail != null) {
                    sendResponse(servfail, clientIpBytes, clientPort, serverIpBytes)
                }
                if (host.isRecording()) {
                    host.recordEvent(
                        EventEntity(
                            sessionId = host.sessionId,
                            timestamp = started,
                            kind = Kind.NOTE,
                            protocol = Proto.DNS,
                            direction = Dir.NONE,
                            localIp = host.localIp,
                            localPort = clientPort,
                            remoteIp = serverIp,
                            remotePort = 53,
                            sizeBytes = 0,
                            connectionId = "dns:$clientPort",
                            hostname = query?.name,
                            state = "FAILED",
                            attribution = Attribution.VERIFIED,
                            appPackage = host.attributionPackages,
                            detail = "DNS upstream timeout; SERVFAIL returned to app"
                        )
                    )
                }
                return@launch
            }

            val parsed = DnsMessage.parse(response)
            val hostname = query?.name ?: parsed?.questions?.firstOrNull()
            if (parsed != null && hostname != null) {
                parsed.answers.forEach { answer ->
                    val address = answer.address ?: return@forEach
                    host.dnsCache.recordAnswer(address, hostname)
                }
            }

            host.addDownloaded(response.size)
            host.countPacket(Proto.DNS, outgoing = false)
            sendResponse(response, clientIpBytes, clientPort, serverIpBytes)

            if (host.isRecording()) {
                val answerSummary = parsed?.answers
                    ?.mapNotNull { answer ->
                        answer.address?.let { address ->
                            "${DnsMessage.typeName(answer.type)} $address TTL ${answer.ttl}"
                        }
                    }
                    ?.take(8)
                    ?.joinToString(", ")
                    .orEmpty()
                host.recordEvent(
                    EventEntity(
                        sessionId = host.sessionId,
                        timestamp = System.currentTimeMillis(),
                        kind = Kind.DNS,
                        protocol = Proto.DNS,
                        direction = Dir.IN,
                        localIp = host.localIp,
                        localPort = clientPort,
                        remoteIp = serverIp,
                        remotePort = 53,
                        sizeBytes = response.size,
                        connectionId = "dns:$clientPort",
                        hostname = hostname,
                        state = if (parsed != null && parsed.responseCode == 0) "ANSWERED" else "RCODE_${parsed?.responseCode}",
                        attribution = Attribution.VERIFIED,
                        appPackage = host.attributionPackages,
                        detail = answerSummary.ifBlank { "DNS response with no address records" },
                        packetHex = if (host.storePacketBytes) {
                            response.copyOfRange(
                                0,
                                minOf(response.size, PacketDecoder.MAX_STORED_BYTES)
                            ).toHex()
                        } else {
                            null
                        }
                    )
                )
            }
        }
    }

    private fun sendResponse(
        response: ByteArray,
        clientIpBytes: ByteArray,
        clientPort: Int,
        serverIpBytes: ByteArray
    ) {
        val packet = PacketCodec.buildUdpIpv4(
            sourceIp = serverIpBytes,
            destinationIp = clientIpBytes,
            sourcePort = 53,
            destinationPort = clientPort,
            payload = response,
            identification = host.nextIpId()
        )
        host.enqueuePacket(packet)
    }

    private fun resolve(query: ByteArray, length: Int): ByteArray? {
        if (upstreamResolvers.isEmpty()) return null
        for (resolver in upstreamResolvers) {
            val socket = DatagramSocket()
            try {
                protectSocket(socket)
                socket.soTimeout = DNS_TIMEOUT_MS
                socket.send(DatagramPacket(query, length, resolver, 53))
                val buffer = ByteArray(4096)
                val response = DatagramPacket(buffer, buffer.size)
                socket.receive(response)
                return buffer.copyOfRange(0, response.length)
            } catch (_: Throwable) {
                // Try the next resolver.
            } finally {
                runCatching { socket.close() }
            }
        }
        return null
    }

    companion object {
        private const val DNS_TIMEOUT_MS = 4_000
    }
}
