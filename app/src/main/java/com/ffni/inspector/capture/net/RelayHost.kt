package com.ffni.inspector.capture.net

import com.ffni.inspector.core.net.DnsCache
import com.ffni.inspector.data.EventEntity

/** Stable five-tuple key for a captured flow. */
data class FlowKey(
    val protocol: String,
    val clientPort: Int,
    val serverIp: String,
    val serverPort: Int
) {
    val connectionId: String
        get() = "${protocol.lowercase()}:$clientPort-$serverIp:$serverPort"
}

/**
 * Services the relay classes need from the tunnel engine.
 */
interface RelayHost {
    val sessionId: Long
    val localIp: String
    val localIpBytes: ByteArray
    val attributionPackages: String
    val dnsCache: DnsCache
    val recordPacketEvents: Boolean
    val storePacketBytes: Boolean

    fun enqueuePacket(packet: ByteArray)
    fun recordEvent(event: EventEntity)
    fun isRecording(): Boolean

    fun addUploaded(bytes: Int)
    fun addDownloaded(bytes: Int)
    fun countPacket(protocol: String, outgoing: Boolean)
    fun countDnsQuery()
    fun countTlsHandshake()
    fun connectionOpened()
    fun connectionClosed()

    fun flowClosed(key: FlowKey)
    fun nextIpId(): Int
}
