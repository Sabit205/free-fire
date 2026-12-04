package com.ffni.inspector.core.net

import java.util.Locale

/**
 * IPv4 / TCP / UDP parsing and construction for the TUN path.
 *
 * The engine only synthesises IPv4 packets. IPv6 is deliberately not routed
 * into the tunnel (see docs/LIMITATIONS.md), so it never appears here.
 */
object PacketCodec {

    const val PROTOCOL_ICMP = 1
    const val PROTOCOL_TCP = 6
    const val PROTOCOL_UDP = 17

    // TCP flags
    const val FIN = 0x01
    const val SYN = 0x02
    const val RST = 0x04
    const val PSH = 0x08
    const val ACK = 0x10
    const val URG = 0x20

    const val DEFAULT_MSS = 1400

    data class Ipv4Packet(
        val sourceIp: String,
        val destinationIp: String,
        val sourceBytes: ByteArray,
        val destinationBytes: ByteArray,
        val protocol: Int,
        val totalLength: Int,
        val headerLength: Int,
        val payloadOffset: Int,
        val payloadLength: Int,
        val identification: Int,
        val moreFragments: Boolean,
        val fragmentOffset: Int,
        val ttl: Int,
        val headerBytes: ByteArray
    ) {
        val isFragmented: Boolean get() = moreFragments || fragmentOffset > 0
    }

    data class TcpSegment(
        val sourcePort: Int,
        val destinationPort: Int,
        val sequence: Long,
        val acknowledgement: Long,
        val flags: Int,
        val window: Int,
        val headerLength: Int,
        val payloadOffset: Int,
        val payloadLength: Int,
        val mss: Int?
    ) {
        fun has(flag: Int): Boolean = (flags and flag) != 0
    }

    data class UdpDatagram(
        val sourcePort: Int,
        val destinationPort: Int,
        val length: Int,
        val payloadOffset: Int,
        val payloadLength: Int
    )

    fun parseIpv4(data: ByteArray, length: Int = data.size): Ipv4Packet? {
        if (length < 20) return null
        val version = (data[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null
        val headerLength = (data[0].toInt() and 0x0F) * 4
        if (headerLength < 20 || headerLength > length) return null
        val totalLength = readU16(data, 2)
        if (totalLength < headerLength || totalLength > length) return null
        val protocol = data[9].toInt() and 0xFF
        val flagsAndFragment = readU16(data, 6)
        val moreFragments = (flagsAndFragment and 0x2000) != 0
        val fragmentOffset = flagsAndFragment and 0x1FFF
        val source = data.copyOfRange(12, 16)
        val destination = data.copyOfRange(16, 20)
        return Ipv4Packet(
            sourceIp = ipv4ToString(source),
            destinationIp = ipv4ToString(destination),
            sourceBytes = source,
            destinationBytes = destination,
            protocol = protocol,
            totalLength = totalLength,
            headerLength = headerLength,
            payloadOffset = headerLength,
            payloadLength = totalLength - headerLength,
            identification = readU16(data, 4),
            moreFragments = moreFragments,
            fragmentOffset = fragmentOffset,
            ttl = data[8].toInt() and 0xFF,
            headerBytes = data.copyOfRange(0, headerLength)
        )
    }

    fun parseTcp(data: ByteArray, offset: Int, limit: Int): TcpSegment? {
        if (limit - offset < 20) return null
        val sourcePort = readU16(data, offset)
        val destinationPort = readU16(data, offset + 2)
        val headerLength = ((data[offset + 12].toInt() ushr 4) and 0x0F) * 4
        if (headerLength < 20 || offset + headerLength > limit) return null
        val flags = data[offset + 13].toInt() and 0xFF
        val payloadOffset = offset + headerLength
        return TcpSegment(
            sourcePort = sourcePort,
            destinationPort = destinationPort,
            sequence = readU32(data, offset + 4),
            acknowledgement = readU32(data, offset + 8),
            flags = flags,
            window = readU16(data, offset + 14),
            headerLength = headerLength,
            payloadOffset = payloadOffset,
            payloadLength = limit - payloadOffset,
            mss = if ((flags and SYN) != 0) parseMss(data, offset, headerLength) else null
        )
    }

    private fun parseMss(data: ByteArray, tcpOffset: Int, tcpHeaderLength: Int): Int? {
        var index = tcpOffset + 20
        val end = tcpOffset + tcpHeaderLength
        while (index < end) {
            val kind = data[index].toInt() and 0xFF
            when {
                kind == 0 -> return null
                kind == 1 -> index++
                index + 1 >= end -> return null
                else -> {
                    val optionLength = data[index + 1].toInt() and 0xFF
                    if (optionLength < 2 || index + optionLength > end) return null
                    if (kind == 2 && optionLength == 4) {
                        return readU16(data, index + 2)
                    }
                    index += optionLength
                }
            }
        }
        return null
    }

    fun parseUdp(data: ByteArray, offset: Int, limit: Int): UdpDatagram? {
        if (limit - offset < 8) return null
        val udpLength = readU16(data, offset + 4)
        if (udpLength < 8) return null
        val available = limit - offset
        val effective = minOf(udpLength, available)
        return UdpDatagram(
            sourcePort = readU16(data, offset),
            destinationPort = readU16(data, offset + 2),
            length = udpLength,
            payloadOffset = offset + 8,
            payloadLength = effective - 8
        )
    }

    fun buildTcpIpv4(
        sourceIp: ByteArray,
        destinationIp: ByteArray,
        sourcePort: Int,
        destinationPort: Int,
        sequence: Long,
        acknowledgement: Long,
        flags: Int,
        window: Int,
        payload: ByteArray,
        identification: Int,
        mss: Int? = null
    ): ByteArray {
        val optionsLength = if (mss != null) 4 else 0
        val headerLength = 20 + optionsLength
        val segment = ByteArray(headerLength + payload.size)
        writeU16(segment, 0, sourcePort)
        writeU16(segment, 2, destinationPort)
        writeU32(segment, 4, sequence)
        writeU32(segment, 8, acknowledgement)
        segment[12] = (((headerLength / 4) shl 4) and 0xF0).toByte()
        segment[13] = flags.toByte()
        writeU16(segment, 14, window.coerceIn(0, 65535))
        // checksum (16..17) stays zero while computing
        writeU16(segment, 18, 0)
        if (mss != null) {
            segment[20] = 2
            segment[21] = 4
            writeU16(segment, 22, mss.coerceIn(536, 65535))
        }
        if (payload.isNotEmpty()) {
            payload.copyInto(segment, headerLength)
        }
        val checksum = Checksums.transportChecksum(
            source = sourceIp,
            destination = destinationIp,
            protocol = PROTOCOL_TCP,
            segment = segment,
            segmentOffset = 0,
            segmentLength = segment.size
        )
        writeU16(segment, 16, checksum)
        return buildIpv4(
            sourceIp = sourceIp,
            destinationIp = destinationIp,
            protocol = PROTOCOL_TCP,
            payload = segment,
            identification = identification
        )
    }

    fun buildUdpIpv4(
        sourceIp: ByteArray,
        destinationIp: ByteArray,
        sourcePort: Int,
        destinationPort: Int,
        payload: ByteArray,
        identification: Int
    ): ByteArray {
        val udpLength = 8 + payload.size
        val datagram = ByteArray(udpLength)
        writeU16(datagram, 0, sourcePort)
        writeU16(datagram, 2, destinationPort)
        writeU16(datagram, 4, udpLength)
        // checksum at 6..7 stays zero while computing
        payload.copyInto(datagram, 8)
        var checksum = Checksums.transportChecksum(
            source = sourceIp,
            destination = destinationIp,
            protocol = PROTOCOL_UDP,
            segment = datagram,
            segmentOffset = 0,
            segmentLength = datagram.size
        )
        if (checksum == 0) checksum = 0xFFFF
        writeU16(datagram, 6, checksum)
        return buildIpv4(
            sourceIp = sourceIp,
            destinationIp = destinationIp,
            protocol = PROTOCOL_UDP,
            payload = datagram,
            identification = identification
        )
    }

    fun buildIpv4(
        sourceIp: ByteArray,
        destinationIp: ByteArray,
        protocol: Int,
        payload: ByteArray,
        identification: Int,
        ttl: Int = 64
    ): ByteArray {
        require(sourceIp.size == 4 && destinationIp.size == 4)
        val totalLength = 20 + payload.size
        val packet = ByteArray(totalLength)
        packet[0] = 0x45 // version 4, IHL 5
        packet[1] = 0
        writeU16(packet, 2, totalLength)
        writeU16(packet, 4, identification and 0xFFFF)
        writeU16(packet, 6, 0x4000) // Don't Fragment
        packet[8] = ttl.coerceIn(1, 255).toByte()
        packet[9] = protocol.toByte()
        // checksum zero
        sourceIp.copyInto(packet, 12)
        destinationIp.copyInto(packet, 16)
        val checksum = Checksums.checksum(packet, 0, 20)
        writeU16(packet, 10, checksum)
        if (payload.isNotEmpty()) {
            payload.copyInto(packet, 20)
        }
        return packet
    }

    fun flagsToString(flags: Int): String {
        val parts = ArrayList<String>(6)
        if (flags and FIN != 0) parts += "FIN"
        if (flags and SYN != 0) parts += "SYN"
        if (flags and RST != 0) parts += "RST"
        if (flags and PSH != 0) parts += "PSH"
        if (flags and ACK != 0) parts += "ACK"
        if (flags and URG != 0) parts += "URG"
        return if (parts.isEmpty()) "-" else parts.joinToString(",")
    }

    fun ipv4ToString(bytes: ByteArray, offset: Int = 0): String =
        String.format(
            Locale.US,
            "%d.%d.%d.%d",
            bytes[offset].toInt() and 0xFF,
            bytes[offset + 1].toInt() and 0xFF,
            bytes[offset + 2].toInt() and 0xFF,
            bytes[offset + 3].toInt() and 0xFF
        )

    fun ipv4ToBytes(address: String): ByteArray? {
        val parts = address.split('.')
        if (parts.size != 4) return null
        val result = ByteArray(4)
        for (i in 0..3) {
            val value = parts[i].toIntOrNull() ?: return null
            if (value !in 0..255) return null
            result[i] = value.toByte()
        }
        return result
    }

    fun readU16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

    fun readU32(data: ByteArray, offset: Int): Long =
        ((data[offset].toLong() and 0xFFL) shl 24) or
            ((data[offset + 1].toLong() and 0xFFL) shl 16) or
            ((data[offset + 2].toLong() and 0xFFL) shl 8) or
            (data[offset + 3].toLong() and 0xFFL)

    fun writeU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = ((value ushr 8) and 0xFF).toByte()
        data[offset + 1] = (value and 0xFF).toByte()
    }

    fun writeU32(data: ByteArray, offset: Int, value: Long) {
        data[offset] = ((value ushr 24) and 0xFF).toByte()
        data[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        data[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        data[offset + 3] = (value and 0xFF).toByte()
    }

    /** Header bytes (IP + L4 header, no payload) for a captured packet. */
    fun headerPrefix(data: ByteArray, length: Int, maxBytes: Int = 128): String {
        val safeLength = minOf(length, data.size, maxBytes)
        return data.copyOfRange(0, safeLength).toHexString()
    }

    /** Raw packet prefix used by the in-app decoder. */
    fun packetPrefix(data: ByteArray, maxBytes: Int = 256): String {
        val safeLength = minOf(data.size, maxBytes)
        return data.copyOfRange(0, safeLength).toHexString()
    }

    private fun ByteArray.toHexString(): String {
        val chars = "0123456789ABCDEF"
        val sb = StringBuilder(size * 2)
        for (byte in this) {
            val value = byte.toInt() and 0xFF
            sb.append(chars[value ushr 4]).append(chars[value and 0x0F])
        }
        return sb.toString()
    }
}

/** Maps well-known ports to a classification label. */
object ProtocolClassifier {

    fun classify(ipProtocol: Int, sourcePort: Int, destinationPort: Int): Pair<String, String> {
        if (ipProtocol == PacketCodec.PROTOCOL_TCP) {
            return if (destinationPort == 443 || sourcePort == 443) {
                "TLS" to "INFERRED" // port 443 suggests TLS; SNI is confirmed separately
            } else {
                "TCP" to "VERIFIED"
            }
        }
        if (ipProtocol == PacketCodec.PROTOCOL_UDP) {
            return when {
                destinationPort == 53 || sourcePort == 53 -> "DNS" to "VERIFIED"
                destinationPort == 443 || sourcePort == 443 -> "QUIC" to "INFERRED"
                else -> "UDP" to "VERIFIED"
            }
        }
        if (ipProtocol == PacketCodec.PROTOCOL_ICMP) return "ICMP" to "VERIFIED"
        return "OTHER" to "INFERRED"
    }
}
