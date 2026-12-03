package com.ffni.inspector.core.net

import java.net.InetAddress

/**
 * Minimal DNS wire-format reader. Used to correlate observed IPs with the
 * hostnames the game looked up. We never inspect or store payloads beyond the
 * DNS question/answer metadata.
 */
object DnsMessage {

    data class Query(
        val id: Int,
        val name: String,
        val type: Int,
        val questionEndOffset: Int,
        val raw: ByteArray
    )

    data class Answer(
        val name: String,
        val type: Int,
        val ttl: Long,
        val address: String?
    )

    data class Parsed(
        val id: Int,
        val isResponse: Boolean,
        val responseCode: Int,
        val questions: List<String>,
        val answers: List<Answer>
    )

    fun parseQuery(packet: ByteArray, length: Int = packet.size): Query? {
        if (length < 12) return null
        val qdCount = PacketCodec.readU16(packet, 4)
        if (qdCount < 1) return null
        val (name, next) = readName(packet, 12, length) ?: return null
        if (name.isEmpty() || next + 4 > length) return null
        val type = PacketCodec.readU16(packet, next)
        return Query(
            id = PacketCodec.readU16(packet, 0),
            name = name,
            type = type,
            questionEndOffset = next + 4,
            raw = packet.copyOfRange(0, minOf(length, 512))
        )
    }

    fun parse(packet: ByteArray, length: Int = packet.size): Parsed? {
        if (length < 12) return null
        val flags = PacketCodec.readU16(packet, 2)
        val qdCount = PacketCodec.readU16(packet, 4)
        val anCount = PacketCodec.readU16(packet, 6)
        var offset = 12
        val questions = ArrayList<String>(qdCount)
        repeat(qdCount) {
            val (name, next) = readName(packet, offset, length) ?: return null
            questions += name
            offset = next + 4
            if (offset > length) return null
        }
        val answers = ArrayList<Answer>(anCount)
        repeat(anCount) {
            val (name, next) = readName(packet, offset, length) ?: return null
            offset = next
            if (offset + 10 > length) return null
            val type = PacketCodec.readU16(packet, offset)
            val cls = PacketCodec.readU16(packet, offset + 2)
            val ttl = PacketCodec.readU32(packet, offset + 4)
            val rdLength = PacketCodec.readU16(packet, offset + 8)
            offset += 10
            if (offset + rdLength > length) return null
            val address = when {
                type == 1 && cls == 1 && rdLength == 4 ->
                    PacketCodec.ipv4ToString(packet, offset)
                type == 28 && cls == 1 && rdLength == 16 ->
                    ipv6ToString(packet, offset)
                else -> null
            }
            answers += Answer(name, type, ttl, address)
            offset += rdLength
        }
        return Parsed(
            id = PacketCodec.readU16(packet, 0),
            isResponse = (flags and 0x8000) != 0,
            responseCode = flags and 0x000F,
            questions = questions,
            answers = answers
        )
    }

    /**
     * Builds a minimal SERVFAIL response for a query we could not resolve,
     * so the game receives a prompt failure instead of waiting for a timeout.
     */
    fun buildServfail(query: ByteArray, length: Int = query.size): ByteArray? {
        val parsed = parseQuery(query, length) ?: return null
        if (parsed.questionEndOffset > length) return null
        val response = query.copyOfRange(0, parsed.questionEndOffset)
        val requestFlags = PacketCodec.readU16(query, 2)
        // QR=1, preserve RD, RA=1, RCODE=2 (server failure)
        val flags = 0x8000 or (requestFlags and 0x0100) or 0x0080 or 0x0002
        PacketCodec.writeU16(response, 2, flags)
        PacketCodec.writeU16(response, 4, 1) // one question
        PacketCodec.writeU16(response, 6, 0) // no answers
        PacketCodec.writeU16(response, 8, 0)
        PacketCodec.writeU16(response, 10, 0)
        return response
    }

    fun typeName(type: Int): String = when (type) {
        1 -> "A"
        2 -> "NS"
        5 -> "CNAME"
        6 -> "SOA"
        12 -> "PTR"
        16 -> "TXT"
        28 -> "AAAA"
        33 -> "SRV"
        65 -> "HTTPS"
        else -> "TYPE$type"
    }

    private fun readName(data: ByteArray, start: Int, limit: Int): Pair<String, Int>? {
        var position = start
        var nextOffset = -1
        var jumps = 0
        val builder = StringBuilder()
        while (position < limit) {
            val labelLength = data[position].toInt() and 0xFF
            if (labelLength == 0) {
                if (nextOffset < 0) nextOffset = position + 1
                break
            }
            if ((labelLength and 0xC0) == 0xC0) {
                if (position + 1 >= limit) return null
                val pointer = ((labelLength and 0x3F) shl 8) or (data[position + 1].toInt() and 0xFF)
                if (nextOffset < 0) nextOffset = position + 2
                if (++jumps > 16) return null
                position = pointer
                continue
            }
            if ((labelLength and 0xC0) != 0) return null
            position++
            if (position + labelLength > limit) return null
            if (builder.isNotEmpty()) builder.append('.')
            for (i in 0 until labelLength) {
                builder.append((data[position + i].toInt() and 0xFF).toChar())
            }
            position += labelLength
        }
        if (nextOffset < 0) nextOffset = position + 1
        return builder.toString() to nextOffset
    }

    private fun ipv6ToString(data: ByteArray, offset: Int): String {
        val bytes = data.copyOfRange(offset, offset + 16)
        return runCatching { InetAddress.getByAddress(bytes).hostAddress }.getOrNull() ?: "?"
    }
}
