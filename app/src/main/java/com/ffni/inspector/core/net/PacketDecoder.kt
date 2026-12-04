package com.ffni.inspector.core.net

import com.ffni.inspector.core.toHex
import java.net.InetAddress
import java.util.Locale

data class DecodeField(val name: String, val value: String)

data class DecodeLayer(val title: String, val fields: List<DecodeField>)

data class DecodedPacket(
    val summary: String,
    val layers: List<DecodeLayer>,
    val byteCount: Int,
    val truncated: Boolean,
    val notes: List<String> = emptyList(),
    val hex: String = ""
)

/**
 * Real packet decoder for captured and manually pasted bytes.
 *
 * Decodes link, IPv4/IPv6, TCP/UDP/ICMP and the plaintext protocols that are
 * visible on the wire (DNS, TLS ClientHello, HTTP request line). It never
 * decrypts TLS/QUIC payloads; encrypted records are reported as opaque bytes.
 *
 * Every read is bounds-checked so a truncated capture prefix (the app stores
 * only the first [MAX_STORED_BYTES] of a packet) decodes without throwing.
 */
object PacketDecoder {

    const val MAX_STORED_BYTES = 256
    private const val MAX_HEX_CHARS = 128 * 1024

    private const val ETHERTYPE_IPV4 = 0x0800
    private const val ETHERTYPE_IPV6 = 0x86DD
    private const val ETHERTYPE_ARP = 0x0806

    fun decodeHex(input: String): Result<DecodedPacket> {
        val cleaned = input
            .replace("0x", "", ignoreCase = true)
            .filter { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' }
        if (cleaned.isEmpty()) {
            return Result.failure(IllegalArgumentException("Enter packet bytes as hex"))
        }
        if (cleaned.length % 2 != 0) {
            return Result.failure(IllegalArgumentException("Hex input has an odd number of digits"))
        }
        if (cleaned.length > MAX_HEX_CHARS) {
            return Result.failure(
                IllegalArgumentException("Hex input is too large (max ${MAX_HEX_CHARS / 2} bytes)")
            )
        }
        val bytes = ByteArray(cleaned.length / 2)
        for (i in bytes.indices) {
            val high = Character.digit(cleaned[i * 2], 16)
            val low = Character.digit(cleaned[i * 2 + 1], 16)
            if (high < 0 || low < 0) {
                return Result.failure(IllegalArgumentException("Invalid hex digit"))
            }
            bytes[i] = ((high shl 4) or low).toByte()
        }
        return Result.success(decode(bytes))
    }

    fun decode(bytes: ByteArray): DecodedPacket {
        if (bytes.isEmpty()) {
            return DecodedPacket("Empty input", emptyList(), 0, false, listOf("No bytes to decode"))
        }
        val layers = ArrayList<DecodeLayer>()
        val notes = ArrayList<String>()
        var offset = 0
        var summary = "Raw bytes"
        var truncated = false

        val firstNibble = (bytes[0].toInt() ushr 4) and 0x0F
        if (firstNibble != 4 && firstNibble != 6 && bytes.size >= 14) {
            val etherType = readU16(bytes, 12)
            if (etherType == ETHERTYPE_IPV4 || etherType == ETHERTYPE_IPV6 ||
                etherType == ETHERTYPE_ARP
            ) {
                layers += ethernetLayer(bytes, etherType)
                offset = 14
                if (etherType == ETHERTYPE_ARP) {
                    val arp = decodeArp(bytes, offset)
                    if (arp != null) {
                        layers += arp
                        summary = "ARP"
                    }
                }
            }
        }

        val version = if (offset < bytes.size) (bytes[offset].toInt() ushr 4) and 0x0F else -1
        when (version) {
            4 -> {
                val result = decodeIpv4(bytes, offset, layers, notes)
                if (result != null) {
                    summary = result.summary
                    truncated = truncated || result.truncated
                }
            }

            6 -> {
                val result = decodeIpv6(bytes, offset, layers, notes)
                if (result != null) {
                    summary = result.summary
                    truncated = truncated || result.truncated
                }
            }

            else -> {
                if (layers.isEmpty()) {
                    val dns = decodeDnsBytes(bytes)
                    if (dns != null) {
                        layers += dns
                        summary = dns.fields.firstOrNull { it.name == "Questions" }?.value
                            ?.let { "DNS $it" } ?: "DNS message"
                    } else if (TlsClientHello.looksLikeTlsRecord(bytes)) {
                        val tls = decodeTls(bytes)
                        if (tls != null) {
                            layers += tls
                            val sni = tls.fields.firstOrNull { it.name == "SNI" }?.value
                            summary = if (sni.isNullOrBlank()) "TLS record" else "TLS ClientHello SNI $sni"
                        }
                    }
                }
                if (layers.isEmpty()) {
                    layers += DecodeLayer(
                        "RAW BYTES",
                        listOf(
                            DecodeField("Length", "${bytes.size} B"),
                            DecodeField("First 32 bytes", bytes.copyOfRange(0, minOf(32, bytes.size)).toHex())
                        )
                    )
                    notes += "Not an IPv4/IPv6 packet, DNS message or TLS record."
                }
            }
        }

        return DecodedPacket(
            summary = summary,
            layers = layers,
            byteCount = bytes.size,
            truncated = truncated,
            notes = notes,
            hex = bytes.toHex()
        )
    }

    // --- link layer ---

    private fun ethernetLayer(bytes: ByteArray, etherType: Int): DecodeLayer {
        val destination = mac(bytes, 0)
        val source = mac(bytes, 6)
        val type = when (etherType) {
            ETHERTYPE_IPV4 -> "IPv4 (0x0800)"
            ETHERTYPE_IPV6 -> "IPv6 (0x86DD)"
            ETHERTYPE_ARP -> "ARP (0x0806)"
            else -> String.format(Locale.US, "0x%04X", etherType)
        }
        return DecodeLayer(
            "ETHERNET II",
            listOf(
                DecodeField("Destination", destination),
                DecodeField("Source", source),
                DecodeField("EtherType", type)
            )
        )
    }

    private fun decodeArp(bytes: ByteArray, offset: Int): DecodeLayer? {
        if (offset + 8 > bytes.size) return null
        val hardware = readU16(bytes, offset)
        val protocol = readU16(bytes, offset + 2)
        val operation = readU16(bytes, offset + 6)
        return DecodeLayer(
            "ARP",
            listOf(
                DecodeField("Hardware type", hardware.toString()),
                DecodeField("Protocol type", String.format(Locale.US, "0x%04X", protocol)),
                DecodeField("Operation", if (operation == 1) "REQUEST" else if (operation == 2) "REPLY" else operation.toString())
            )
        )
    }

    // --- network layer ---

    private data class NetworkResult(val summary: String, val truncated: Boolean)

    private fun decodeIpv4(
        bytes: ByteArray,
        offset: Int,
        layers: MutableList<DecodeLayer>,
        notes: MutableList<String>
    ): NetworkResult? {
        if (offset + 20 > bytes.size) {
            notes += "IPv4 header is truncated (need 20 bytes)."
            return null
        }
        val version = (bytes[offset].toInt() ushr 4) and 0x0F
        val ihl = (bytes[offset].toInt() and 0x0F) * 4
        if (version != 4 || ihl < 20 || offset + ihl > bytes.size) {
            notes += "Invalid IPv4 header length ($ihl bytes)."
            return null
        }
        val totalLength = readU16(bytes, offset + 2)
        val flagsAndFragment = readU16(bytes, offset + 6)
        val flags = flagsAndFragment ushr 13
        val fragmentOffset = flagsAndFragment and 0x1FFF
        val protocol = bytes[offset + 9].toInt() and 0xFF
        val source = ipv4(bytes, offset + 12)
        val destination = ipv4(bytes, offset + 16)
        val declaredEnd = offset + totalLength
        val truncated = totalLength > 0 && bytes.size < declaredEnd
        val end = minOf(bytes.size, if (totalLength > 0) declaredEnd else bytes.size)
        val headerChecksum = readU16(bytes, offset + 10)
        val computed = Checksums.checksum(bytes, offset, ihl)
        val flagText = buildList {
            if ((flags and 0x4) != 0) add("DF")
            if ((flags and 0x2) != 0) add("MF")
            if (flags and 0x1 != 0) add("reserved")
        }.joinToString(",").ifBlank { "none" }

        layers += DecodeLayer(
            "IPv4",
            listOf(
                DecodeField("Version", "4"),
                DecodeField("Header length", "$ihl bytes"),
                DecodeField("DSCP / ECN", "0x" + String.format(Locale.US, "%02X", bytes[offset + 1].toInt() and 0xFF)),
                DecodeField("Total length", "$totalLength bytes"),
                DecodeField("Identification", "0x" + String.format(Locale.US, "%04X", readU16(bytes, offset + 4))),
                DecodeField("Flags", flagText),
                DecodeField("Fragment offset", fragmentOffset.toString()),
                DecodeField("TTL", (bytes[offset + 8].toInt() and 0xFF).toString()),
                DecodeField("Protocol", protocolName(protocol) + " ($protocol)"),
                DecodeField(
                    "Header checksum",
                    String.format(Locale.US, "0x%04X", headerChecksum) +
                        if (computed == 0) " · valid" else " · invalid"
                ),
                DecodeField("Source", source),
                DecodeField("Destination", destination)
            )
        )
        if (truncated) {
            notes += "Stored prefix is ${bytes.size} B; the IP header declares $totalLength B."
        }

        val transportOffset = offset + ihl
        val transportLength = end - transportOffset
        var appSummary = ""
        when (protocol) {
            PacketCodec.PROTOCOL_TCP -> appSummary = decodeTcp(
                bytes, transportOffset, end, layers, notes
            )

            PacketCodec.PROTOCOL_UDP -> appSummary = decodeUdp(
                bytes, transportOffset, end, layers, notes
            )

            PacketCodec.PROTOCOL_ICMP -> decodeIcmp(bytes, transportOffset, end, layers)
            else -> if (transportLength > 0) {
                layers += DecodeLayer(
                    "PAYLOAD",
                    listOf(DecodeField("Bytes", "$transportLength B"))
                )
            }
        }
        return NetworkResult(
            summary = buildString {
                append(if (protocol == PacketCodec.PROTOCOL_TCP) "TCP " else if (protocol == PacketCodec.PROTOCOL_UDP) "UDP " else "")
                append("$source → $destination")
                append(" · ${if (totalLength > 0) totalLength else bytes.size} B")
                if (appSummary.isNotBlank()) append(" · $appSummary")
            },
            truncated = truncated
        )
    }

    private fun decodeIpv6(
        bytes: ByteArray,
        offset: Int,
        layers: MutableList<DecodeLayer>,
        notes: MutableList<String>
    ): NetworkResult? {
        if (offset + 40 > bytes.size) {
            notes += "IPv6 header is truncated (need 40 bytes)."
            return null
        }
        val payloadLength = readU16(bytes, offset + 4)
        val nextHeader = bytes[offset + 6].toInt() and 0xFF
        val hopLimit = bytes[offset + 7].toInt() and 0xFF
        val source = ipv6(bytes, offset + 8)
        val destination = ipv6(bytes, offset + 24)
        val end = minOf(bytes.size, offset + 40 + payloadLength)
        val truncated = bytes.size < offset + 40 + payloadLength

        layers += DecodeLayer(
            "IPv6",
            listOf(
                DecodeField("Version", "6"),
                DecodeField("Payload length", "$payloadLength bytes"),
                DecodeField("Next header", protocolName(nextHeader) + " ($nextHeader)"),
                DecodeField("Hop limit", hopLimit.toString()),
                DecodeField("Source", source),
                DecodeField("Destination", destination)
            )
        )
        if (truncated) notes += "Stored prefix is smaller than the IPv6 payload length."
        if (nextHeader == PacketCodec.PROTOCOL_TCP) {
            decodeTcp(bytes, offset + 40, end, layers, notes)
        } else if (nextHeader == PacketCodec.PROTOCOL_UDP) {
            decodeUdp(bytes, offset + 40, end, layers, notes)
        }
        return NetworkResult("IPv6 $source → $destination", truncated)
    }

    // --- transport layer ---

    private fun decodeTcp(
        bytes: ByteArray,
        offset: Int,
        end: Int,
        layers: MutableList<DecodeLayer>,
        notes: MutableList<String>
    ): String {
        if (offset + 20 > end) {
            notes += "TCP header is truncated."
            return ""
        }
        val sourcePort = readU16(bytes, offset)
        val destinationPort = readU16(bytes, offset + 2)
        val dataOffset = ((bytes[offset + 12].toInt() ushr 4) and 0x0F) * 4
        val flags = bytes[offset + 13].toInt() and 0xFF
        val payloadOffset = offset + dataOffset
        val payloadLength = (end - payloadOffset).coerceAtLeast(0)
        val fields = ArrayList<DecodeField>()
        fields += DecodeField("Source port", sourcePort.toString())
        fields += DecodeField("Destination port", destinationPort.toString())
        fields += DecodeField("Sequence", PacketCodec.readU32(bytes, offset + 4).toString())
        fields += DecodeField("Acknowledgement", PacketCodec.readU32(bytes, offset + 8).toString())
        fields += DecodeField("Header length", "$dataOffset bytes")
        fields += DecodeField("Flags", tcpFlags(flags) + " (0x" + String.format(Locale.US, "%02X", flags) + ")")
        fields += DecodeField("Window", readU16(bytes, offset + 14).toString())
        fields += DecodeField("Checksum", String.format(Locale.US, "0x%04X", readU16(bytes, offset + 16)))
        fields += DecodeField("Urgent pointer", readU16(bytes, offset + 18).toString())
        fields += DecodeField("Payload", "$payloadLength B")
        if (dataOffset > 20 && offset + dataOffset <= end) {
            val options = tcpOptions(bytes, offset + 20, offset + dataOffset)
            if (options.isNotBlank()) fields += DecodeField("Options", options)
        }
        layers += DecodeLayer("TCP", fields)

        if (payloadLength == 0) return "flags ${tcpFlags(flags)}"
        val payload = bytes.copyOfRange(payloadOffset, payloadOffset + payloadLength)
        return decodeApplication(
            payload = payload,
            sourcePort = sourcePort,
            destinationPort = destinationPort,
            ipProtocol = PacketCodec.PROTOCOL_TCP,
            layers = layers
        )
    }

    private fun decodeUdp(
        bytes: ByteArray,
        offset: Int,
        end: Int,
        layers: MutableList<DecodeLayer>,
        notes: MutableList<String>
    ): String {
        if (offset + 8 > end) {
            notes += "UDP header is truncated."
            return ""
        }
        val sourcePort = readU16(bytes, offset)
        val destinationPort = readU16(bytes, offset + 2)
        val length = readU16(bytes, offset + 4)
        val payloadOffset = offset + 8
        val payloadLength = (end - payloadOffset).coerceAtLeast(0)
        layers += DecodeLayer(
            "UDP",
            listOf(
                DecodeField("Source port", sourcePort.toString()),
                DecodeField("Destination port", destinationPort.toString()),
                DecodeField("Length", "$length bytes"),
                DecodeField("Checksum", String.format(Locale.US, "0x%04X", readU16(bytes, offset + 6))),
                DecodeField("Payload", "$payloadLength B")
            )
        )
        if (payloadLength == 0) return ""
        val payload = bytes.copyOfRange(payloadOffset, payloadOffset + payloadLength)
        return decodeApplication(
            payload = payload,
            sourcePort = sourcePort,
            destinationPort = destinationPort,
            ipProtocol = PacketCodec.PROTOCOL_UDP,
            layers = layers
        )
    }

    private fun decodeIcmp(
        bytes: ByteArray,
        offset: Int,
        end: Int,
        layers: MutableList<DecodeLayer>
    ) {
        if (offset + 4 > end) return
        val type = bytes[offset].toInt() and 0xFF
        val code = bytes[offset + 1].toInt() and 0xFF
        val fields = arrayListOf(
            DecodeField("Type", "$type (${icmpTypeName(type)})"),
            DecodeField("Code", code.toString()),
            DecodeField("Checksum", String.format(Locale.US, "0x%04X", readU16(bytes, offset + 2)))
        )
        if ((type == 0 || type == 8) && offset + 8 <= end) {
            fields += DecodeField("Echo identifier", readU16(bytes, offset + 4).toString())
            fields += DecodeField("Echo sequence", readU16(bytes, offset + 6).toString())
        }
        layers += DecodeLayer("ICMP", fields)
    }

    // --- application layer ---

    private fun decodeApplication(
        payload: ByteArray,
        sourcePort: Int,
        destinationPort: Int,
        ipProtocol: Int,
        layers: MutableList<DecodeLayer>
    ): String {
        if (ipProtocol == PacketCodec.PROTOCOL_UDP &&
            (sourcePort == 53 || destinationPort == 53)
        ) {
            val dns = decodeDnsBytes(payload)
            if (dns != null) {
                layers += dns
                return "DNS " + (dns.fields.firstOrNull { it.name == "Questions" }?.value ?: "")
            }
        }
        if (ipProtocol == PacketCodec.PROTOCOL_TCP && TlsClientHello.looksLikeTlsRecord(payload)) {
            val tls = decodeTls(payload)
            if (tls != null) {
                layers += tls
                val sni = tls.fields.firstOrNull { it.name == "SNI" }?.value
                return if (sni.isNullOrBlank()) "TLS record" else "TLS SNI $sni"
            }
        }
        if (ipProtocol == PacketCodec.PROTOCOL_UDP &&
            (sourcePort == 443 || destinationPort == 443)
        ) {
            layers += DecodeLayer(
                "QUIC",
                listOf(
                    DecodeField("Payload", "${payload.size} B"),
                    DecodeField("Visibility", "Encrypted; header fields are not decoded")
                )
            )
            return "QUIC (encrypted)"
        }
        if (ipProtocol == PacketCodec.PROTOCOL_TCP &&
            (sourcePort == 80 || destinationPort == 80)
        ) {
            val text = asciiPreview(payload, 160)
            if (text.isNotBlank()) {
                layers += DecodeLayer(
                    "HTTP (plaintext)",
                    listOf(DecodeField("Start line", text.lineSequence().firstOrNull().orEmpty()))
                )
                return "HTTP"
            }
        }
        if (payload.isNotEmpty()) {
            layers += DecodeLayer(
                "PAYLOAD",
                listOf(
                    DecodeField("Bytes", "${payload.size} B"),
                    DecodeField("Preview", asciiPreview(payload, 160))
                )
            )
        }
        return ""
    }

    private fun decodeDnsBytes(bytes: ByteArray): DecodeLayer? {
        if (bytes.size < 12) return null
        val parsed = runCatching { DnsMessage.parse(bytes) }.getOrNull() ?: return null
        if (parsed.questions.isEmpty() && parsed.answers.isEmpty()) return null
        val fields = ArrayList<DecodeField>()
        fields += DecodeField("Transaction ID", String.format(Locale.US, "0x%04X", parsed.id))
        fields += DecodeField("Type", if (parsed.isResponse) "RESPONSE" else "QUERY")
        fields += DecodeField("Response code", parsed.responseCode.toString())
        fields += DecodeField("Questions", parsed.questions.joinToString(", "))
        parsed.answers.take(8).forEachIndexed { index, answer ->
            fields += DecodeField(
                "Answer ${index + 1}",
                "${answer.name} ${DnsMessage.typeName(answer.type)} TTL ${answer.ttl}" +
                    (answer.address?.let { " → $it" } ?: "")
            )
        }
        if (parsed.answers.size > 8) {
            fields += DecodeField("Answers", "${parsed.answers.size} total (first 8 shown)")
        }
        return DecodeLayer("DNS", fields)
    }

    private fun decodeTls(bytes: ByteArray): DecodeLayer? {
        if (bytes.size < 5) return null
        val contentType = bytes[0].toInt() and 0xFF
        val major = bytes[1].toInt() and 0xFF
        val minor = bytes[2].toInt() and 0xFF
        val recordLength = readU16(bytes, 3)
        val fields = ArrayList<DecodeField>()
        fields += DecodeField(
            "Record",
            when (contentType) {
                20 -> "ChangeCipherSpec (20)"
                21 -> "Alert (21)"
                22 -> "Handshake (22)"
                23 -> "ApplicationData (23)"
                else -> "ContentType $contentType"
            }
        )
        fields += DecodeField("Record version", "0x${hex2(major)}${hex2(minor)} (${TlsClientHello.recordVersion(bytes)})")
        fields += DecodeField("Record length", "$recordLength bytes")
        if (contentType == 22 && bytes.size >= 9) {
            val handshakeType = bytes[5].toInt() and 0xFF
            fields += DecodeField(
                "Handshake",
                when (handshakeType) {
                    1 -> "ClientHello (1)"
                    2 -> "ServerHello (2)"
                    11 -> "Certificate (11)"
                    else -> "Type $handshakeType"
                }
            )
            if (handshakeType == 1 && bytes.size >= 11) {
                fields += DecodeField(
                    "Legacy client version",
                    "0x${hex2(bytes[9].toInt() and 0xFF)}${hex2(bytes[10].toInt() and 0xFF)}"
                )
                val sni = runCatching { TlsClientHello.extractServerName(bytes) }.getOrNull()
                fields += DecodeField("SNI", sni ?: "(not present or truncated)")
            }
        }
        fields += DecodeField("Payload", "${bytes.size} B visible; TLS remains encrypted")
        return DecodeLayer("TLS", fields)
    }

    // --- helpers ---

    private fun tcpFlags(flags: Int): String = buildList {
        if (flags and PacketCodec.FIN != 0) add("FIN")
        if (flags and PacketCodec.SYN != 0) add("SYN")
        if (flags and PacketCodec.RST != 0) add("RST")
        if (flags and PacketCodec.PSH != 0) add("PSH")
        if (flags and PacketCodec.ACK != 0) add("ACK")
        if (flags and PacketCodec.URG != 0) add("URG")
    }.joinToString(",").ifBlank { "-" }

    private fun tcpOptions(bytes: ByteArray, start: Int, end: Int): String {
        val parts = ArrayList<String>()
        var index = start
        while (index < end) {
            val kind = bytes[index].toInt() and 0xFF
            if (kind == 0) break
            if (kind == 1) {
                index++
                continue
            }
            if (index + 1 >= end) break
            val length = bytes[index + 1].toInt() and 0xFF
            if (length < 2 || index + length > end) break
            when (kind) {
                2 -> if (length == 4) parts += "MSS ${readU16(bytes, index + 2)}"
                3 -> if (length == 3) parts += "WScale ${bytes[index + 2].toInt() and 0xFF}"
                4 -> parts += "SACK permitted"
                5 -> parts += "SACK"
                8 -> if (length == 10) {
                    parts += "Timestamp ${PacketCodec.readU32(bytes, index + 2)}/" +
                        PacketCodec.readU32(bytes, index + 6)
                }

                else -> parts += "Kind $kind (${length}B)"
            }
            index += length
        }
        return parts.joinToString(", ")
    }

    private fun protocolName(protocol: Int): String = when (protocol) {
        1 -> "ICMP"
        6 -> "TCP"
        17 -> "UDP"
        41 -> "IPv6"
        47 -> "GRE"
        50 -> "ESP"
        51 -> "AH"
        58 -> "ICMPv6"
        else -> "IP"
    }

    private fun icmpTypeName(type: Int): String = when (type) {
        0 -> "Echo reply"
        3 -> "Destination unreachable"
        8 -> "Echo request"
        11 -> "Time exceeded"
        else -> "ICMP $type"
    }

    private fun asciiPreview(bytes: ByteArray, limit: Int): String {
        val builder = StringBuilder()
        for (index in 0 until minOf(bytes.size, limit)) {
            val value = bytes[index].toInt() and 0xFF
            builder.append(if (value in 32..126 || value == 9) value.toChar() else '.')
        }
        return builder.toString()
    }

    private fun ipv4(bytes: ByteArray, offset: Int): String =
        "${bytes[offset].toInt() and 0xFF}.${bytes[offset + 1].toInt() and 0xFF}." +
            "${bytes[offset + 2].toInt() and 0xFF}.${bytes[offset + 3].toInt() and 0xFF}"

    private fun ipv6(bytes: ByteArray, offset: Int): String {
        val address = bytes.copyOfRange(offset, offset + 16)
        return runCatching { InetAddress.getByAddress(address).hostAddress }.getOrNull() ?: "?"
    }

    private fun mac(bytes: ByteArray, offset: Int): String = (0 until 6).joinToString(":") {
        hex2(bytes[offset + it].toInt() and 0xFF)
    }

    private fun hex2(value: Int): String = String.format(Locale.US, "%02X", value)

    private fun readU16(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xFF) shl 8) or (bytes[offset + 1].toInt() and 0xFF)
}
