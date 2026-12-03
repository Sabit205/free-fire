package com.ffni.inspector.core.net

/**
 * Extracts the SNI host name from an observed TLS ClientHello.
 *
 * This is metadata that is visible on the wire; the application never attempts
 * to decrypt the TLS session or extract credentials. Handles partial buffers by
 * returning null until enough bytes are available.
 */
object TlsClientHello {

    private const val RECORD_HANDSHAKE = 0x16
    private const val HANDSHAKE_CLIENT_HELLO = 0x01
    private const val EXTENSION_SERVER_NAME = 0x0000

    fun looksLikeTlsRecord(prefix: ByteArray): Boolean {
        if (prefix.size < 3) return false
        val contentType = prefix[0].toInt() and 0xFF
        val majorVersion = prefix[1].toInt() and 0xFF
        return contentType == RECORD_HANDSHAKE && majorVersion == 0x03
    }

    /** Returns the SNI hostname, or null if unavailable / incomplete / not TLS. */
    fun extractServerName(data: ByteArray): String? {
        if (data.size < 5) return null
        if ((data[0].toInt() and 0xFF) != RECORD_HANDSHAKE) return null
        if ((data[1].toInt() and 0xFF) != 0x03) return null

        // TLS record header
        var position = 5
        if (position + 4 > data.size) return null
        if ((data[position].toInt() and 0xFF) != HANDSHAKE_CLIENT_HELLO) return null
        position += 4 // handshake type + 3-byte length

        // client_version
        if (position + 2 + 32 > data.size) return null
        position += 2 + 32

        // session id
        if (position + 1 > data.size) return null
        val sessionIdLength = data[position].toInt() and 0xFF
        position += 1 + sessionIdLength

        // cipher suites
        if (position + 2 > data.size) return null
        val cipherSuitesLength = PacketCodec.readU16(data, position)
        position += 2 + cipherSuitesLength

        // compression methods
        if (position + 1 > data.size) return null
        val compressionLength = data[position].toInt() and 0xFF
        position += 1 + compressionLength

        // extensions
        if (position + 2 > data.size) return null
        val extensionsLength = PacketCodec.readU16(data, position)
        position += 2
        val extensionsEnd = minOf(position + extensionsLength, data.size)

        while (position + 4 <= extensionsEnd) {
            val extensionType = PacketCodec.readU16(data, position)
            val extensionLength = PacketCodec.readU16(data, position + 2)
            val extensionDataStart = position + 4
            val extensionDataEnd = extensionDataStart + extensionLength
            if (extensionDataEnd > extensionsEnd) return null
            if (extensionType == EXTENSION_SERVER_NAME && extensionLength >= 5) {
                val listLength = PacketCodec.readU16(data, extensionDataStart)
                var namePosition = extensionDataStart + 2
                val listEnd = minOf(namePosition + listLength, extensionDataEnd)
                while (namePosition + 3 <= listEnd) {
                    val nameType = data[namePosition].toInt() and 0xFF
                    val nameLength = PacketCodec.readU16(data, namePosition + 1)
                    namePosition += 3
                    if (namePosition + nameLength > listEnd) return null
                    if (nameType == 0) {
                        return String(data, namePosition, nameLength, Charsets.US_ASCII)
                            .trim()
                            .takeIf { it.isNotEmpty() && it.length <= 255 }
                    }
                    namePosition += nameLength
                }
            }
            position = extensionDataEnd
        }
        return null
    }

    /** Legacy ClientHello version bytes, e.g. "TLS 1.2 legacy". */
    fun recordVersion(data: ByteArray): String {
        if (data.size < 3) return "unknown"
        return when {
            data[1] == 0x03.toByte() && data[2] == 0x01.toByte() -> "TLS1.0"
            data[1] == 0x03.toByte() && data[2] == 0x02.toByte() -> "TLS1.1"
            data[1] == 0x03.toByte() && data[2] == 0x03.toByte() -> "TLS1.2"
            data[1] == 0x03.toByte() && data[2] == 0x04.toByte() -> "TLS1.3"
            else -> "unknown"
        }
    }
}
