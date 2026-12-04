package com.ffni.inspector.core

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

private val HEX_CHARS = "0123456789ABCDEF".toCharArray()
private val TIME_FORMAT = DateTimeFormatter.ofPattern("HH:mm:ss.SSS", Locale.US)
private val DATE_TIME_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.US)
private val COMPACT_DATE_TIME_FORMAT = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss", Locale.US)

fun formatBytes(bytes: Long): String {
    if (bytes < 0) return "0 B"
    if (bytes < 1024) return "$bytes B"
    val units = arrayOf("KiB", "MiB", "GiB", "TiB")
    var value = bytes.toDouble() / 1024.0
    var index = 0
    while (value >= 1024.0 && index < units.lastIndex) {
        value /= 1024.0
        index++
    }
    return String.format(Locale.US, "%.1f %s", value, units[index])
}

fun formatDuration(durationMs: Long): String {
    val totalSeconds = (durationMs.coerceAtLeast(0L)) / 1000L
    val hours = totalSeconds / 3600L
    val minutes = (totalSeconds % 3600L) / 60L
    val seconds = totalSeconds % 60L
    return if (hours > 0) {
        String.format(Locale.US, "%d:%02d:%02d", hours, minutes, seconds)
    } else {
        String.format(Locale.US, "%02d:%02d", minutes, seconds)
    }
}

fun formatTime(timestampMs: Long): String =
    TIME_FORMAT.format(Instant.ofEpochMilli(timestampMs).atZone(ZoneId.systemDefault()))

fun formatDateTime(timestampMs: Long): String =
    DATE_TIME_FORMAT.format(Instant.ofEpochMilli(timestampMs).atZone(ZoneId.systemDefault()))

fun formatFileTimestamp(timestampMs: Long): String =
    COMPACT_DATE_TIME_FORMAT.format(Instant.ofEpochMilli(timestampMs).atZone(ZoneId.systemDefault()))

fun ByteArray.toHex(): String {
    val out = CharArray(size * 2)
    for (i in indices) {
        val value = this[i].toInt() and 0xFF
        out[i * 2] = HEX_CHARS[value ushr 4]
        out[i * 2 + 1] = HEX_CHARS[value and 0x0F]
    }
    return String(out)
}

/** Formats a hex string as an offset-prefixed dump with an ASCII column. */
fun formatHexDump(hex: String?): String {
    if (hex.isNullOrBlank()) return "(no packet bytes stored)"
    val bytes = hexToBytesOrNull(hex) ?: return "(invalid hex)"
    val builder = StringBuilder()
    var offset = 0
    while (offset < bytes.size) {
        val end = minOf(offset + 16, bytes.size)
        builder.append(String.format(Locale.US, "%04X  ", offset))
        for (index in offset until offset + 16) {
            if (index < end) {
                builder.append(String.format(Locale.US, "%02X ", bytes[index].toInt() and 0xFF))
            } else {
                builder.append("   ")
            }
        }
        builder.append(' ')
        for (index in offset until end) {
            val value = bytes[index].toInt() and 0xFF
            builder.append(if (value in 32..126) value.toChar() else '.')
        }
        builder.append('\n')
        offset = end
    }
    return builder.toString().trimEnd()
}

fun hexToBytesOrNull(hex: String): ByteArray? {
    if (hex.length % 2 != 0) return null
    val result = ByteArray(hex.length / 2)
    for (i in result.indices) {
        val high = Character.digit(hex[i * 2], 16)
        val low = Character.digit(hex[i * 2 + 1], 16)
        if (high < 0 || low < 0) return null
        result[i] = ((high shl 4) or low).toByte()
    }
    return result
}

/** Escapes a string for safe inclusion in JSON output without a JSON library. */
fun jsonEscape(value: String): String {
    val sb = StringBuilder(value.length + 8)
    for (ch in value) {
        when (ch) {
            '"' -> sb.append("\\\"")
            '\\' -> sb.append("\\\\")
            '\n' -> sb.append("\\n")
            '\r' -> sb.append("\\r")
            '\t' -> sb.append("\\t")
            else -> {
                if (ch.code < 0x20) {
                    sb.append(String.format(Locale.US, "\\u%04x", ch.code))
                } else {
                    sb.append(ch)
                }
            }
        }
    }
    return sb.toString()
}

fun shortConnectionId(connectionId: String): String {
    val trimmed = connectionId.removePrefix("tcp:").removePrefix("udp:")
    return if (trimmed.length <= 22) trimmed else trimmed.take(22) + "…"
}
