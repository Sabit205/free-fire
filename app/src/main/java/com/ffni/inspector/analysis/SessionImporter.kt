package com.ffni.inspector.analysis

import com.ffni.inspector.core.Attribution
import com.ffni.inspector.core.Dir
import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.Proto
import com.ffni.inspector.core.SessionStatus
import com.ffni.inspector.data.EventEntity
import com.ffni.inspector.data.SessionEntity
import java.util.Locale

data class ImportedSession(
    val session: SessionEntity,
    val events: List<EventEntity>,
    val skippedEvents: Int,
    val warnings: List<String>,
    val schema: String
)

sealed interface ImportOutcome {
    data class Success(val imported: ImportedSession) : ImportOutcome
    data class Failure(val message: String) : ImportOutcome
}

/**
 * Parses `ffni.session.export.v1` JSON without a JSON library and maps it to
 * Room entities.
 *
 * The importer is strict about the schema identifier and about each event's
 * timestamp/kind, but tolerant of missing or unknown optional fields. It never
 * rebuilds network packets and never contacts the network. The resulting
 * session is marked `imported = true` so it cannot be confused with a live
 * capture.
 */
class SessionImporter {

    fun parse(text: String, fallbackName: String = "Imported session"): ImportOutcome {
        if (text.length > MAX_TEXT_CHARS) {
            return ImportOutcome.Failure(
                "File is too large to import (${text.length} characters; limit $MAX_TEXT_CHARS)."
            )
        }

        val root = try {
            JsonParser.parse(text).asObjectOrNull()
        } catch (error: JsonParseException) {
            return ImportOutcome.Failure("Invalid JSON: ${error.message}")
        } catch (error: Throwable) {
            return ImportOutcome.Failure("Could not read JSON: ${error.message ?: "unknown error"}")
        } ?: return ImportOutcome.Failure("The JSON root must be an object.")

        val schema = root.string("schema")
        if (schema != EXPECTED_SCHEMA) {
            return ImportOutcome.Failure(
                "Unsupported schema: ${schema ?: "(missing)"}. Expected '$EXPECTED_SCHEMA'."
            )
        }

        val sessionObject = root.child("session")
            ?: return ImportOutcome.Failure("Missing required 'session' object.")
        val eventsArray = root.array("events")
            ?: return ImportOutcome.Failure("Missing required 'events' array.")
        if (eventsArray.values.size > MAX_EVENTS) {
            return ImportOutcome.Failure(
                "File contains ${eventsArray.values.size} events; the import limit is $MAX_EVENTS."
            )
        }

        val warnings = mutableListOf<String>()
        val eventTimestamps = eventsArray.values.mapNotNull { value ->
            (value as? JsonValue.Obj)?.long("timestamp")?.takeIf { it > 0 }
        }
        val startedAt = sessionObject.long("started_at")?.takeIf { it > 0 }
            ?: eventTimestamps.minOrNull()
            ?: return ImportOutcome.Failure(
                "The session has no valid 'started_at' value and no event timestamps to fall back to."
            )

        val rawEndedAt = sessionObject.long("ended_at")?.takeIf { it > 0 }
        val endedAt = rawEndedAt?.takeIf { it >= startedAt }
        if (rawEndedAt != null && endedAt == null) {
            warnings += "Discarded an ended_at value that was earlier than started_at."
        }

        val name = sessionObject.string("name")
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?.take(MAX_NAME_CHARS)
            ?: fallbackName

        val rawStatus = sessionObject.string("status")
            ?.trim()
            ?.uppercase(Locale.US)
        val status = when {
            rawStatus == SessionStatus.RUNNING -> {
                warnings += "An imported snapshot cannot be RUNNING; the session was stored as COMPLETED."
                SessionStatus.COMPLETED
            }
            rawStatus == SessionStatus.COMPLETED ||
                rawStatus == SessionStatus.INTERRUPTED ||
                rawStatus == SessionStatus.FAILED -> rawStatus
            rawStatus == null -> SessionStatus.COMPLETED
            else -> {
                warnings += "Unknown status '$rawStatus' was stored as COMPLETED."
                SessionStatus.COMPLETED
            }
        }

        val packages = sessionObject.string("packages")?.trim()?.take(MAX_PACKAGES_CHARS).orEmpty()
        var skipped = 0
        var ignoredHex = 0
        val importedEvents = ArrayList<EventEntity>(eventsArray.values.size)

        eventsArray.values.forEach { value ->
            val event = value as? JsonValue.Obj
            if (event == null) {
                skipped++
                return@forEach
            }
            val timestamp = event.long("timestamp")
            if (timestamp == null || timestamp <= 0) {
                skipped++
                return@forEach
            }
            val kind = event.string("kind")
                ?.trim()
                ?.uppercase(Locale.US)
                ?.takeIf { it.isNotEmpty() }
            if (kind == null) {
                skipped++
                return@forEach
            }

            val protocol = event.string("protocol")
                ?.trim()
                ?.uppercase(Locale.US)
                ?.take(MAX_PROTOCOL_CHARS)
                ?.takeIf { it.isNotEmpty() }
                ?: Proto.OTHER
            val direction = when (event.string("direction")?.trim()?.uppercase(Locale.US)) {
                Dir.OUT -> Dir.OUT
                Dir.IN -> Dir.IN
                else -> Dir.NONE
            }
            val headerHex = validHexOrNull(event.string("header_hex"), MAX_HEADER_HEX_CHARS)
            if (headerHex == null && !event.string("header_hex").isNullOrBlank()) ignoredHex++
            val packetHex = validHexOrNull(event.string("packet_hex"), MAX_PACKET_HEX_CHARS)
            if (packetHex == null && !event.string("packet_hex").isNullOrBlank()) ignoredHex++

            val attribution = when (Evidence.from(event.string("attribution"))) {
                Evidence.VERIFIED -> Attribution.VERIFIED
                Evidence.INFERRED -> Attribution.INFERRED
                Evidence.UNKNOWN -> Attribution.UNKNOWN
            }

            importedEvents += EventEntity(
                // IDs are always re-generated locally to avoid primary-key clashes.
                sessionId = 0L,
                timestamp = timestamp,
                kind = kind.take(MAX_KIND_CHARS),
                protocol = protocol,
                direction = direction,
                localIp = event.string("local_ip")?.trim()?.take(MAX_IP_CHARS).orEmpty(),
                localPort = (event.int("local_port") ?: 0).coerceIn(0, 65535),
                remoteIp = event.string("remote_ip")?.trim()?.take(MAX_IP_CHARS).orEmpty(),
                remotePort = (event.int("remote_port") ?: 0).coerceIn(0, 65535),
                sizeBytes = (event.int("size_bytes") ?: 0).coerceAtLeast(0),
                connectionId = event.string("connection_id")?.trim()?.take(MAX_CONNECTION_ID_CHARS).orEmpty(),
                hostname = event.string("hostname")?.trim()?.take(MAX_HOSTNAME_CHARS)?.takeIf { it.isNotEmpty() },
                state = event.string("state")?.trim()?.take(MAX_STATE_CHARS)?.takeIf { it.isNotEmpty() },
                attribution = attribution,
                appPackage = event.string("app_package")?.trim()?.take(MAX_PACKAGE_CHARS)?.takeIf { it.isNotEmpty() },
                detail = event.string("detail")?.trim()?.take(MAX_DETAIL_CHARS)?.takeIf { it.isNotEmpty() },
                headerHex = headerHex,
                packetHex = packetHex
            )
        }

        if (skipped > 0) {
            warnings += "Skipped $skipped malformed event entr${if (skipped == 1) "y" else "ies"} " +
                "(missing/invalid timestamp or kind)."
        }
        if (ignoredHex > 0) {
            warnings += "Ignored $ignoredHex invalid hex field(s); all other metadata was preserved."
        }
        if (importedEvents.isEmpty()) {
            warnings += "The file contained no usable events; the session will be empty."
        }

        val counterPackets = sessionObject.long("packet_count")?.coerceAtLeast(0L)
        val counterBytes = sessionObject.long("byte_count")?.coerceAtLeast(0L)
        val packetEvents = importedEvents.filter { it.kind == Kind.PACKET }
        val packetCount = counterPackets ?: packetEvents.size.toLong()
        val byteCount = counterBytes ?: packetEvents.sumOf { it.sizeBytes.toLong() }
        val uploadBytes = sessionObject.long("upload_bytes")?.coerceAtLeast(0L)
            ?: packetEvents.filter { it.direction == Dir.OUT }.sumOf { it.sizeBytes.toLong() }
        val downloadBytes = sessionObject.long("download_bytes")?.coerceAtLeast(0L)
            ?: packetEvents.filter { it.direction == Dir.IN }.sumOf { it.sizeBytes.toLong() }
        val eventCount = sessionObject.long("event_count")?.takeIf { it > 0 }
            ?: importedEvents.size.toLong()

        val session = SessionEntity(
            name = name,
            startedAt = startedAt,
            endedAt = endedAt,
            packages = packages,
            status = status,
            packetCount = packetCount,
            byteCount = byteCount,
            eventCount = eventCount,
            uploadBytes = uploadBytes,
            downloadBytes = downloadBytes,
            imported = true
        )

        return ImportOutcome.Success(
            ImportedSession(
                session = session,
                events = importedEvents,
                skippedEvents = skipped,
                warnings = warnings.take(MAX_WARNINGS),
                schema = EXPECTED_SCHEMA
            )
        )
    }

    private fun validHexOrNull(value: String?, maxChars: Int): String? {
        if (value.isNullOrBlank()) return null
        val trimmed = value.trim()
        if (trimmed.length > maxChars) return null
        if (trimmed.length % 2 != 0) return null
        return if (trimmed.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            trimmed
        } else {
            null
        }
    }

    companion object {
        const val EXPECTED_SCHEMA = "ffni.session.export.v1"
        const val MAX_EVENTS = 200_000

        private const val MAX_TEXT_CHARS = 64 * 1024 * 1024
        private const val MAX_WARNINGS = 12
        private const val MAX_NAME_CHARS = 200
        private const val MAX_PACKAGES_CHARS = 1_024
        private const val MAX_KIND_CHARS = 32
        private const val MAX_PROTOCOL_CHARS = 16
        private const val MAX_IP_CHARS = 64
        private const val MAX_CONNECTION_ID_CHARS = 256
        private const val MAX_HOSTNAME_CHARS = 512
        private const val MAX_STATE_CHARS = 128
        private const val MAX_PACKAGE_CHARS = 256
        private const val MAX_DETAIL_CHARS = 8_192
        private const val MAX_HEADER_HEX_CHARS = 16_384
        private const val MAX_PACKET_HEX_CHARS = 65_536
    }
}

