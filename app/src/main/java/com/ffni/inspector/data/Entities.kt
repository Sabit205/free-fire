package com.ffni.inspector.data

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(tableName = "sessions")
data class SessionEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val name: String,
    val startedAt: Long,
    val endedAt: Long? = null,
    val packages: String = "",
    val status: String = "RUNNING",
    val packetCount: Long = 0L,
    val byteCount: Long = 0L,
    val eventCount: Long = 0L,
    val uploadBytes: Long = 0L,
    val downloadBytes: Long = 0L,
    /**
     * True when the session was created by importing a JSON export rather than
     * by a live capture. Imported sessions are read-only analysis inputs and
     * are labelled as imported everywhere in the UI.
     */
    val imported: Boolean = false
) {
    val durationMs: Long
        get() = (endedAt ?: System.currentTimeMillis()) - startedAt
}

@Entity(
    tableName = "events",
    indices = [
        Index("sessionId"),
        Index("timestamp"),
        Index(value = ["sessionId", "timestamp"]),
        Index("kind"),
        Index("protocol")
    ]
)
data class EventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val sessionId: Long,
    val timestamp: Long,
    val kind: String,
    val protocol: String,
    val direction: String,
    val localIp: String,
    val localPort: Int,
    val remoteIp: String,
    val remotePort: Int,
    val sizeBytes: Int,
    val connectionId: String,
    val hostname: String? = null,
    val state: String? = null,
    val attribution: String = "UNKNOWN",
    val appPackage: String? = null,
    val detail: String? = null,
    val headerHex: String? = null,
    /**
     * First bytes of the raw IP packet (or the raw DNS/TLS message for those
     * event kinds), stored only when the user enables packet-byte storage.
     * Used by the in-app decoder.
     */
    val packetHex: String? = null
)

/**
 * A live-intelligence record. Network and visual records share the table but
 * are permanently distinguished by [source]; the UI always renders them in
 * separate sections.
 */
@Entity(
    tableName = "intelligence_events",
    indices = [
        Index("sessionId"),
        Index("timestamp"),
        Index(value = ["sessionId", "timestamp"]),
        Index("source")
    ]
)
data class IntelligenceEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val sessionId: Long,
    val timestamp: Long,
    val category: String,
    val source: String,
    val detector: String,
    val confidence: String,
    val status: String,
    val evidence: String,
    val mode: String? = null
)

data class ProtocolAgg(
    val protocol: String,
    val count: Long,
    val bytes: Long
)

data class DirectionAgg(
    val direction: String,
    val count: Long,
    val bytes: Long
)

data class DestinationAgg(
    val remoteIp: String,
    val count: Long,
    val bytes: Long
)

data class SizeBucket(
    val bucket: String,
    val count: Long
)
