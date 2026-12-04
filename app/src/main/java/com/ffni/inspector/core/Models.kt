package com.ffni.inspector.core

/**
 * Wire-level string constants used in Room and in exports.
 *
 * Strings are used (instead of enums) so that old capture sessions remain
 * readable even if the enum set grows in a later version.
 */
object Kind {
    const val PACKET = "PACKET"
    const val CONNECTION_OPEN = "CONNECTION_OPEN"
    const val CONNECTION_CLOSE = "CONNECTION_CLOSE"
    const val DNS = "DNS"
    const val TLS = "TLS"
    const val GAME_EVENT = "GAME_EVENT"
    const val NOTE = "NOTE"
}

object Proto {
    const val TCP = "TCP"
    const val UDP = "UDP"
    const val DNS = "DNS"
    const val TLS = "TLS"
    const val QUIC = "QUIC"
    const val ICMP = "ICMP"
    const val GAME = "GAME"
    const val OTHER = "OTHER"
}

object Dir {
    const val OUT = "OUT"
    const val IN = "IN"
    const val NONE = "NONE"
}

object Attribution {
    /** Observed directly in the tunnel, with per-app VPN scoping. */
    const val VERIFIED = "VERIFIED"

    /** Derived from ports, heuristics or DNS correlation. */
    const val INFERRED = "INFERRED"

    /** Not attributable with confidence. */
    const val UNKNOWN = "UNKNOWN"
}

object SessionStatus {
    const val RUNNING = "RUNNING"
    const val COMPLETED = "COMPLETED"
    const val INTERRUPTED = "INTERRUPTED"
    const val FAILED = "FAILED"
}

object TunnelConfig {
    /** Private address assigned to the TUN interface. */
    const val ADDRESS = "10.215.173.2"

    /** DNS endpoint inside the tunnel; intercepted and relayed by the engine. */
    const val DNS_SERVER = "10.215.173.1"

    const val MTU = 1500
    const val PREFIX_LENGTH = 32
}

enum class CaptureState {
    IDLE,
    STARTING,
    RUNNING,
    PAUSED,
    STOPPING,
    ERROR
}

data class CaptureStatus(
    val state: CaptureState = CaptureState.IDLE,
    val sessionId: Long = 0L,
    val sessionName: String = "",
    val startedAt: Long = 0L,
    val packages: List<String> = emptyList(),
    val message: String? = null,
    val vpnAddress: String = TunnelConfig.ADDRESS
) {
    val isActive: Boolean get() = state == CaptureState.RUNNING || state == CaptureState.PAUSED
    val isRecording: Boolean get() = state == CaptureState.RUNNING
}

data class StatsSnapshot(
    val uploadBytes: Long = 0L,
    val downloadBytes: Long = 0L,
    val outgoingPackets: Long = 0L,
    val incomingPackets: Long = 0L,
    val tcpPackets: Long = 0L,
    val udpPackets: Long = 0L,
    val dnsQueries: Long = 0L,
    val tlsHandshakes: Long = 0L,
    val connectionsTotal: Long = 0L,
    val activeConnections: Int = 0,
    val packetsPerSecond: Long = 0L,
    val startedAt: Long = 0L
) {
    val totalPackets: Long get() = outgoingPackets + incomingPackets
    val totalBytes: Long get() = uploadBytes + downloadBytes
}

data class ConnectionSnapshot(
    val id: String,
    val protocol: String,
    val localPort: Int,
    val remoteIp: String,
    val remotePort: Int,
    val hostname: String?,
    val state: String,
    val uploadBytes: Long,
    val downloadBytes: Long,
    val packetsOut: Long,
    val packetsIn: Long,
    val startedAt: Long,
    val lastSeenAt: Long,
    val attribution: String
)

data class GameApp(
    val packageName: String,
    val label: String,
    val versionName: String?,
    val knownVariant: Boolean
)

data class CaptureSettings(
    val maxEventsPerSession: Int = 120_000,
    val recordPacketEvents: Boolean = true,
    val storePacketBytes: Boolean = true
)

enum class TimelineType(val label: String, val wire: String) {
    GAME_LAUNCHED("Game launched", "GAME_LAUNCHED"),
    LOGIN_COMPLETED("Login completed", "LOGIN_COMPLETED"),
    MATCH_STARTED("Match started", "MATCH_STARTED"),
    MATCH_ENDED("Match ended", "MATCH_ENDED"),
    LOBBY_OPENED("Lobby opened", "LOBBY_OPENED"),
    GUILD_OPENED("Guild section opened", "GUILD_OPENED"),
    CUSTOM("Custom event", "CUSTOM");

    companion object {
        fun fromWire(wire: String?): TimelineType =
            entries.firstOrNull { it.wire == wire } ?: CUSTOM
    }
}

/** Protocol classification for a single packet. */
data class PacketClassification(val protocol: String, val attribution: String)

fun interface CaptureSink {
    fun isRecording(): Boolean
}
