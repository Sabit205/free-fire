package com.ffni.inspector.analysis

/**
 * Evidence classification used by every analysis result.
 *
 * VERIFIED: directly supported by captured metadata.
 * INFERRED: a reasonable interpretation of observable patterns.
 * UNKNOWN: insufficient information.
 */
enum class Evidence(val label: String) {
    VERIFIED("VERIFIED"),
    INFERRED("INFERRED"),
    UNKNOWN("UNKNOWN");

    companion object {
        fun from(value: String?): Evidence = when (value?.uppercase()) {
            "VERIFIED" -> VERIFIED
            "INFERRED" -> INFERRED
            else -> UNKNOWN
        }
    }
}

/**
 * Lightweight event projection used for analysis. It deliberately omits
 * header/packet hex so a 120k-event session does not pull tens of megabytes
 * of payload text into memory.
 */
data class AnalysisEvent(
    val id: Long,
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
    val hostname: String?,
    val state: String?,
    val attribution: String,
    val detail: String?
)

data class SessionSummary(
    val sessionId: Long,
    val sessionName: String,
    val imported: Boolean,
    val status: String,
    val startedAt: Long,
    val endedAt: Long?,
    val durationMs: Long,
    val totalEvents: Int,
    val packetEvents: Int,
    val totalPackets: Long,
    val capturedBytes: Long,
    val uploadBytes: Long,
    val downloadBytes: Long,
    val uploadDownloadRatio: Double,
    val uniqueRemoteIps: Int,
    val uniqueDomains: Int,
    val tcpConnections: Int,
    val udpConnections: Int,
    val tlsConnections: Int,
    val dnsQueries: Int,
    val dnsResponses: Int,
    val dnsFailures: Int,
    val averagePacketSize: Double,
    val confidence: Evidence,
    val evidence: List<String>
)

data class ProtocolStat(
    val protocol: String,
    val packets: Long,
    val bytes: Long,
    val sharePercent: Double
)

data class TrafficBucket(
    val startMs: Long,
    val packets: Long,
    val bytes: Long,
    val uploadBytes: Long,
    val downloadBytes: Long
)

data class ConnectionInsight(
    val id: String,
    val transport: String,
    val localIp: String,
    val localPort: Int,
    val remoteIp: String,
    val remotePort: Int,
    val firstSeenAt: Long,
    val lastSeenAt: Long,
    val durationMs: Long,
    val packets: Long,
    val bytes: Long,
    val uploadBytes: Long,
    val downloadBytes: Long,
    val hostname: String?,
    val sni: String?,
    val status: String,
    val confidence: Evidence,
    val evidence: List<String>,
    val eventCount: Int
)

data class DnsQueryInsight(
    val name: String,
    val firstSeenAt: Long,
    val lastSeenAt: Long,
    val queryCount: Int,
    val responseCount: Int,
    val failureCount: Int,
    val resolvedIps: List<String>,
    val confidence: Evidence,
    val evidence: List<String>
)

data class PatternObservation(
    val title: String,
    val detail: String,
    val confidence: Evidence,
    val evidence: List<String>
)

enum class TimelineKind(val label: String) {
    DNS("DNS"),
    CONNECTION("CONNECTION"),
    TLS("TLS"),
    FAILURE("FAILURE"),
    CLOSE("CLOSE"),
    BURST("BURST")
}

data class ProtocolTimelineEntry(
    val timestamp: Long,
    val kind: TimelineKind,
    val title: String,
    val detail: String,
    val connectionId: String?,
    val confidence: Evidence,
    val evidence: List<String>
)

data class SessionAnalysis(
    val summary: SessionSummary,
    val protocols: List<ProtocolStat>,
    val connections: List<ConnectionInsight>,
    val topConnections: List<ConnectionInsight>,
    val dnsQueries: List<DnsQueryInsight>,
    val patterns: List<PatternObservation>,
    val timeline: List<ProtocolTimelineEntry>,
    val buckets: List<TrafficBucket>,
    val notes: List<String>
)

data class ConnectionDetail(
    val connection: ConnectionInsight,
    val events: List<AnalysisEvent>
)
