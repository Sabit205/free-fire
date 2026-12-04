package com.ffni.inspector.intelligence

/**
 * The eight requested categories. Only categories with actual evidence are
 * ever emitted; the source decision is documented by [IntelligenceSource].
 */
enum class IntelligenceCategory(val wire: String, val label: String) {
    LOGIN("LOGIN", "LOGIN"),
    AUTHENTICATION("AUTHENTICATION", "AUTHENTICATION"),
    BR_MATCH_START("BR_MATCH_START", "BR MATCH START"),
    CS_MATCH_START("CS_MATCH_START", "CS MATCH START"),
    FIRE("FIRE", "FIRE"),
    MOVEMENT("MOVEMENT", "MOVEMENT"),
    ZONE("ZONE", "ZONE"),
    MATCH_END("MATCH_END", "MATCH END");

    companion object {
        fun fromWire(value: String?): IntelligenceCategory? =
            entries.firstOrNull { it.wire == value }
    }
}

enum class IntelligenceSource(val wire: String, val label: String) {
    NETWORK("NETWORK", "NETWORK"),
    VISUAL("VISUAL", "VISUAL");

    companion object {
        fun fromWire(value: String?): IntelligenceSource? =
            entries.firstOrNull { it.wire == value }
    }
}

/** Qualitative confidence. No numeric probability is invented. */
enum class DetectionConfidence(val wire: String, val label: String) {
    HIGH("HIGH", "HIGH"),
    MEDIUM("MEDIUM", "MEDIUM"),
    LOW("LOW", "LOW");

    companion object {
        fun fromWire(value: String?): DetectionConfidence =
            entries.firstOrNull { it.wire == value } ?: LOW
    }
}

/** Requirement: every record is either verified or inferred. */
enum class DetectionStatus(val wire: String, val label: String) {
    VERIFIED("VERIFIED", "VERIFIED"),
    INFERRED("INFERRED", "INFERRED");

    companion object {
        fun fromWire(value: String?): DetectionStatus =
            entries.firstOrNull { it.wire == value } ?: INFERRED
    }
}

data class IntelligenceEventDraft(
    val category: IntelligenceCategory,
    val timestamp: Long,
    val source: IntelligenceSource,
    val detector: String,
    val confidence: DetectionConfidence,
    val status: DetectionStatus,
    val evidence: String,
    val mode: String? = null
)

data class AmmoReading(
    val current: Int,
    val reserve: Int
)
