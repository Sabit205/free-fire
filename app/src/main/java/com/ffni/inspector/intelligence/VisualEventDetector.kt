package com.ffni.inspector.intelligence

import java.util.Locale

/**
 * On-device visual event matching. This class contains no Android or game
 * interaction: the screen-observation service feeds it OCR text, an optional
 * HUD ammo reading and joystick-region motion energy.
 *
 * Rules:
 * - exact HUD text can produce a VERIFIED visual record,
 * - ammo deltas and motion energy are INFERRED and say so in the evidence,
 * - nothing is emitted when a cue is absent or ambiguous.
 */
class VisualEventDetector(
    private val fireCooldownMs: Long = 1_500L,
    private val motionCooldownMs: Long = 4_000L,
    private val textCooldownMs: Long = 45_000L,
    private val zoneCooldownMs: Long = 30_000L,
    private val matchEndCooldownMs: Long = 60_000L,
    private val motionThreshold: Double = 0.06
) {
    private val lastEmittedAt = mutableMapOf<IntelligenceCategory, Long>()
    private var lastAmmo: Int? = null
    private var motionStreak = 0

    @Synchronized
    fun reset() {
        lastEmittedAt.clear()
        lastAmmo = null
        motionStreak = 0
    }

    @Synchronized
    fun onOcrText(
        rawText: String,
        ammo: AmmoReading?,
        now: Long
    ): List<IntelligenceEventDraft> {
        val text = normalize(rawText)
        val drafts = mutableListOf<IntelligenceEventDraft>()
        if (text.isNotEmpty()) {
            detectMatchEnd(text, now)?.let(drafts::add)
            detectMatchStart(text, now)?.let(drafts::add)
            detectLogin(text, now)?.let(drafts::add)
            detectZone(text, now)?.let(drafts::add)
        }
        ammo?.let { detectAmmo(it, now)?.let(drafts::add) }
        return drafts
    }

    @Synchronized
    fun onMotion(energy: Double, now: Long): IntelligenceEventDraft? {
        if (!energy.isFinite() || energy < motionThreshold) {
            motionStreak = 0
            return null
        }
        motionStreak += 1
        if (motionStreak < 2) return null
        if (!allow(IntelligenceCategory.MOVEMENT, now, motionCooldownMs)) return null
        return IntelligenceEventDraft(
            category = IntelligenceCategory.MOVEMENT,
            timestamp = now,
            source = IntelligenceSource.VISUAL,
            detector = "HUD joystick-region frame motion",
            confidence = DetectionConfidence.LOW,
            status = DetectionStatus.INFERRED,
            evidence = "On-device frame comparison measured " +
                "${percent(energy)} changed pixels in the bottom-left joystick region across " +
                "consecutive frames. Camera, HUD animation or hand motion can cause this; " +
                "it is not proof of player movement and no control was touched."
        )
    }

    private fun detectMatchEnd(text: String, now: Long): IntelligenceEventDraft? {
        val strong = firstContained(text, MATCH_END_STRONG)
        if (strong != null) {
            if (!allow(IntelligenceCategory.MATCH_END, now, matchEndCooldownMs)) return null
            resetMatchState()
            return draft(
                category = IntelligenceCategory.MATCH_END,
                now = now,
                detector = "OCR match-end HUD banner",
                confidence = DetectionConfidence.HIGH,
                status = DetectionStatus.VERIFIED,
                evidence = "On-device OCR read the match-end banner \"${snippet(strong)}\". " +
                    "No game message was decoded and no control was touched."
            )
        }
        val outcome = firstContained(text, MATCH_END_OUTCOME) ?: return null
        if (!allow(IntelligenceCategory.MATCH_END, now, matchEndCooldownMs)) return null
        resetMatchState()
        return draft(
            category = IntelligenceCategory.MATCH_END,
            now = now,
            detector = "OCR match-outcome text",
            confidence = DetectionConfidence.MEDIUM,
            status = DetectionStatus.INFERRED,
            evidence = "On-device OCR read \"${snippet(outcome)}\". This may be an end-of-match " +
                "outcome screen, but the same word can appear elsewhere in the UI; no game " +
                "message was decoded."
        )
    }

    private fun detectMatchStart(text: String, now: Long): IntelligenceEventDraft? {
        val startCue = firstContained(text, START_CUES)
            ?: if (containsWord(text, "start") && containsWord(text, "match")) "start + match" else null
            ?: return null

        val clashCue = firstContained(text, CS_CUES)
        val brCue = firstContained(text, BR_CUES) ?: if (containsWord(text, "br")) "br" else null
        val clash = clashCue != null
        val br = brCue != null
        // A menu that lists both modes is ambiguous; do not guess.
        if (clash == br) return null

        val category = if (clash) {
            IntelligenceCategory.CS_MATCH_START
        } else {
            IntelligenceCategory.BR_MATCH_START
        }
        if (!allow(category, now, textCooldownMs)) return null
        val modeCue = if (clash) clashCue!! else brCue!!
        val fullModeCue = if (clash) {
            modeCue == "clash squad"
        } else {
            modeCue == "battle royale"
        }
        return draft(
            category = category,
            now = now,
            detector = "OCR match-start HUD text",
            confidence = if (fullModeCue && startCue.length > 4) {
                DetectionConfidence.HIGH
            } else {
                DetectionConfidence.MEDIUM
            },
            status = DetectionStatus.INFERRED,
            evidence = "On-device OCR read start cue \"${snippet(startCue)}\" and mode cue " +
                "\"${snippet(modeCue)}\". The text-to-mode mapping is inferred from the visible HUD; " +
                "the app did not send a matchmaking request or touch a control.",
            mode = if (clash) "CS" else "BR"
        )
    }

    private fun detectLogin(text: String, now: Long): IntelligenceEventDraft? {
        val auth = firstContained(text, AUTH_TEXT_CUES)
        if (auth != null) {
            if (!allow(IntelligenceCategory.AUTHENTICATION, now, textCooldownMs)) return null
            return draft(
                category = IntelligenceCategory.AUTHENTICATION,
                now = now,
                detector = "OCR authentication status text",
                confidence = DetectionConfidence.MEDIUM,
                status = DetectionStatus.INFERRED,
                evidence = "On-device OCR read \"${snippet(auth)}\". This identifies a visible " +
                    "authentication status, not a decoded credential or token."
            )
        }
        val login = firstContained(text, LOGIN_TEXT_CUES) ?: return null
        if (!allow(IntelligenceCategory.LOGIN, now, textCooldownMs)) return null
        return draft(
            category = IntelligenceCategory.LOGIN,
            now = now,
            detector = "OCR login text",
            confidence = DetectionConfidence.MEDIUM,
            status = DetectionStatus.INFERRED,
            evidence = "On-device OCR read \"${snippet(login)}\". The visible text suggests a login " +
                "screen or flow; no credential was read, stored or transmitted."
        )
    }

    private fun detectZone(text: String, now: Long): IntelligenceEventDraft? {
        val exact = firstContained(text, ZONE_EXACT)
        if (exact != null) {
            if (!allow(IntelligenceCategory.ZONE, now, zoneCooldownMs)) return null
            return draft(
                category = IntelligenceCategory.ZONE,
                now = now,
                detector = "OCR zone warning text",
                confidence = DetectionConfidence.HIGH,
                status = DetectionStatus.VERIFIED,
                evidence = "On-device OCR read the visible zone warning \"${snippet(exact)}\". " +
                    "No zone coordinates or game messages were decoded."
            )
        }
        val cue = firstContained(text, ZONE_CUES) ?: return null
        if (!allow(IntelligenceCategory.ZONE, now, zoneCooldownMs)) return null
        return draft(
            category = IntelligenceCategory.ZONE,
            now = now,
            detector = "OCR zone text",
            confidence = DetectionConfidence.MEDIUM,
            status = DetectionStatus.INFERRED,
            evidence = "On-device OCR read zone-related text \"${snippet(cue)}\". " +
                "The mapping to an in-match zone change is inferred from visible HUD text."
        )
    }

    private fun detectAmmo(reading: AmmoReading, now: Long): IntelligenceEventDraft? {
        if (reading.current !in 0..200 || reading.reserve !in 0..3_000) return null
        if (reading.reserve > 0 && reading.current > reading.reserve) return null
        val previous = lastAmmo
        lastAmmo = reading.current
        if (previous == null || reading.current >= previous) return null
        val delta = previous - reading.current
        if (delta !in 1..60) return null
        if (!allow(IntelligenceCategory.FIRE, now, fireCooldownMs)) return null
        return draft(
            category = IntelligenceCategory.FIRE,
            now = now,
            detector = "HUD ammo counter delta",
            confidence = DetectionConfidence.MEDIUM,
            status = DetectionStatus.INFERRED,
            evidence = "On-device OCR read the bottom-right HUD ammo counter changing from " +
                "$previous to ${reading.current} (delta $delta, reserve ${reading.reserve}). " +
                "Ammo use suggests firing but could also be an OCR misread; no game message was decoded."
        )
    }

    private fun draft(
        category: IntelligenceCategory,
        now: Long,
        detector: String,
        confidence: DetectionConfidence,
        status: DetectionStatus,
        evidence: String,
        mode: String? = null
    ): IntelligenceEventDraft = IntelligenceEventDraft(
        category = category,
        timestamp = now,
        source = IntelligenceSource.VISUAL,
        detector = detector,
        confidence = confidence,
        status = status,
        evidence = evidence,
        mode = mode
    )

    private fun allow(category: IntelligenceCategory, now: Long, cooldownMs: Long): Boolean {
        val previous = lastEmittedAt[category]
        if (previous != null && now - previous in 0 until cooldownMs) return false
        lastEmittedAt[category] = now
        return true
    }

    private fun resetMatchState() {
        lastAmmo = null
        motionStreak = 0
        lastEmittedAt.remove(IntelligenceCategory.BR_MATCH_START)
        lastEmittedAt.remove(IntelligenceCategory.CS_MATCH_START)
    }

    private fun normalize(text: String): String =
        text.lowercase(Locale.US).replace(Regex("\\s+"), " ").trim()

    private fun firstContained(text: String, cues: List<String>): String? =
        cues.firstOrNull { text.contains(it) }

    private fun containsWord(text: String, word: String): Boolean =
        Regex("(^|[^a-z0-9])${Regex.escape(word)}([^a-z0-9]|$)").containsMatchIn(text)

    private fun snippet(text: String): String =
        if (text.length <= 120) text else text.take(117) + "…"

    private fun percent(value: Double): String =
        String.format(Locale.US, "%.1f%%", value * 100.0)

    companion object {
        private val MATCH_END_STRONG = listOf(
            "booyah",
            "match ended",
            "game over",
            "better luck next time"
        )
        private val MATCH_END_OUTCOME = listOf(
            "victory",
            "defeat"
        )
        private val START_CUES = listOf(
            "start match",
            "starting match",
            "match starting",
            "match will start",
            "tap to start",
            "start game"
        )
        private val CS_CUES = listOf("clash squad", "clash squad ranked", "cs ranked", "ranked cs")
        private val BR_CUES = listOf("battle royale", "battle royale mode", "br ranked", "ranked br")
        private val AUTH_TEXT_CUES = listOf(
            "authenticating",
            "signing you in",
            "verifying account",
            "verification in progress"
        )
        private val LOGIN_TEXT_CUES = listOf(
            "log in",
            "login",
            "sign in",
            "signin",
            "guest login"
        )
        private val ZONE_EXACT = listOf("outside the safe zone", "outside safe zone")
        private val ZONE_CUES = listOf(
            "safe zone",
            "danger zone",
            "zone shrinking",
            "zone closing",
            "play zone"
        )
    }
}
