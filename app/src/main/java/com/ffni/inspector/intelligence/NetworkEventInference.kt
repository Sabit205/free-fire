package com.ffni.inspector.intelligence

import com.ffni.inspector.core.Kind
import com.ffni.inspector.data.EventEntity
import java.util.Locale

/**
 * Conservative hostname/SNI inference for the two categories that are even
 * partially observable in encrypted network metadata: LOGIN and
 * AUTHENTICATION.
 *
 * It never derives BR/CS match starts, FIRE, MOVEMENT, ZONE or MATCH_END from
 * encrypted traffic, because those cannot be established from DNS/TCP/UDP/TLS
 * metadata. Results are always marked INFERRED and the evidence names the
 * hostname and matched keyword.
 */
class NetworkEventInference(
    private val cooldownMs: Long = 60_000L
) {
    private val lastEmittedAt = mutableMapOf<String, Long>()

    fun reset() {
        lastEmittedAt.clear()
    }

    fun inspect(event: EventEntity): IntelligenceEventDraft? {
        val hostname = when {
            event.kind == Kind.DNS && event.state == "QUERY" -> event.hostname
            event.kind == Kind.TLS && event.state == "CLIENT_HELLO" -> event.hostname
            else -> null
        }?.trim()?.trimEnd('.')?.takeIf { it.isNotEmpty() } ?: return null

        val normalized = hostname.lowercase(Locale.US)
        val match = classify(normalized) ?: return null
        val key = "${match.category.wire}:$normalized"
        val previous = lastEmittedAt[key]
        if (previous != null && event.timestamp - previous in 0 until cooldownMs) {
            return null
        }
        lastEmittedAt[key] = event.timestamp

        val sourceLabel = if (event.kind == Kind.DNS) "DNS hostname" else "TLS ClientHello SNI"
        return IntelligenceEventDraft(
            category = match.category,
            timestamp = event.timestamp,
            source = IntelligenceSource.NETWORK,
            detector = "$sourceLabel keyword '${match.token}'",
            confidence = if (match.exact) {
                DetectionConfidence.HIGH
            } else {
                DetectionConfidence.MEDIUM
            },
            status = DetectionStatus.INFERRED,
            evidence = "$sourceLabel '$hostname' matched '${match.token}'. " +
                "The encrypted payload was not decoded; this is a hostname-based inference, " +
                "not a confirmed login or authentication exchange."
        )
    }

    private fun classify(hostname: String): Match? {
        val labels = hostname.split('.', '-', '_')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        if (labels.isEmpty()) return null

        matchToken(labels, AUTH_TOKENS)?.let {
            return Match(IntelligenceCategory.AUTHENTICATION, it.token, it.exact)
        }
        matchToken(labels, LOGIN_TOKENS)?.let {
            return Match(IntelligenceCategory.LOGIN, it.token, it.exact)
        }
        return null
    }

    private fun matchToken(labels: List<String>, tokens: List<String>): TokenMatch? {
        for (token in tokens) {
            for (label in labels) {
                if (label == token) return TokenMatch(token, exact = true)
            }
            for (label in labels) {
                if (label.startsWith(token) || label.endsWith(token)) {
                    return TokenMatch(token, exact = false)
                }
            }
        }
        return null
    }

    private data class Match(
        val category: IntelligenceCategory,
        val token: String,
        val exact: Boolean
    )

    private data class TokenMatch(val token: String, val exact: Boolean)

    companion object {
        private val AUTH_TOKENS = listOf(
            "oauth", "auth", "token", "verify", "verification", "identity", "session"
        )
        private val LOGIN_TOKENS = listOf(
            "login", "signin", "passport", "account", "guest", "facebook", "google", "vk", "apple"
        )
    }
}
