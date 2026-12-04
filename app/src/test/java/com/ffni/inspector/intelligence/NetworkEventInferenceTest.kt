package com.ffni.inspector.intelligence

import com.ffni.inspector.core.Attribution
import com.ffni.inspector.core.Dir
import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.Proto
import com.ffni.inspector.data.EventEntity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkEventInferenceTest {

    private fun inference() = NetworkEventInference(cooldownMs = 60_000L)

    @Test
    fun dnsLoginHostnameProducesInferredLogin() {
        val draft = requireNotNull(
            inference().inspect(
                event(Kind.DNS, "QUERY", "login.freefire.example", timestamp = 1_000L)
            )
        )
        assertEquals(IntelligenceCategory.LOGIN, draft.category)
        assertEquals(IntelligenceSource.NETWORK, draft.source)
        assertEquals(DetectionStatus.INFERRED, draft.status)
        assertEquals(DetectionConfidence.HIGH, draft.confidence)
        assertTrue(draft.evidence.contains("not a confirmed login"))
        assertTrue(draft.evidence.contains("encrypted payload was not decoded"))
    }

    @Test
    fun tlsSniAuthHostnameProducesInferredAuthentication() {
        val draft = requireNotNull(
            inference().inspect(
                event(Kind.TLS, "CLIENT_HELLO", "auth.freefire.example", timestamp = 2_000L)
            )
        )
        assertEquals(IntelligenceCategory.AUTHENTICATION, draft.category)
        assertEquals(IntelligenceSource.NETWORK, draft.source)
        assertEquals(DetectionStatus.INFERRED, draft.status)
        assertTrue(draft.evidence.contains("TLS ClientHello SNI"))
    }

    @Test
    fun partialKeywordMatchIsMediumConfidence() {
        val draft = requireNotNull(
            inference().inspect(
                event(Kind.DNS, "QUERY", "oauth2.example.com", timestamp = 3_000L)
            )
        )
        assertEquals(IntelligenceCategory.AUTHENTICATION, draft.category)
        assertEquals(DetectionConfidence.MEDIUM, draft.confidence)
    }

    @Test
    fun unmatchedHostnameProducesNoEvent() {
        assertNull(
            inference().inspect(
                event(Kind.DNS, "QUERY", "cdn.freefire.example", timestamp = 4_000L)
            )
        )
    }

    @Test
    fun packetAndNonClientHelloEventsAreIgnored() {
        assertNull(
            inference().inspect(
                event(Kind.PACKET, "QUERY", "login.freefire.example", timestamp = 5_000L)
            )
        )
        assertNull(
            inference().inspect(
                event(Kind.TLS, "SERVER_HELLO", "auth.freefire.example", timestamp = 5_100L)
            )
        )
    }

    @Test
    fun repeatedHostnameIsSuppressedByCooldown() {
        val inference = inference()
        assertNotNull(
            inference.inspect(
                event(Kind.DNS, "QUERY", "login.freefire.example", timestamp = 10_000L)
            )
        )
        assertNull(
            inference.inspect(
                event(Kind.DNS, "QUERY", "login.freefire.example", timestamp = 20_000L)
            )
        )
        assertNotNull(
            inference.inspect(
                event(Kind.DNS, "QUERY", "login.freefire.example", timestamp = 80_000L)
            )
        )
    }

    @Test
    fun resetClearsCooldownState() {
        val inference = inference()
        assertNotNull(
            inference.inspect(
                event(Kind.DNS, "QUERY", "login.freefire.example", timestamp = 10_000L)
            )
        )
        inference.reset()
        assertNotNull(
            inference.inspect(
                event(Kind.DNS, "QUERY", "login.freefire.example", timestamp = 11_000L)
            )
        )
    }

    private fun event(
        kind: String,
        state: String,
        hostname: String?,
        timestamp: Long
    ): EventEntity = EventEntity(
        sessionId = 7L,
        timestamp = timestamp,
        kind = kind,
        protocol = if (kind == Kind.DNS) Proto.DNS else Proto.TLS,
        direction = Dir.OUT,
        localIp = "10.215.173.2",
        localPort = 40_000,
        remoteIp = "1.2.3.4",
        remotePort = 443,
        sizeBytes = 100,
        connectionId = "test-connection",
        hostname = hostname,
        state = state,
        attribution = Attribution.VERIFIED,
        appPackage = "com.dts.freefireth",
        detail = "test event"
    )
}
