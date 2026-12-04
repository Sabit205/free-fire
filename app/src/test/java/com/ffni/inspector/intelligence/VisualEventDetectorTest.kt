package com.ffni.inspector.intelligence

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VisualEventDetectorTest {

    private fun detector() = VisualEventDetector()

    @Test
    fun matchEndBannerIsVerifiedVisualEvent() {
        val drafts = detector().onOcrText("BOOYAH!", null, 1_000L)
        assertEquals(1, drafts.size)
        val draft = drafts.single()
        assertEquals(IntelligenceCategory.MATCH_END, draft.category)
        assertEquals(IntelligenceSource.VISUAL, draft.source)
        assertEquals(DetectionStatus.VERIFIED, draft.status)
        assertEquals(DetectionConfidence.HIGH, draft.confidence)
        assertTrue(draft.evidence.contains("No game message was decoded"))
    }

    @Test
    fun ambiguousModeCuesDoNotProduceMatchStart() {
        val drafts = detector().onOcrText(
            "start match battle royale clash squad",
            null,
            2_000L
        )
        assertTrue(
            drafts.none {
                it.category == IntelligenceCategory.BR_MATCH_START ||
                    it.category == IntelligenceCategory.CS_MATCH_START
            }
        )
    }

    @Test
    fun battleRoyaleStartProducesBrMatchStart() {
        val drafts = detector().onOcrText("start match battle royale", null, 3_000L)
        val draft = drafts.single { it.category == IntelligenceCategory.BR_MATCH_START }
        assertEquals("BR", draft.mode)
        assertEquals(DetectionStatus.INFERRED, draft.status)
        assertTrue(draft.evidence.contains("did not send a matchmaking request"))
    }

    @Test
    fun clashSquadStartProducesCsMatchStart() {
        val drafts = detector().onOcrText("clash squad ranked start match", null, 4_000L)
        val draft = drafts.single { it.category == IntelligenceCategory.CS_MATCH_START }
        assertEquals("CS", draft.mode)
    }

    @Test
    fun safeZoneWarningIsVerified() {
        val drafts = detector().onOcrText("you are outside the safe zone", null, 5_000L)
        val draft = drafts.single { it.category == IntelligenceCategory.ZONE }
        assertEquals(DetectionStatus.VERIFIED, draft.status)
        assertEquals(DetectionConfidence.HIGH, draft.confidence)
    }

    @Test
    fun authenticationTextIsInferred() {
        val drafts = detector().onOcrText("verifying account", null, 6_000L)
        val draft = drafts.single { it.category == IntelligenceCategory.AUTHENTICATION }
        assertEquals(DetectionStatus.INFERRED, draft.status)
        assertTrue(draft.evidence.contains("not a decoded credential"))
    }

    @Test
    fun loginTextIsInferred() {
        val drafts = detector().onOcrText("log in with guest account", null, 7_000L)
        val draft = drafts.single { it.category == IntelligenceCategory.LOGIN }
        assertEquals(DetectionStatus.INFERRED, draft.status)
        assertTrue(draft.evidence.contains("no credential was read"))
    }

    @Test
    fun ammoDropProducesInferredFire() {
        val detector = detector()
        assertTrue(detector.onOcrText("", AmmoReading(30, 120), 10_000L).isEmpty())
        val drafts = detector.onOcrText("", AmmoReading(20, 120), 11_000L)
        val draft = drafts.single { it.category == IntelligenceCategory.FIRE }
        assertEquals(DetectionStatus.INFERRED, draft.status)
        assertEquals(DetectionConfidence.MEDIUM, draft.confidence)
        assertTrue(draft.evidence.contains("could also be an OCR misread"))
    }

    @Test
    fun ammoIncreaseDoesNotProduceFire() {
        val detector = detector()
        detector.onOcrText("", AmmoReading(10, 120), 20_000L)
        assertTrue(detector.onOcrText("", AmmoReading(30, 120), 21_000L).isEmpty())
    }

    @Test
    fun motionRequiresConsecutiveFrames() {
        val detector = detector()
        assertNull(detector.onMotion(0.5, 30_000L))
        val draft = detector.onMotion(0.5, 31_000L)
        assertEquals(IntelligenceCategory.MOVEMENT, draft?.category)
        assertEquals(DetectionStatus.INFERRED, draft?.status)
        assertNull(detector.onMotion(0.5, 32_000L))
    }

    @Test
    fun lowMotionProducesNoEvent() {
        assertNull(detector().onMotion(0.01, 40_000L))
    }

    @Test
    fun emptyTextProducesNoEvent() {
        assertTrue(detector().onOcrText("   ", null, 50_000L).isEmpty())
    }
}
