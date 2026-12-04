package com.ffni.inspector.intelligence

import android.content.Context
import com.ffni.inspector.capture.CaptureController
import com.ffni.inspector.core.CaptureState
import com.ffni.inspector.data.AppDatabase
import com.ffni.inspector.data.IntelligenceEventEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * Application-scoped coordinator that receives DNS/TLS events and visual
 * detections, persists them, and keeps a small recent list for the live HUD
 * and the floating overlay.
 *
 * The two sources never share a record: [IntelligenceEventDraft.source] is
 * stored verbatim and the UI renders separate network and visual sections.
 */
class LiveIntelligenceEngine(
    private val context: Context,
    private val database: AppDatabase,
    private val captureController: CaptureController
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val networkInference = NetworkEventInference()

    private val _recent = MutableStateFlow<List<IntelligenceEventEntity>>(emptyList())
    val recent: StateFlow<List<IntelligenceEventEntity>> = _recent.asStateFlow()

    @Volatile
    private var sessionId: Long = 0L

    init {
        scope.launch {
            captureController.status.collect { status ->
                if (status.sessionId != sessionId) {
                    sessionId = status.sessionId
                    networkInference.reset()
                    _recent.value = emptyList()
                }
                if (status.state == CaptureState.IDLE && ScreenObservationState.active.value) {
                    ScreenObservationService.stop(context)
                }
            }
        }
        scope.launch {
            captureController.liveEvents.collect { event ->
                val draft = networkInference.inspect(event) ?: return@collect
                persist(event.sessionId, draft)
            }
        }
    }

    /**
     * Called by [ScreenObservationService] on OCR/motion detection. Visual
     * records are only stored while a capture session is actively recording,
     * so they always have a real session and timestamp to attach to.
     */
    fun onVisualDetection(draft: IntelligenceEventDraft) {
        val status = captureController.status.value
        if (status.sessionId == 0L || status.state != CaptureState.RUNNING) return
        persist(status.sessionId, draft)
    }

    fun clearSession(targetSessionId: Long) {
        scope.launch {
            database.intelligenceDao().deleteForSession(targetSessionId)
            if (targetSessionId == sessionId) _recent.value = emptyList()
        }
    }

    private fun persist(targetSessionId: Long, draft: IntelligenceEventDraft) {
        scope.launch {
            val entity = draft.toEntity(targetSessionId)
            val id = database.intelligenceDao().insert(entity)
            if (targetSessionId == sessionId) {
                _recent.update { current ->
                    (listOf(entity.copy(id = id)) + current).take(MAX_RECENT)
                }
            }
        }
    }

    private fun IntelligenceEventDraft.toEntity(targetSessionId: Long) =
        IntelligenceEventEntity(
            sessionId = targetSessionId,
            timestamp = timestamp,
            category = category.wire,
            source = source.wire,
            detector = detector,
            confidence = confidence.wire,
            status = status.wire,
            evidence = evidence,
            mode = mode
        )

    companion object {
        private const val MAX_RECENT = 8
    }
}
