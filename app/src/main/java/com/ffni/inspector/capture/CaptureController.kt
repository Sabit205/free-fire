package com.ffni.inspector.capture

import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.ffni.inspector.core.CaptureState
import com.ffni.inspector.core.CaptureStatus
import com.ffni.inspector.core.ConnectionSnapshot
import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.SessionStatus
import com.ffni.inspector.core.StatsSnapshot
import com.ffni.inspector.data.AppDatabase
import com.ffni.inspector.data.EventEntity
import com.ffni.inspector.data.SessionEntity
import com.ffni.inspector.data.SettingsStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Single source of truth for capture state. The VPN service pushes tunnel
 * events here; the UI observes StateFlows. Events are batched into Room so
 * high packet rates do not block the UI or the tunnel thread.
 */
class CaptureController(
    private val context: Context,
    private val database: AppDatabase,
    private val settings: SettingsStore,
    private val gamePackages: GamePackages
) : EngineSink {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val eventChannel = Channel<EventEntity>(8192)

    /**
     * Low-volume side channel for live intelligence. Only hostname-bearing
     * metadata (DNS and TLS) is forwarded so a packet flood cannot evict the
     * login/authentication cues that the visual/network HUD needs.
     */
    private val _liveEvents = MutableSharedFlow<EventEntity>(
        extraBufferCapacity = 256,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )
    val liveEvents = _liveEvents.asSharedFlow()

    private val _status = MutableStateFlow(CaptureStatus())
    val status: StateFlow<CaptureStatus> = _status.asStateFlow()

    private val _stats = MutableStateFlow(StatsSnapshot())
    val stats: StateFlow<StatsSnapshot> = _stats.asStateFlow()

    private val _connections = MutableStateFlow<List<ConnectionSnapshot>>(emptyList())
    val connections: StateFlow<List<ConnectionSnapshot>> = _connections.asStateFlow()

    private val _droppedEvents = MutableStateFlow(0L)
    val droppedEvents: StateFlow<Long> = _droppedEvents.asStateFlow()

    private val _limitReached = MutableStateFlow(false)
    val limitReached: StateFlow<Boolean> = _limitReached.asStateFlow()

    private val acceptedEvents = AtomicLong()
    private val droppedCount = AtomicLong()
    private val finalizing = AtomicBoolean(false)
    private val pauseRequested = AtomicBoolean(false)
    private val limitFlag = AtomicBoolean(false)
    private val stopRequested = AtomicBoolean(false)

    @Volatile private var sessionId: Long = 0L
    @Volatile private var maxEvents: Int = SettingsStore.DEFAULT_MAX_EVENTS
    @Volatile private var flushJob: Job? = null

    val sessionDao get() = database.sessionDao()
    val eventDao get() = database.eventDao()

    fun prepareVpnIntent(): Intent? = VpnService.prepare(context)

    fun detectGames() = gamePackages.detect()

    /**
     * Creates the session row and launches the foreground VPN service.
     * Call only after the user has granted VPN consent.
     */
    suspend fun startCapture(customName: String?, packages: List<String>): Result<Unit> {
        val current = _status.value
        if (current.state != CaptureState.IDLE) {
            return Result.failure(IllegalStateException("Capture is already active"))
        }
        val installed = packages.filter { gamePackages.isInstalled(it) }
        if (installed.isEmpty()) {
            return Result.failure(
                IllegalStateException("No supported Free Fire package is installed or selected")
            )
        }

        val captureSettings = settings.snapshot()
        maxEvents = captureSettings.maxEventsPerSession
        val now = System.currentTimeMillis()
        val name = customName?.trim()?.takeIf { it.isNotEmpty() } ?: defaultSessionName()
        val id = try {
            sessionDao.insert(
                SessionEntity(
                    name = name,
                    startedAt = now,
                    packages = installed.joinToString(","),
                    status = SessionStatus.RUNNING
                )
            )
        } catch (t: Throwable) {
            return Result.failure(t)
        }

        sessionId = id
        acceptedEvents.set(0L)
        droppedCount.set(0L)
        finalizing.set(false)
        pauseRequested.set(false)
        limitFlag.set(false)
        stopRequested.set(false)
        _droppedEvents.value = 0L
        _limitReached.value = false
        _stats.value = StatsSnapshot(startedAt = now)
        _connections.value = emptyList()
        _status.value = CaptureStatus(
            state = CaptureState.STARTING,
            sessionId = id,
            sessionName = name,
            startedAt = now,
            packages = installed
        )
        startFlushLoop()

        return try {
            val intent = Intent(context, InspectorVpnService::class.java)
                .setAction(InspectorVpnService.ACTION_START)
                .putExtra(InspectorVpnService.EXTRA_SESSION_ID, id)
                .putExtra(InspectorVpnService.EXTRA_PACKAGES, installed.toTypedArray())
                .putExtra(
                    InspectorVpnService.EXTRA_MAX_EVENTS,
                    captureSettings.maxEventsPerSession
                )
                .putExtra(
                    InspectorVpnService.EXTRA_RECORD_PACKETS,
                    captureSettings.recordPacketEvents
                )
                .putExtra(
                    InspectorVpnService.EXTRA_STORE_PACKET_BYTES,
                    captureSettings.storePacketBytes
                )
            ContextCompat.startForegroundService(context, intent)
            Result.success(Unit)
        } catch (t: Throwable) {
            scope.launch { finalizeSession("Could not start capture: ${t.message}", failed = true) }
            Result.failure(t)
        }
    }

    fun pauseCapture() {
        if (_status.value.state != CaptureState.RUNNING) return
        pauseRequested.set(true)
        _status.value = _status.value.copy(state = CaptureState.PAUSED)
    }

    fun resumeCapture() {
        if (_status.value.state != CaptureState.PAUSED) return
        pauseRequested.set(false)
        _status.value = _status.value.copy(state = CaptureState.RUNNING)
    }

    fun stopCapture() {
        val current = _status.value
        if (!current.isActive && current.state != CaptureState.STARTING) return
        stopRequested.set(true)
        _status.value = current.copy(state = CaptureState.STOPPING)
        val intent = Intent(context, InspectorVpnService::class.java)
            .setAction(InspectorVpnService.ACTION_STOP)
        runCatching { context.startService(intent) }
            .onFailure { scope.launch { finalizeSession("Capture stopped", failed = false) } }
    }

    fun onEngineReady() {
        val current = _status.value
        if (current.state == CaptureState.STARTING) {
            _status.value = current.copy(
                state = if (pauseRequested.get()) CaptureState.PAUSED else CaptureState.RUNNING
            )
        }
    }

    fun onEngineFailed(message: String) {
        scope.launch { finalizeSession(message, failed = true) }
    }

    fun onEngineTerminated(reason: String) {
        scope.launch {
            finalizeSession(
                reason,
                failed = _status.value.state == CaptureState.STARTING
            )
        }
    }

    // --- EngineSink ---

    override fun isRecording(): Boolean =
        _status.value.state == CaptureState.RUNNING && !limitFlag.get()

    override fun onEvent(event: EventEntity) {
        if (!isRecording()) return
        if (acceptedEvents.get() >= maxEvents) {
            markLimitReached()
            return
        }
        if (eventChannel.trySend(event).isFailure) {
            droppedCount.incrementAndGet()
            _droppedEvents.value = droppedCount.get()
            return
        }
        acceptedEvents.incrementAndGet()
        if (event.kind == Kind.DNS || event.kind == Kind.TLS) {
            _liveEvents.tryEmit(event)
        }
    }

    override fun onStatsUpdated(stats: StatsSnapshot) {
        _stats.value = stats
    }

    override fun onConnectionsUpdated(connections: List<ConnectionSnapshot>) {
        _connections.value = connections
    }

    // --- internals ---

    private fun markLimitReached() {
        if (limitFlag.compareAndSet(false, true)) {
            _limitReached.value = true
        }
    }

    private fun startFlushLoop() {
        flushJob?.cancel()
        flushJob = scope.launch {
            var batch = ArrayList<EventEntity>(256)
            while (isActive) {
                val first = withTimeoutOrNull(250) { eventChannel.receive() }
                if (first != null) batch.add(first)
                while (batch.size < 256) {
                    val next = eventChannel.tryReceive().getOrNull() ?: break
                    batch.add(next)
                }
                if (batch.isNotEmpty()) {
                    runCatching { eventDao.insertAll(batch) }
                    batch = ArrayList(256)
                }
            }
        }
    }

    private suspend fun finalizeSession(message: String, failed: Boolean) {
        if (!finalizing.compareAndSet(false, true)) return
        val id = sessionId
        flushJob?.cancel()
        if (id == 0L) {
            _status.value = CaptureStatus(CaptureState.IDLE, message = message)
            finalizing.set(false)
            return
        }

        // Drain anything accepted but not yet written.
        while (true) {
            val event = eventChannel.tryReceive().getOrNull() ?: break
            runCatching { eventDao.insert(event) }
        }

        runCatching {
            val existing = sessionDao.get(id)
            if (existing != null) {
                val stats = _stats.value
                val storedPackets = runCatching { eventDao.packetCount(id) }.getOrDefault(0L)
                val storedBytes = runCatching { eventDao.totalPacketBytes(id) }.getOrDefault(0L)
                val finalStatus = when {
                    failed -> SessionStatus.FAILED
                    stopRequested.get() -> SessionStatus.COMPLETED
                    else -> SessionStatus.INTERRUPTED
                }
                sessionDao.update(
                    existing.copy(
                        endedAt = System.currentTimeMillis(),
                        status = finalStatus,
                        packetCount = maxOf(stats.totalPackets, storedPackets),
                        byteCount = if (stats.totalBytes > 0L) stats.totalBytes else storedBytes,
                        uploadBytes = stats.uploadBytes,
                        downloadBytes = stats.downloadBytes,
                        eventCount = acceptedEvents.get()
                    )
                )
            }
        }

        _status.value = CaptureStatus(
            state = CaptureState.IDLE,
            message = message
        )
        _stats.value = StatsSnapshot()
        _connections.value = emptyList()
        sessionId = 0L
        pauseRequested.set(false)
        limitFlag.set(false)
        stopRequested.set(false)
        _limitReached.value = false
        acceptedEvents.set(0L)
        finalizing.set(false)
    }

    private fun defaultSessionName(): String {
        val formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm", Locale.US)
        return "Session ${LocalDateTime.now().format(formatter)}"
    }
}
