package com.ffni.inspector.ui

import android.content.Intent
import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import androidx.room.withTransaction
import com.ffni.inspector.AppContainer
import com.ffni.inspector.analysis.ConnectionDetail
import com.ffni.inspector.analysis.SessionAnalysis
import com.ffni.inspector.analysis.ImportOutcome
import com.ffni.inspector.core.Dir
import com.ffni.inspector.core.GameApp
import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.Proto
import com.ffni.inspector.core.TimelineType
import com.ffni.inspector.core.TunnelConfig
import com.ffni.inspector.data.EventEntity
import com.ffni.inspector.data.IntelligenceEventEntity
import com.ffni.inspector.data.ProtocolAgg
import com.ffni.inspector.data.SessionEntity
import com.ffni.inspector.export.ExportFormat
import com.ffni.inspector.export.ExportResult
import com.ffni.inspector.intelligence.ScreenObservationState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream

data class TimelineWindow(
    val events: List<EventEntity> = emptyList(),
    val protocols: List<ProtocolAgg> = emptyList()
)

data class DecoderTarget(
    val label: String,
    val hex: String
)

class AppViewModel(private val container: AppContainer) : ViewModel() {

    private val database = container.database
    private val controller = container.captureController
    private val settings = container.settings

    val status = controller.status
    val stats = controller.stats
    val connections = controller.connections
    val droppedEvents = controller.droppedEvents
    val limitReached = controller.limitReached

    val sessions: StateFlow<List<SessionEntity>> = database.sessionDao().observeAll()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val selectedPackages: StateFlow<Set<String>> = settings.selectedPackages
        .stateIn(viewModelScope, SharingStarted.Eagerly, emptySet())

    val maxEventsPerSession: StateFlow<Int> = settings.maxEventsPerSession
        .stateIn(viewModelScope, SharingStarted.Eagerly, 120_000)

    val recordPacketEvents: StateFlow<Boolean> = settings.recordPacketEvents
        .stateIn(viewModelScope, SharingStarted.Eagerly, true)

    val storePacketBytes: StateFlow<Boolean> = settings.storePacketBytes
        .stateIn(viewModelScope, SharingStarted.Eagerly, true)

    val overlayVisible: StateFlow<Boolean> = container.liveOverlay.visible

    val screenObservationActive: StateFlow<Boolean> = ScreenObservationState.active
    val screenObservationStatus: StateFlow<String> = ScreenObservationState.status

    private val _decoderTarget = MutableStateFlow<DecoderTarget?>(null)
    val decoderTarget: StateFlow<DecoderTarget?> = _decoderTarget.asStateFlow()

    private val _selectedSessionId = MutableStateFlow<Long?>(null)
    val selectedSessionId: StateFlow<Long?> = _selectedSessionId.asStateFlow()

    private val _selectedConnectionId = MutableStateFlow<String?>(null)
    val selectedConnectionId: StateFlow<String?> = _selectedConnectionId.asStateFlow()

    private val _importing = MutableStateFlow(false)
    val importing: StateFlow<Boolean> = _importing.asStateFlow()

    private val _games = MutableStateFlow<List<GameApp>>(emptyList())
    val games: StateFlow<List<GameApp>> = _games.asStateFlow()

    private val _message = MutableStateFlow<String?>(null)
    val message: StateFlow<String?> = _message.asStateFlow()

    private val _exporting = MutableStateFlow(false)
    val exporting: StateFlow<Boolean> = _exporting.asStateFlow()

    private val _lastExport = MutableStateFlow<ExportResult?>(null)
    val lastExport: StateFlow<ExportResult?> = _lastExport.asStateFlow()

    private val _shareRequest = MutableSharedFlow<ExportResult>(extraBufferCapacity = 1)
    val shareRequest = _shareRequest.asSharedFlow()

    private val _terminalLines = MutableStateFlow(initialTerminalLines())
    val terminalLines: StateFlow<List<String>> = _terminalLines.asStateFlow()

    private val _terminalBusy = MutableStateFlow(false)
    val terminalBusy: StateFlow<Boolean> = _terminalBusy.asStateFlow()

    init {
        refreshGames()
        viewModelScope.launch {
            sessions.collect { list ->
                val current = _selectedSessionId.value
                if (current == null || list.none { it.id == current }) {
                    _selectedSessionId.value = list.firstOrNull()?.id
                }
            }
        }
        viewModelScope.launch {
            controller.status.collect { status ->
                if (status.sessionId != 0L) {
                    _selectedSessionId.value = status.sessionId
                }
            }
        }
    }

    fun refreshGames() {
        viewModelScope.launch {
            val detected = withContext(Dispatchers.IO) { container.gamePackages.detect() }
            _games.value = detected
            val current = settings.selectedPackages.first()
            if (current.isEmpty() && detected.isNotEmpty()) {
                val default = detected.firstOrNull { it.knownVariant } ?: detected.first()
                settings.setSelectedPackages(setOf(default.packageName))
            }
        }
    }

    /** Checks VPN consent first; launches the system dialog only if required. */
    fun beginStart(launchConsent: (Intent) -> Unit) {
        if (status.value.isActive || status.value.state == com.ffni.inspector.core.CaptureState.STARTING) {
            return
        }
        if (selectedPackages.value.isEmpty()) {
            _message.value = "Select an installed Free Fire package in Settings first"
            return
        }
        val consent = controller.prepareVpnIntent()
        if (consent != null) {
            launchConsent(consent)
        } else {
            startCaptureNow()
        }
    }

    fun startCaptureNow() {
        viewModelScope.launch {
            val result = controller.startCapture(null, selectedPackages.value.toList())
            result.onFailure { error ->
                _message.value = error.message ?: "Could not start capture"
            }
        }
    }

    fun onConsentDenied() {
        _message.value = "VPN permission was not granted; capture cannot start"
    }

    fun stopCapture() = controller.stopCapture()

    fun pauseCapture() = controller.pauseCapture()

    fun resumeCapture() = controller.resumeCapture()

    fun selectSession(id: Long) {
        _selectedSessionId.value = id
        _selectedConnectionId.value = null
    }

    fun selectConnection(id: String) {
        _selectedConnectionId.value = id
    }

    // --- passive analysis -------------------------------------------------

    suspend fun analyzeSession(sessionId: Long): SessionAnalysis? = withContext(Dispatchers.IO) {
        val session = database.sessionDao().get(sessionId) ?: return@withContext null
        val events = database.eventDao().analysisEvents(sessionId)
        container.analyzer.analyze(session, events)
    }

    suspend fun connectionDetail(
        sessionId: Long,
        connectionId: String
    ): ConnectionDetail? = withContext(Dispatchers.IO) {
        val session = database.sessionDao().get(sessionId) ?: return@withContext null
        val events = database.eventDao().analysisEvents(sessionId)
        container.analyzer.connectionDetail(session, events, connectionId)
    }

    fun importSession(uri: Uri, fallbackName: String? = null) {
        if (_importing.value) return
        _importing.value = true
        viewModelScope.launch {
            runCatching {
                val text = readImportText(uri)
                when (val outcome = container.importer.parse(
                    text = text,
                    fallbackName = fallbackName?.takeIf { it.isNotBlank() } ?: "Imported session"
                )) {
                    is ImportOutcome.Failure -> error(outcome.message)
                    is ImportOutcome.Success -> {
                        val imported = outcome.imported
                        val newId = database.withTransaction {
                            val id = database.sessionDao().insert(imported.session)
                            imported.events
                                .map { it.copy(sessionId = id) }
                                .chunked(500)
                                .forEach { database.eventDao().insertAll(it) }
                            id
                        }
                        _selectedSessionId.value = newId
                        _selectedConnectionId.value = null
                        val warning = imported.warnings.firstOrNull()?.let { " $it" }.orEmpty()
                        _message.value = "Imported ${imported.events.size} events into session $newId." +
                            warning
                    }
                }
            }.onFailure { error ->
                _message.value = "Import failed: ${error.message ?: "unknown error"}"
            }
            _importing.value = false
        }
    }

    private suspend fun readImportText(uri: Uri): String = withContext(Dispatchers.IO) {
        val stream = container.contentResolver.openInputStream(uri)
            ?: error("The selected file could not be opened")
        stream.use { input ->
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(64 * 1024)
            var total = 0L
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                total += read
                if (total > MAX_IMPORT_BYTES) {
                    error("File is larger than ${MAX_IMPORT_BYTES / (1024 * 1024)} MiB")
                }
                output.write(buffer, 0, read)
            }
            output.toByteArray().toString(Charsets.UTF_8)
        }
    }

    fun clearMessage() {
        _message.value = null
    }

    fun packets(sessionId: Long, limit: Int = 600): Flow<List<EventEntity>> =
        database.eventDao().observePackets(sessionId, limit)

    fun explore(
        sessionId: Long,
        kind: String,
        protocol: String,
        direction: String,
        query: String,
        sortKey: String,
        fromTimestamp: Long,
        limit: Int = 500
    ): Flow<List<EventEntity>> = database.eventDao().observeExplore(
        sessionId = sessionId,
        kind = kind,
        protocol = protocol,
        direction = direction,
        query = query,
        sortKey = sortKey,
        fromTimestamp = fromTimestamp,
        limit = limit
    )

    fun timeline(sessionId: Long): Flow<List<EventEntity>> =
        database.eventDao().observeTimeline(sessionId)

    fun dnsEvents(sessionId: Long): Flow<List<EventEntity>> =
        database.eventDao().observeDns(sessionId, 300)

    fun intelligenceEvents(
        sessionId: Long,
        limit: Int = 500
    ): Flow<List<IntelligenceEventEntity>> =
        database.intelligenceDao().observeForSession(sessionId, limit)

    fun clearIntelligence(sessionId: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            database.intelligenceDao().deleteForSession(sessionId)
        }
    }

    fun onScreenObservationDenied() {
        _message.value = "Screen observation permission was not granted"
    }

    fun onScreenObservationNeedsCapture() {
        _message.value = "Start a capture session before enabling screen observation"
    }

    fun sessionFlow(id: Long): Flow<SessionEntity?> = database.sessionDao().observe(id)

    suspend fun timelineWindow(centerTimestamp: Long): TimelineWindow = withContext(Dispatchers.IO) {
        val sessionId = _selectedSessionId.value ?: return@withContext TimelineWindow()
        val from = centerTimestamp - 30_000L
        val to = centerTimestamp + 30_000L
        val dao = database.eventDao()
        TimelineWindow(
            events = dao.eventsBetween(sessionId, from, to, 300),
            protocols = dao.protocolAggregatesBetween(sessionId, from, to)
        )
    }

    fun addTimelineEvent(type: TimelineType, note: String) {
        val sessionId = _selectedSessionId.value
        if (sessionId == null) {
            _message.value = "Start a capture session before marking game events"
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            database.eventDao().insert(
                EventEntity(
                    sessionId = sessionId,
                    timestamp = System.currentTimeMillis(),
                    kind = Kind.GAME_EVENT,
                    protocol = Proto.GAME,
                    direction = Dir.NONE,
                    localIp = TunnelConfig.ADDRESS,
                    localPort = 0,
                    remoteIp = "-",
                    remotePort = 0,
                    sizeBytes = 0,
                    connectionId = "manual:$sessionId",
                    hostname = null,
                    state = type.wire,
                    attribution = "VERIFIED",
                    appPackage = null,
                    detail = note.ifBlank { type.label }
                )
            )
        }
    }

    fun renameSession(id: Long, newName: String) {
        val trimmed = newName.trim()
        if (trimmed.isEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            val existing = database.sessionDao().get(id) ?: return@launch
            database.sessionDao().update(existing.copy(name = trimmed))
        }
    }

    fun deleteSession(id: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            database.withTransaction {
                database.eventDao().deleteForSession(id)
                database.intelligenceDao().deleteForSession(id)
                database.sessionDao().delete(id)
            }
            if (_selectedSessionId.value == id) {
                _selectedSessionId.value = database.sessionDao().latest()?.id
            }
        }
    }

    fun deleteAllSessions() {
        viewModelScope.launch(Dispatchers.IO) {
            database.withTransaction {
                database.eventDao().deleteAll()
                database.intelligenceDao().deleteAll()
                database.sessionDao().deleteAll()
            }
            _selectedSessionId.value = null
        }
    }

    fun setSelectedPackages(packages: Set<String>) {
        viewModelScope.launch { settings.setSelectedPackages(packages) }
    }

    fun setMaxEvents(value: Int) {
        viewModelScope.launch { settings.setMaxEventsPerSession(value) }
    }

    fun setRecordPacketEvents(value: Boolean) {
        viewModelScope.launch { settings.setRecordPacketEvents(value) }
    }

    fun setStorePacketBytes(value: Boolean) {
        viewModelScope.launch { settings.setStorePacketBytes(value) }
    }

    // --- live popup ---

    fun showOverlay() {
        if (!container.liveOverlay.show()) {
            _message.value = "Allow 'Display over other apps' to use the live popup"
        }
    }

    fun hideOverlay() {
        container.liveOverlay.hide()
    }

    fun onOverlayPermissionDenied() {
        _message.value = "Overlay permission was not granted"
    }

    // --- packet decoder ---

    fun openDecoder(label: String, hex: String?) {
        _decoderTarget.value = DecoderTarget(label, hex.orEmpty())
    }

    fun clearDecoder() {
        _decoderTarget.value = null
    }

    fun export(format: ExportFormat, shareAfter: Boolean = false) {
        val sessionId = _selectedSessionId.value
        if (sessionId == null) {
            _message.value = "No capture session selected"
            return
        }
        if (_exporting.value) return
        _exporting.value = true
        viewModelScope.launch {
            runCatching { container.exportManager.exportSession(sessionId, format) }
                .onSuccess { result ->
                    _lastExport.value = result
                    _message.value = "Exported ${result.displayName} (${result.sizeLabel})"
                    if (shareAfter) _shareRequest.tryEmit(result)
                }
                .onFailure { error ->
                    _message.value = "Export failed: ${error.message ?: "unknown error"}"
                }
            _exporting.value = false
        }
    }

    fun runTerminalCommand(rawInput: String) {
        val command = rawInput.trim()
        if (command.isEmpty() || _terminalBusy.value) return
        if (command.equals("clear", ignoreCase = true)) {
            _terminalLines.value = listOf("ffni> clear", "(terminal cleared)")
            return
        }
        _terminalLines.update { lines -> (lines + "ffni> $command").takeLast(MAX_TERMINAL_LINES) }
        viewModelScope.launch {
            _terminalBusy.value = true
            val output = container.terminal.execute(command, _selectedSessionId.value)
            _terminalLines.update { lines -> (lines + output).takeLast(MAX_TERMINAL_LINES) }
            _terminalBusy.value = false
        }
    }

    fun clearTerminal() {
        _terminalLines.value = listOf("ffni> clear", "(terminal cleared)")
    }

    class Factory(private val container: AppContainer) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            require(modelClass.isAssignableFrom(AppViewModel::class.java)) {
                "Unknown ViewModel class: ${modelClass.name}"
            }
            return AppViewModel(container) as T
        }
    }

    companion object {
        private const val MAX_TERMINAL_LINES = 800
        private const val MAX_IMPORT_BYTES = 32L * 1024L * 1024L

        private fun initialTerminalLines(): List<String> = listOf(
            "FFNI diagnostic console v1.0",
            "Capture metadata only. No payload decryption, no shell access.",
            "Type 'help' for commands.",
            ""
        )
    }
}
