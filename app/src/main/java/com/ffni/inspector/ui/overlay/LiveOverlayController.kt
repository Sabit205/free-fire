package com.ffni.inspector.ui.overlay

import android.content.Context
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.ffni.inspector.capture.CaptureController
import com.ffni.inspector.core.CaptureState
import com.ffni.inspector.core.CaptureStatus
import com.ffni.inspector.core.ConnectionSnapshot
import com.ffni.inspector.core.StatsSnapshot
import com.ffni.inspector.core.formatBytes
import com.ffni.inspector.core.formatDuration
import com.ffni.inspector.core.formatTime
import com.ffni.inspector.data.IntelligenceEventEntity
import com.ffni.inspector.intelligence.DetectionConfidence
import com.ffni.inspector.intelligence.DetectionStatus
import com.ffni.inspector.intelligence.IntelligenceCategory
import com.ffni.inspector.intelligence.IntelligenceSource
import com.ffni.inspector.intelligence.LiveIntelligenceEngine
import com.ffni.inspector.intelligence.ScreenObservationState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch

/**
 * Draggable, resizable system overlay showing live capture statistics.
 *
 * Uses a classic View hierarchy rather than Compose: an overlay window has no
 * Activity lifecycle or SavedStateRegistry, which is exactly the kind of view
 * Compose needs. Keeping it to TextView/LinearLayout also keeps updates cheap
 * while the game is in the foreground.
 */
class LiveOverlayController(
    private val context: Context,
    private val captureController: CaptureController,
    private val liveIntelligence: LiveIntelligenceEngine
) {

    private data class Frame(
        val status: CaptureStatus,
        val stats: StatsSnapshot,
        val connections: List<ConnectionSnapshot>,
        val dropped: Long,
        val intelligence: List<IntelligenceEventEntity>,
        val visualObservationActive: Boolean,
        val now: Long
    )

    private val windowManager =
        context.getSystemService(Context.WINDOW_SERVICE) as WindowManager
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val mainHandler = Handler(Looper.getMainLooper())
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _visible = MutableStateFlow(false)
    val visible: StateFlow<Boolean> = _visible.asStateFlow()

    private var root: FrameLayout? = null
    private var params: WindowManager.LayoutParams? = null
    private var header: TextView? = null
    private var body: TextView? = null
    private var renderJob: Job? = null

    fun canDrawOverlays(): Boolean = Settings.canDrawOverlays(context)

    /**
     * Shows or hides the overlay. Returns the new visibility state, or false
     * when "Display over other apps" permission is missing.
     */
    fun toggle(): Boolean {
        if (_visible.value) {
            hide()
            return false
        }
        return show()
    }

    fun show(): Boolean {
        if (!canDrawOverlays()) return false
        if (Looper.myLooper() != Looper.getMainLooper()) {
            mainHandler.post { show() }
            return true
        }
        if (root != null) return true

        val view = buildView()
        val screenWidth = context.resources.displayMetrics.widthPixels
        val screenHeight = context.resources.displayMetrics.heightPixels
        val width = prefs.getInt(KEY_WIDTH, dp(300))
            .coerceIn(dp(MIN_WIDTH_DP), screenWidth)
        val height = prefs.getInt(KEY_HEIGHT, dp(250))
            .coerceIn(dp(MIN_HEIGHT_DP), screenHeight)

        val layoutParams = WindowManager.LayoutParams(
            width,
            height,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = prefs.getInt(KEY_X, dp(12))
            y = prefs.getInt(KEY_Y, dp(96))
        }
        clampPosition(layoutParams, screenWidth, screenHeight)

        return try {
            windowManager.addView(view, layoutParams)
            root = view
            params = layoutParams
            _visible.value = true
            startRendering()
            true
        } catch (_: Throwable) {
            runCatching { windowManager.removeView(view) }
            root = null
            params = null
            false
        }
    }

    fun hide() {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            mainHandler.post { hide() }
            return
        }
        renderJob?.cancel()
        renderJob = null
        root?.let { view -> runCatching { windowManager.removeView(view) } }
        root = null
        params = null
        header = null
        body = null
        _visible.value = false
    }

    fun destroy() {
        hide()
        scope.cancel()
    }

    // --- view construction ---

    private fun buildView(): FrameLayout {
        val root = FrameLayout(context).apply {
            background = GradientDrawable().apply {
                setColor(BACKGROUND)
                cornerRadius = 12f * context.resources.displayMetrics.density
                setStroke((1f * context.resources.displayMetrics.density).toInt(), BORDER)
            }
            elevation = 12f * context.resources.displayMetrics.density
        }

        val column = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(10), dp(8), dp(10), dp(6))
        }

        val titleRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }

        header = TextView(context).apply {
            text = "○ FFNI LIVE"
            setTextColor(MUTED)
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            isSingleLine = true
        }
        val close = TextView(context).apply {
            text = "✕"
            setTextColor(MUTED)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            setPadding(dp(10), dp(1), dp(2), dp(3))
            isClickable = true
            setOnClickListener { hide() }
        }
        titleRow.addView(
            header,
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        )
        titleRow.addView(close)

        body = TextView(context).apply {
            setTextColor(TEXT)
            typeface = Typeface.MONOSPACE
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
            setLineSpacing(0f, 1.08f)
            setPadding(0, dp(6), 0, 0)
            text = "waiting for capture…"
        }

        val scroll = ScrollView(context).apply {
            isFillViewport = true
            overScrollMode = View.OVER_SCROLL_NEVER
            addView(
                body,
                FrameLayout.LayoutParams(
                    FrameLayout.LayoutParams.MATCH_PARENT,
                    FrameLayout.LayoutParams.WRAP_CONTENT
                )
            )
        }

        column.addView(titleRow)
        column.addView(
            scroll,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        )
        root.addView(
            column,
            FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        )

        val resizeHandle = TextView(context).apply {
            text = "◢"
            setTextColor(PRIMARY)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            gravity = Gravity.BOTTOM or Gravity.END
            setPadding(0, 0, dp(5), dp(2))
            contentDescription = "Resize live popup"
        }
        root.addView(
            resizeHandle,
            FrameLayout.LayoutParams(dp(34), dp(34), Gravity.BOTTOM or Gravity.END)
        )

        attachDrag(titleRow, root)
        attachResize(resizeHandle, root)
        return root
    }

    // --- drag / resize ---

    private fun attachDrag(handle: View, root: View) {
        var startX = 0
        var startY = 0
        var downRawX = 0f
        var downRawY = 0f

        handle.setOnTouchListener { _, event ->
            val layoutParams = params ?: return@setOnTouchListener false
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    startX = layoutParams.x
                    startY = layoutParams.y
                    downRawX = event.rawX
                    downRawY = event.rawY
                    true
                }

                MotionEvent.ACTION_MOVE -> {
                    layoutParams.x = (startX + (event.rawX - downRawX)).toInt()
                    layoutParams.y = (startY + (event.rawY - downRawY)).toInt()
                    clampPosition(
                        layoutParams,
                        context.resources.displayMetrics.widthPixels,
                        context.resources.displayMetrics.heightPixels
                    )
                    runCatching { windowManager.updateViewLayout(root, layoutParams) }
                    true
                }

                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    saveGeometry(layoutParams)
                    true
                }

                else -> false
            }
        }
    }

    private fun attachResize(handle: View, root: View) {
        var startWidth = 0
        var startHeight = 0
        var downRawX = 0f
        var downRawY = 0f

        handle.setOnTouchListener { _, event ->
            val layoutParams = params ?: return@setOnTouchListener false
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    startWidth = layoutParams.width
                    startHeight = layoutParams.height
                    downRawX = event.rawX
                    downRawY = event.rawY
                    true
                }

                MotionEvent.ACTION_MOVE -> {
                    val screenWidth = context.resources.displayMetrics.widthPixels
                    val screenHeight = context.resources.displayMetrics.heightPixels
                    val maxWidth = (screenWidth - layoutParams.x).coerceAtLeast(dp(MIN_WIDTH_DP))
                    val maxHeight = (screenHeight - layoutParams.y).coerceAtLeast(dp(MIN_HEIGHT_DP))
                    layoutParams.width = (startWidth + (event.rawX - downRawX)).toInt()
                        .coerceIn(dp(MIN_WIDTH_DP), maxWidth)
                    layoutParams.height = (startHeight + (event.rawY - downRawY)).toInt()
                        .coerceIn(dp(MIN_HEIGHT_DP), maxHeight)
                    runCatching { windowManager.updateViewLayout(root, layoutParams) }
                    true
                }

                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    saveGeometry(layoutParams)
                    true
                }

                else -> false
            }
        }
    }

    private fun clampPosition(
        layoutParams: WindowManager.LayoutParams,
        screenWidth: Int,
        screenHeight: Int
    ) {
        val maxX = (screenWidth - layoutParams.width).coerceAtLeast(0)
        val maxY = (screenHeight - layoutParams.height).coerceAtLeast(0)
        layoutParams.x = layoutParams.x.coerceIn(0, maxX)
        layoutParams.y = layoutParams.y.coerceIn(0, maxY)
    }

    private fun saveGeometry(layoutParams: WindowManager.LayoutParams) {
        prefs.edit()
            .putInt(KEY_X, layoutParams.x)
            .putInt(KEY_Y, layoutParams.y)
            .putInt(KEY_WIDTH, layoutParams.width)
            .putInt(KEY_HEIGHT, layoutParams.height)
            .apply()
    }

    // --- live rendering ---

    private fun startRendering() {
        renderJob?.cancel()
        val ticker = flow {
            while (true) {
                emit(System.currentTimeMillis())
                delay(1_000)
            }
        }
        val intelligenceFrame = combine(
            liveIntelligence.recent,
            ScreenObservationState.active,
            ticker
        ) { events, visualActive, now ->
            Triple(events, visualActive, now)
        }
        renderJob = scope.launch {
            combine(
                captureController.status,
                captureController.stats,
                captureController.connections,
                captureController.droppedEvents,
                intelligenceFrame
            ) { status, stats, connections, dropped, intelligence ->
                Frame(
                    status = status,
                    stats = stats,
                    connections = connections,
                    dropped = dropped,
                    intelligence = intelligence.first,
                    visualObservationActive = intelligence.second,
                    now = intelligence.third
                )
            }.collect { frame -> render(frame) }
        }
    }

    private fun render(frame: Frame) {
        val state = frame.status.state
        val (label, color) = when (state) {
            CaptureState.RUNNING -> "● LIVE" to PRIMARY
            CaptureState.PAUSED -> "● PAUSED" to WARNING
            CaptureState.STARTING -> "● STARTING" to WARNING
            CaptureState.STOPPING -> "● STOPPING" to WARNING
            CaptureState.ERROR -> "● ERROR" to ERROR
            CaptureState.IDLE -> "○ IDLE" to MUTED
        }
        header?.text = label
        header?.setTextColor(color)

        val stats = frame.stats
        val elapsed = if (frame.status.startedAt > 0) {
            frame.now - frame.status.startedAt
        } else {
            0L
        }
        val session = frame.status.sessionName
            .ifBlank { "no session" }
            .take(38)
        val vpnStatus = when (state) {
            CaptureState.RUNNING -> "VPN ACTIVE"
            CaptureState.PAUSED -> "VPN FORWARDING (PAUSED)"
            CaptureState.STARTING -> "VPN STARTING"
            CaptureState.STOPPING -> "VPN STOPPING"
            CaptureState.ERROR -> "VPN ERROR"
            CaptureState.IDLE -> "VPN OFF"
        }
        val networkEvents = frame.intelligence.filter {
            IntelligenceSource.fromWire(it.source) == IntelligenceSource.NETWORK
        }
        val visualEvents = frame.intelligence.filter {
            IntelligenceSource.fromWire(it.source) == IntelligenceSource.VISUAL
        }

        val text = buildString {
            appendLine(session)
            appendLine("$vpnStatus · elapsed ${formatDuration(elapsed)}")
            appendLine("net ${stats.packetsPerSecond} pkt/s · total ${stats.totalPackets} pkt")
            appendLine("↑${formatBytes(stats.uploadBytes)}   ↓${formatBytes(stats.downloadBytes)}")
            appendLine(
                "flows ${stats.activeConnections}/${stats.connectionsTotal} · " +
                    "tcp ${stats.tcpPackets} udp ${stats.udpPackets}"
            )
            if (frame.dropped > 0) appendLine("dropped ${frame.dropped} (storage limit)")

            appendLine("─ NETWORK ANALYSIS ─")
            if (networkEvents.isEmpty()) {
                appendLine("no network event evidence")
            } else {
                networkEvents.take(MAX_EVENTS_PER_SECTION).forEach { event ->
                    appendLine(networkLine(event))
                    appendLine("  ${event.detector.take(40)}")
                }
            }

            append(
                if (frame.visualObservationActive) {
                    "─ GAMEPLAY OBSERVATION (ON) ─\n"
                } else {
                    "─ GAMEPLAY OBSERVATION (OFF) ─\n"
                }
            )
            if (!frame.visualObservationActive) {
                appendLine("on-device OCR is not running")
            } else if (visualEvents.isEmpty()) {
                appendLine("no visual event evidence yet")
            } else {
                visualEvents.take(MAX_EVENTS_PER_SECTION).forEach { event ->
                    appendLine(visualLine(event))
                    appendLine("  ${event.detector.take(40)}")
                }
            }
            append("drag title • ◢ resize")
        }
        body?.text = text
    }

    private fun networkLine(event: IntelligenceEventEntity): String {
        val category = IntelligenceCategory.fromWire(event.category)?.label ?: event.category
        val confidence = DetectionConfidence.fromWire(event.confidence).label
        val status = DetectionStatus.fromWire(event.status).label
        return "${formatTime(event.timestamp)} $category · $status/$confidence"
    }

    private fun visualLine(event: IntelligenceEventEntity): String {
        val category = IntelligenceCategory.fromWire(event.category)?.label ?: event.category
        val confidence = DetectionConfidence.fromWire(event.confidence).label
        val status = DetectionStatus.fromWire(event.status).label
        val mode = event.mode?.let { " ($it)" }.orEmpty()
        return "${formatTime(event.timestamp)} $category$mode · $status/$confidence"
    }

    // --- helpers ---

    private fun dp(value: Int): Int =
        (value * context.resources.displayMetrics.density).toInt()

    companion object {
        private const val PREFS_NAME = "ffni_live_overlay"
        private const val KEY_X = "x"
        private const val KEY_Y = "y"
        private const val KEY_WIDTH = "width"
        private const val KEY_HEIGHT = "height"

        private const val MIN_WIDTH_DP = 210
        private const val MIN_HEIGHT_DP = 150
        private const val MAX_EVENTS_PER_SECTION = 3

        private val BACKGROUND = Color.argb(242, 8, 16, 8)
        private val BORDER = Color.rgb(46, 90, 46)
        private val PRIMARY = Color.rgb(74, 222, 128)
        private val WARNING = Color.rgb(251, 191, 36)
        private val ERROR = Color.rgb(248, 113, 113)
        private val MUTED = Color.rgb(134, 167, 134)
        private val TEXT = Color.rgb(220, 252, 231)
    }
}
