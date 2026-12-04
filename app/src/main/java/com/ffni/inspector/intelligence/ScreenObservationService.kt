package com.ffni.inspector.intelligence

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.Bitmap
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.Image
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.view.WindowManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.ffni.inspector.FFNIApplication
import com.ffni.inspector.MainActivity
import com.ffni.inspector.R
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.Text
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.TextRecognizer
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.max

/**
 * Optional, user-authorized screen observation.
 *
 * MediaProjection mirrors the screen at a reduced resolution. Frames are
 * analysed on-device with ML Kit OCR and simple frame-difference/ammo-counter
 * checks. Frames are never written to disk or uploaded, and the service never
 * injects input into the game. It stops from the notification, the app, or when
 * the capture session ends.
 */
class ScreenObservationService : Service() {

    private val mainHandler = Handler(Looper.getMainLooper())
    private val detector = VisualEventDetector()
    private val ocrBusy = AtomicBoolean(false)

    private var projection: MediaProjection? = null
    private var virtualDisplay: VirtualDisplay? = null
    private var imageReader: ImageReader? = null
    private var captureThread: HandlerThread? = null
    private var recognizer: TextRecognizer? = null

    private var lastFrameAt = 0L
    private var lastOcrAt = 0L
    private var previousLuma: IntArray? = null
    private var previousSampleCols = 0
    private var previousSampleRows = 0
    private var frameWidth = 0
    private var frameHeight = 0
    private var stopping = false

    private val projectionCallback = object : MediaProjection.Callback() {
        override fun onStop() {
            stopObservation("Screen sharing stopped")
        }
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> {
                val resultCode = intent.getIntExtra(EXTRA_RESULT_CODE, 0)
                val data = intent.parcelableIntent(EXTRA_RESULT_DATA)
                if (data == null) {
                    ScreenObservationState.setInactive("Screen observation consent was missing")
                    stopSelf()
                    return START_NOT_STICKY
                }
                startObservation(resultCode, data)
            }

            ACTION_STOP -> stopObservation("Screen observation stopped by user")
            else -> stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun startObservation(resultCode: Int, data: Intent) {
        if (projection != null) return
        stopping = false
        startForegroundCompat(buildNotification("Starting on-device screen observation…"))

        try {
            val manager = getSystemService(MediaProjectionManager::class.java)
            val mediaProjection = manager.getMediaProjection(resultCode, data)
                ?: throw IllegalStateException("MediaProjection consent was not available")
            projection = mediaProjection
            mediaProjection.registerCallback(projectionCallback, mainHandler)

            val (width, height) = captureSize()
            frameWidth = width
            frameHeight = height
            val reader = ImageReader.newInstance(
                width,
                height,
                PixelFormat.RGBA_8888,
                3
            )
            imageReader = reader
            val thread = HandlerThread("ffni-visual-hud").apply { start() }
            captureThread = thread
            reader.setOnImageAvailableListener(
                { source -> onImageAvailable(source) },
                Handler(thread.looper)
            )
            recognizer = TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS)

            virtualDisplay = mediaProjection.createVirtualDisplay(
                "FFNI visual HUD",
                width,
                height,
                resources.displayMetrics.densityDpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                reader.surface,
                null,
                Handler(thread.looper)
            )
            detector.reset()
            ScreenObservationState.setActive("Screen observation active — on-device OCR only")
            updateNotification("Screen observation active — on-device OCR only")
        } catch (error: Throwable) {
            releaseResources()
            ScreenObservationState.setInactive(
                "Screen observation failed: ${error.message ?: error.javaClass.simpleName}"
            )
            stopForegroundCompat()
            stopSelf()
        }
    }

    private fun onImageAvailable(reader: ImageReader) {
        val image = reader.acquireLatestImage() ?: return
        var handedToOcr = false
        try {
            val now = System.currentTimeMillis()
            if (now - lastFrameAt < FRAME_INTERVAL_MS) return
            lastFrameAt = now

            val bitmap = image.toBitmap() ?: return
            frameWidth = bitmap.width
            frameHeight = bitmap.height

            detector.onMotion(computeMotion(bitmap), now)?.let(::dispatch)
            if (now - lastOcrAt >= OCR_INTERVAL_MS && ocrBusy.compareAndSet(false, true)) {
                lastOcrAt = now
                handedToOcr = true
                processOcr(bitmap, now)
            } else if (!handedToOcr) {
                bitmap.recycle()
            }
        } catch (_: Throwable) {
            // A bad frame must never stop the observation service.
        } finally {
            image.close()
        }
    }

    private fun processOcr(bitmap: Bitmap, now: Long) {
        val client = recognizer
        if (client == null) {
            ocrBusy.set(false)
            bitmap.recycle()
            return
        }
        val input = try {
            InputImage.fromBitmap(bitmap, 0)
        } catch (_: Throwable) {
            ocrBusy.set(false)
            bitmap.recycle()
            return
        }
        client.process(input)
            .addOnSuccessListener { result ->
                try {
                    val ammo = extractAmmo(result)
                    detector.onOcrText(result.text, ammo, now).forEach(::dispatch)
                } finally {
                    ocrBusy.set(false)
                    bitmap.recycle()
                }
            }
            .addOnFailureListener {
                ocrBusy.set(false)
                bitmap.recycle()
            }
    }

    private fun dispatch(draft: IntelligenceEventDraft) {
        val app = application as? FFNIApplication ?: return
        app.container.liveIntelligence.onVisualDetection(draft)
        updateNotification(
            "${draft.category.label} · ${draft.source.label} · ${draft.confidence.label}"
        )
    }

    /** Bottom-left joystick-region frame difference; never used as proof of input. */
    private fun computeMotion(bitmap: Bitmap): Double {
        val x0 = 0
        val x1 = (bitmap.width * 0.35f).toInt().coerceAtLeast(1)
        val y0 = (bitmap.height * 0.60f).toInt().coerceAtLeast(1)
        val y1 = bitmap.height
        val cols = max(1, (x1 - x0) / SAMPLE_STEP)
        val rows = max(1, (y1 - y0) / SAMPLE_STEP)
        val samples = IntArray(cols * rows)
        var index = 0
        for (row in 0 until rows) {
            val y = (y0 + row * SAMPLE_STEP).coerceAtMost(bitmap.height - 1)
            for (col in 0 until cols) {
                val x = (x0 + col * SAMPLE_STEP).coerceAtMost(bitmap.width - 1)
                val pixel = bitmap.getPixel(x, y)
                val r = (pixel shr 16) and 0xFF
                val g = (pixel shr 8) and 0xFF
                val b = pixel and 0xFF
                samples[index++] = (r * 299 + g * 587 + b * 114) / 1000
            }
        }

        val previous = previousLuma
        previousLuma = samples
        if (previous == null ||
            previousSampleCols != cols ||
            previousSampleRows != rows ||
            previous.size != samples.size
        ) {
            previousSampleCols = cols
            previousSampleRows = rows
            return 0.0
        }

        var changed = 0
        for (i in samples.indices) {
            if (kotlin.math.abs(samples[i] - previous[i]) >= MOTION_PIXEL_DELTA) {
                changed++
            }
        }
        return changed.toDouble() / samples.size.toDouble()
    }

    /** Only the bottom-right HUD region is considered for ammo. */
    private fun extractAmmo(result: Text): AmmoReading? {
        if (frameWidth <= 0 || frameHeight <= 0) return null
        val minX = frameWidth * 0.52
        val minY = frameHeight * 0.55
        var best: AmmoReading? = null
        for (block in result.textBlocks) {
            val box = block.boundingBox ?: continue
            if (box.centerX() < minX || box.centerY() < minY) continue
            val match = AMMO_REGEX.find(block.text) ?: continue
            val current = match.groupValues[1].toIntOrNull() ?: continue
            val reserve = match.groupValues[2].toIntOrNull() ?: continue
            if (current in 0..200 && reserve in 0..3_000 && current <= reserve) {
                if (best == null || current < best.current) {
                    best = AmmoReading(current, reserve)
                }
            }
        }
        return best
    }

    private fun Image.toBitmap(): Bitmap? {
        val plane = planes.firstOrNull() ?: return null
        val rowStride = plane.rowStride
        val pixelStride = plane.pixelStride
        val rowPadding = rowStride - pixelStride * width
        val paddedWidth = width + rowPadding / pixelStride
        val bitmap = Bitmap.createBitmap(paddedWidth, height, Bitmap.Config.ARGB_8888)
        bitmap.copyPixelsFromBuffer(plane.buffer)
        if (paddedWidth == width) return bitmap
        val cropped = Bitmap.createBitmap(bitmap, 0, 0, width, height)
        bitmap.recycle()
        return cropped
    }

    private fun captureSize(): Pair<Int, Int> {
        val manager = getSystemService(WindowManager::class.java)
        val bounds = if (Build.VERSION.SDK_INT >= 30) manager.maximumWindowMetrics.bounds else null
        val sourceWidth = bounds?.width() ?: resources.displayMetrics.widthPixels
        val sourceHeight = bounds?.height() ?: resources.displayMetrics.heightPixels
        val scale = MAX_DIMENSION.toFloat() / max(sourceWidth, sourceHeight).coerceAtLeast(1)
        val width = (sourceWidth * scale).toInt().coerceAtLeast(2).let { it - (it % 2) }
        val height = (sourceHeight * scale).toInt().coerceAtLeast(2).let { it - (it % 2) }
        return width to height
    }

    private fun stopObservation(reason: String) {
        if (stopping) return
        stopping = true
        releaseResources()
        ScreenObservationState.setInactive(reason)
        stopForegroundCompat()
        stopSelf()
    }

    private fun releaseResources() {
        runCatching { virtualDisplay?.release() }
        virtualDisplay = null
        runCatching {
            imageReader?.setOnImageAvailableListener(null, null)
            imageReader?.close()
        }
        imageReader = null
        runCatching { captureThread?.quitSafely() }
        captureThread = null
        runCatching { recognizer?.close() }
        recognizer = null
        runCatching { projection?.stop() }
        projection = null
        previousLuma = null
        previousSampleCols = 0
        previousSampleRows = 0
        ocrBusy.set(false)
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        stopObservation("App removed from recent tasks")
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        releaseResources()
        ScreenObservationState.setInactive("Screen observation is off")
        stopForegroundCompat()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.visual_channel_name),
            NotificationManager.IMPORTANCE_LOW
        )
        channel.description = getString(R.string.visual_channel_description)
        channel.setShowBadge(false)
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(text: String): Notification {
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, ScreenObservationService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_capture)
            .setContentTitle(getString(R.string.visual_notification_title))
            .setContentText(text)
            .setContentIntent(openApp)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .addAction(0, getString(R.string.visual_notification_stop), stopIntent)
            .build()
    }

    private fun updateNotification(text: String) {
        runCatching {
            val manager = getSystemService(NotificationManager::class.java)
            manager.notify(NOTIFICATION_ID, buildNotification(text))
        }
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= 33) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun Intent.parcelableIntent(name: String): Intent? =
        if (Build.VERSION.SDK_INT >= 33) {
            getParcelableExtra(name, Intent::class.java)
        } else {
            @Suppress("DEPRECATION")
            getParcelableExtra(name)
        }

    companion object {
        const val ACTION_START = "com.ffni.inspector.action.START_SCREEN_OBSERVATION"
        const val ACTION_STOP = "com.ffni.inspector.action.STOP_SCREEN_OBSERVATION"
        private const val EXTRA_RESULT_CODE = "projection_result_code"
        private const val EXTRA_RESULT_DATA = "projection_result_data"

        private const val CHANNEL_ID = "ffni_screen_observation"
        private const val NOTIFICATION_ID = 1002
        private const val MAX_DIMENSION = 1080
        private const val FRAME_INTERVAL_MS = 250L
        private const val OCR_INTERVAL_MS = 700L
        private const val SAMPLE_STEP = 8
        private const val MOTION_PIXEL_DELTA = 24
        private val AMMO_REGEX = Regex("""(\d{1,3})\s*[/\\]\s*(\d{1,3})""")

        fun start(context: Context, resultCode: Int, data: Intent) {
            val intent = Intent(context, ScreenObservationService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_RESULT_CODE, resultCode)
                .putExtra(EXTRA_RESULT_DATA, data)
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, ScreenObservationService::class.java))
        }
    }
}
