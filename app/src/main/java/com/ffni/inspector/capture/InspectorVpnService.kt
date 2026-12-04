package com.ffni.inspector.capture

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.ffni.inspector.FFNIApplication
import com.ffni.inspector.MainActivity
import com.ffni.inspector.R
import com.ffni.inspector.core.CaptureSettings
import com.ffni.inspector.core.TunnelConfig
import java.net.InetAddress

/**
 * Foreground VPN service. Android grants the tunnel only after explicit user
 * consent handled by the activity; this service configures per-app routing so
 * only the selected Free Fire packages are inside the tunnel.
 */
class InspectorVpnService : VpnService() {

    private var engine: TunnelEngine? = null
    private var tun: ParcelFileDescriptor? = null
    private var sessionId: Long = 0L
    private var stopping = false

    private val mainHandler = Handler(Looper.getMainLooper())

    private val controller: CaptureController
        get() = (application as FFNIApplication).container.captureController

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> startTunnel(intent)
            ACTION_STOP -> {
                stopTunnel("Capture stopped by user")
                return START_NOT_STICKY
            }

            else -> {
                stopSelf()
                return START_NOT_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun startTunnel(intent: Intent) {
        if (engine != null) return
        stopping = false

        startForegroundCompat(buildNotification("Starting capture…"))

        sessionId = intent.getLongExtra(EXTRA_SESSION_ID, 0L)
        val packages = intent.getStringArrayExtra(EXTRA_PACKAGES)?.toList().orEmpty()
        val maxEvents = intent.getIntExtra(
            EXTRA_MAX_EVENTS,
            com.ffni.inspector.data.SettingsStore.DEFAULT_MAX_EVENTS
        )
        val recordPackets = intent.getBooleanExtra(EXTRA_RECORD_PACKETS, true)
        val storePacketBytes = intent.getBooleanExtra(EXTRA_STORE_PACKET_BYTES, true)
        if (sessionId == 0L || packages.isEmpty()) {
            controller.onEngineFailed("Capture configuration was incomplete")
            stopSelf()
            return
        }

        val upstreamDns = collectUpstreamResolvers()

        val builder = Builder()
            .setSession("Free Fire Network Inspector")
            .setMtu(TunnelConfig.MTU)
            .addAddress(TunnelConfig.ADDRESS, TunnelConfig.PREFIX_LENGTH)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(TunnelConfig.DNS_SERVER)
            .setBlocking(true)
            .setConfigureIntent(
                PendingIntent.getActivity(
                    this,
                    0,
                    Intent(this, MainActivity::class.java),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
            )

        var added = 0
        for (packageName in packages) {
            try {
                builder.addAllowedApplication(packageName)
                added++
            } catch (_: Throwable) {
                // Package uninstalled between selection and start; skip it.
            }
        }
        if (added == 0) {
            controller.onEngineFailed("Selected game package is no longer installed")
            stopSelf()
            return
        }
        runCatching { builder.addDisallowedApplication(packageName) }

        val descriptor = try {
            builder.establish()
        } catch (t: Throwable) {
            null
        }
        if (descriptor == null) {
            controller.onEngineFailed("Android denied the VPN interface (consent missing or revoked)")
            stopSelf()
            return
        }
        tun = descriptor

        val settings = CaptureSettings(
            maxEventsPerSession = maxEvents,
            recordPacketEvents = recordPackets,
            storePacketBytes = storePacketBytes
        )

        val newEngine = TunnelEngine(
            vpn = this,
            tun = descriptor,
            sink = controller,
            sessionId = sessionId,
            packages = packages,
            settings = settings,
            upstreamDns = upstreamDns,
            onTerminated = { reason ->
                mainHandler.post {
                    stopForegroundCompat()
                    stopSelf()
                    controller.onEngineTerminated(reason)
                }
            }
        )
        engine = newEngine
        newEngine.start()
        controller.onEngineReady()
        updateNotification()
    }

    private fun stopTunnel(reason: String) {
        if (stopping) return
        stopping = true
        val current = engine
        engine = null
        if (current == null) {
            controller.onEngineTerminated(reason)
        } else {
            current.stop(reason)
        }
        // Close the TUN descriptor even if the engine already did its own
        // cleanup; this is what removes the system VPN key icon.
        runCatching { tun?.close() }
        tun = null
        stopForegroundCompat()
        stopSelf()
    }

    /** Swiping the app away must not leave a VPN tunnel running. */
    override fun onTaskRemoved(rootIntent: Intent?) {
        stopTunnel("App removed from recent tasks")
        super.onTaskRemoved(rootIntent)
    }

    override fun onRevoke() {
        stopTunnel("VPN permission revoked")
        super.onRevoke()
    }

    override fun onDestroy() {
        val current = engine
        engine = null
        current?.stop("Capture service destroyed")
        runCatching { tun?.close() }
        tun = null
        stopForegroundCompat()
        super.onDestroy()
    }

    private fun collectUpstreamResolvers(): List<InetAddress> {
        val servers = runCatching {
            val manager = getSystemService(ConnectivityManager::class.java)
            val network = manager.activeNetwork
            val linkProperties = network?.let { manager.getLinkProperties(it) }
            linkProperties?.dnsServers?.filter { address ->
                address.hostAddress != TunnelConfig.DNS_SERVER
            }.orEmpty()
        }.getOrDefault(emptyList())
        if (servers.isNotEmpty()) return servers
        return listOfNotNull(
            runCatching { InetAddress.getByName("1.1.1.1") }.getOrNull(),
            runCatching { InetAddress.getByName("8.8.8.8") }.getOrNull()
        )
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.capture_channel_name),
            NotificationManager.IMPORTANCE_LOW
        )
        channel.description = getString(R.string.capture_channel_description)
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
            Intent(this, InspectorVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_capture)
            .setContentTitle(getString(R.string.capture_notification_title))
            .setContentText(text)
            .setContentIntent(openApp)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .addAction(0, getString(R.string.capture_notification_stop), stopIntent)
            .build()
    }

    private fun updateNotification() {
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, buildNotification("Recording game traffic metadata"))
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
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

    companion object {
        const val ACTION_START = "com.ffni.inspector.action.START_CAPTURE"
        const val ACTION_STOP = "com.ffni.inspector.action.STOP_CAPTURE"
        const val EXTRA_SESSION_ID = "session_id"
        const val EXTRA_PACKAGES = "packages"
        const val EXTRA_MAX_EVENTS = "max_events"
        const val EXTRA_RECORD_PACKETS = "record_packets"
        const val EXTRA_STORE_PACKET_BYTES = "store_packet_bytes"

        private const val CHANNEL_ID = "ffni_capture"
        private const val NOTIFICATION_ID = 1001
    }
}
