package com.ffni.inspector

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.media.projection.MediaProjectionManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.core.content.ContextCompat
import com.ffni.inspector.intelligence.ScreenObservationService
import com.ffni.inspector.intelligence.ScreenObservationState
import com.ffni.inspector.ui.AppViewModel
import com.ffni.inspector.ui.FFNIApp
import com.ffni.inspector.ui.theme.FFNITheme

class MainActivity : ComponentActivity() {

    private val container by lazy { (application as FFNIApplication).container }
    private val viewModel: AppViewModel by viewModels { AppViewModel.Factory(container) }

    private lateinit var vpnConsentLauncher: ActivityResultLauncher<Intent>
    private lateinit var notificationPermissionLauncher: ActivityResultLauncher<String>
    private lateinit var overlayPermissionLauncher: ActivityResultLauncher<Intent>
    private lateinit var screenCaptureLauncher: ActivityResultLauncher<Intent>
    private var overlayRequestPending = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        vpnConsentLauncher = registerForActivityResult(
            ActivityResultContracts.StartActivityForResult()
        ) { result ->
            if (result.resultCode == RESULT_OK) {
                viewModel.startCaptureNow()
            } else {
                viewModel.onConsentDenied()
            }
        }

        notificationPermissionLauncher = registerForActivityResult(
            ActivityResultContracts.RequestPermission()
        ) { /* Capture still works; only the notification visibility changes. */ }

        screenCaptureLauncher = registerForActivityResult(
            ActivityResultContracts.StartActivityForResult()
        ) { result ->
            val data = result.data
            if (result.resultCode == RESULT_OK && data != null) {
                ScreenObservationService.start(this, result.resultCode, data)
            } else {
                viewModel.onScreenObservationDenied()
            }
        }

        overlayPermissionLauncher = registerForActivityResult(
            ActivityResultContracts.StartActivityForResult()
        ) {
            if (overlayRequestPending) {
                overlayRequestPending = false
                if (Settings.canDrawOverlays(this)) {
                    viewModel.showOverlay()
                } else {
                    viewModel.onOverlayPermissionDenied()
                }
            }
        }

        requestNotificationPermissionIfNeeded()

        setContent {
            FFNITheme {
                FFNIApp(
                    viewModel = viewModel,
                    onRequestVpnConsent = { intent -> vpnConsentLauncher.launch(intent) },
                    onToggleOverlay = { toggleLiveOverlay() },
                    onToggleScreenObservation = { toggleScreenObservation() }
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        if (overlayRequestPending) {
            overlayRequestPending = false
            if (Settings.canDrawOverlays(this)) viewModel.showOverlay()
            else viewModel.onOverlayPermissionDenied()
        }
    }

    private fun toggleLiveOverlay() {
        if (viewModel.overlayVisible.value) {
            viewModel.hideOverlay()
            return
        }
        if (Settings.canDrawOverlays(this)) {
            viewModel.showOverlay()
            return
        }
        overlayRequestPending = true
        val intent = Intent(
            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
            Uri.parse("package:$packageName")
        )
        runCatching { overlayPermissionLauncher.launch(intent) }
            .onFailure {
                overlayRequestPending = false
                viewModel.onOverlayPermissionDenied()
            }
    }

    /**
     * Screen observation always requires an explicit system media-projection
     * consent dialog. The service is stopped immediately when the user asks for
     * it to stop; nothing is ever injected into the game.
     */
    private fun toggleScreenObservation() {
        if (ScreenObservationState.active.value) {
            ScreenObservationService.stop(this)
            return
        }
        if (!viewModel.status.value.isRecording) {
            viewModel.onScreenObservationNeedsCapture()
            return
        }
        val manager = getSystemService(MediaProjectionManager::class.java)
        runCatching { screenCaptureLauncher.launch(manager.createScreenCaptureIntent()) }
            .onFailure { viewModel.onScreenObservationDenied() }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT < 33) return
        val granted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS
        ) == PackageManager.PERMISSION_GRANTED
        if (!granted) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }
}
