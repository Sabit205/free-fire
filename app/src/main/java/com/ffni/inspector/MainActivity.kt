package com.ffni.inspector

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.core.content.ContextCompat
import com.ffni.inspector.ui.AppViewModel
import com.ffni.inspector.ui.FFNIApp
import com.ffni.inspector.ui.theme.FFNITheme

class MainActivity : ComponentActivity() {

    private val container by lazy { (application as FFNIApplication).container }
    private val viewModel: AppViewModel by viewModels { AppViewModel.Factory(container) }

    private lateinit var vpnConsentLauncher: ActivityResultLauncher<Intent>
    private lateinit var notificationPermissionLauncher: ActivityResultLauncher<String>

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

        requestNotificationPermissionIfNeeded()

        setContent {
            FFNITheme {
                FFNIApp(
                    viewModel = viewModel,
                    onRequestVpnConsent = { intent -> vpnConsentLauncher.launch(intent) }
                )
            }
        }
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
