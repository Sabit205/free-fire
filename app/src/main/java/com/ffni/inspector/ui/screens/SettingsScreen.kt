package com.ffni.inspector.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ffni.inspector.ui.AppViewModel
import com.ffni.inspector.ui.components.ConfirmDialog
import com.ffni.inspector.ui.components.SectionCard
import com.ffni.inspector.ui.components.WarningBanner
import com.ffni.inspector.ui.theme.FFNIError
import com.ffni.inspector.ui.theme.FFNIMuted
import com.ffni.inspector.ui.theme.FFNIPrimary
import com.ffni.inspector.ui.theme.FFNITertiary
import java.util.Locale

@Composable
fun SettingsScreen(viewModel: AppViewModel, onBack: () -> Unit) {
    val games by viewModel.games.collectAsStateWithLifecycle()
    val selectedPackages by viewModel.selectedPackages.collectAsStateWithLifecycle()
    val maxEvents by viewModel.maxEventsPerSession.collectAsStateWithLifecycle()
    val recordPackets by viewModel.recordPacketEvents.collectAsStateWithLifecycle()
    val storePacketBytes by viewModel.storePacketBytes.collectAsStateWithLifecycle()
    val sessions by viewModel.sessions.collectAsStateWithLifecycle()

    var sliderValue by remember(maxEvents) { mutableStateOf(maxEvents.toFloat()) }
    var confirmDeleteAll by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                TextButton(onClick = onBack) {
                    Text("← BACK", style = MaterialTheme.typography.labelMedium, color = FFNIMuted)
                }
                Spacer(modifier = Modifier.weight(1f))
                Text(
                    text = "SETTINGS",
                    style = MaterialTheme.typography.titleMedium,
                    color = FFNIPrimary
                )
            }
        }

        item {
            SectionCard(title = "GAME PACKAGES") {
                if (games.isEmpty()) {
                    WarningBanner(
                        "No Free Fire / Free Fire MAX package was found. Install the game, then " +
                            "refresh the scan. Package visibility is limited to launcher apps."
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                } else {
                    Text(
                        text = "Only selected packages are routed through the VPN. This scoping is " +
                            "what keeps unrelated app traffic out of the inspector.",
                        style = MaterialTheme.typography.bodySmall,
                        color = FFNIMuted
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    games.forEach { game ->
                        val checked = game.packageName in selectedPackages
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    viewModel.setSelectedPackages(
                                        if (checked) {
                                            selectedPackages - game.packageName
                                        } else {
                                            selectedPackages + game.packageName
                                        }
                                    )
                                }
                                .padding(vertical = 2.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = { value ->
                                    viewModel.setSelectedPackages(
                                        if (value) {
                                            selectedPackages + game.packageName
                                        } else {
                                            selectedPackages - game.packageName
                                        }
                                    )
                                }
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = game.label,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = Color(0xFFDCFCE7)
                                )
                                Text(
                                    text = buildString {
                                        append(game.packageName)
                                        if (!game.versionName.isNullOrBlank()) {
                                            append(" · v").append(game.versionName)
                                        }
                                        if (!game.knownVariant) append(" · detected variant")
                                    },
                                    style = MaterialTheme.typography.labelSmall,
                                    color = FFNIMuted
                                )
                            }
                        }
                    }
                }
                TextButton(onClick = viewModel::refreshGames) {
                    Text("REFRESH PACKAGE SCAN", style = MaterialTheme.typography.labelSmall)
                }
                Text(
                    text = "Changes apply to the next capture start.",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNITertiary
                )
            }
        }

        item {
            SectionCard(title = "CAPTURE STORAGE") {
                Text(
                    text = "Maximum stored events per session: " +
                        String.format(Locale.US, "%,d", sliderValue.toInt()),
                    style = MaterialTheme.typography.bodySmall,
                    color = Color(0xFFDCFCE7)
                )
                Slider(
                    value = sliderValue,
                    onValueChange = { sliderValue = it },
                    onValueChangeFinished = {
                        viewModel.setMaxEvents(sliderValue.toInt())
                    },
                    valueRange = 10_000f..300_000f,
                    steps = 28
                )
                Text(
                    text = "When the limit is reached the session keeps forwarding traffic but " +
                        "stops storing new metadata. The dashboard warns when this happens.",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIMuted
                )

                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Store per-packet metadata",
                            style = MaterialTheme.typography.bodyMedium,
                            color = Color(0xFFDCFCE7)
                        )
                        Text(
                            text = "Turn off to keep only connection, DNS, TLS and game-event " +
                                "records. Reduces storage and battery use.",
                            style = MaterialTheme.typography.labelSmall,
                            color = FFNIMuted
                        )
                    }
                    Switch(
                        checked = recordPackets,
                        onCheckedChange = viewModel::setRecordPacketEvents
                    )
                }
                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Store packet bytes for the decoder",
                            style = MaterialTheme.typography.bodyMedium,
                            color = Color(0xFFDCFCE7)
                        )
                        Text(
                            text = "Keeps up to 256 bytes of each packet locally so the " +
                                "in-app decoder can show IP/TCP/UDP/DNS/TLS fields. " +
                                "Encrypted payloads remain unreadable.",
                            style = MaterialTheme.typography.labelSmall,
                            color = FFNIMuted
                        )
                    }
                    Switch(
                        checked = storePacketBytes,
                        onCheckedChange = viewModel::setStorePacketBytes
                    )
                }
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Applies to the next capture session.",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNITertiary
                )
            }
        }

        item {
            SectionCard(title = "DATA & PRIVACY") {
                listOf(
                    "All capture metadata is stored locally in Room. Nothing is uploaded automatically.",
                    "There is no backend server, account system or cloud sync.",
                    "TLS certificates are never intercepted and payloads are never decrypted.",
                    "DNS queries are forwarded to the phone's configured resolvers over a protected socket so hostnames can be correlated.",
                    "Captured packet prefixes (up to 256 bytes) are stored locally only to power the in-app decoder; nothing is uploaded.",
                    "Exports contain metadata and the stored packet prefix where enabled. PCAP exports contain IP/TCP/UDP headers only.",
                    "Sessions and exports live in app-specific storage and disappear when the app is uninstalled."
                ).forEach { item ->
                    Row(modifier = Modifier.padding(vertical = 2.dp)) {
                        Text("• ", color = FFNIPrimary, style = MaterialTheme.typography.bodySmall)
                        Text(
                            text = item,
                            style = MaterialTheme.typography.bodySmall,
                            color = FFNIMuted
                        )
                    }
                }
            }
        }

        item {
            SectionCard(title = "DANGER ZONE", accent = FFNIError) {
                Text(
                    text = "${sessions.size} stored sessions. Deleting removes all session rows and " +
                        "their events from the local database. Export first if the data matters.",
                    style = MaterialTheme.typography.bodySmall,
                    color = FFNIMuted
                )
                Spacer(modifier = Modifier.height(8.dp))
                Button(
                    onClick = { confirmDeleteAll = true },
                    enabled = sessions.isNotEmpty(),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = FFNIError,
                        contentColor = Color(0xFF1A0606)
                    )
                ) {
                    Text("DELETE ALL SESSIONS")
                }
            }
        }

        item {
            SectionCard(title = "ABOUT") {
                Text(
                    text = "Free Fire Network Inspector 1.0.0",
                    style = MaterialTheme.typography.bodyMedium,
                    color = Color(0xFFDCFCE7)
                )
                Text(
                    text = "A per-app Android VPN diagnostic workstation. Built with Kotlin, " +
                        "Jetpack Compose, Room and a userspace TCP/UDP relay. APKs are compiled " +
                        "by GitHub Actions.",
                    style = MaterialTheme.typography.bodySmall,
                    color = FFNIMuted
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Not affiliated with Garena. This tool observes metadata only and does " +
                        "not modify the game or its communications.",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNITertiary
                )
            }
        }
    }

    if (confirmDeleteAll) {
        ConfirmDialog(
            title = "Delete all sessions?",
            text = "This permanently deletes every stored session and event. Exported files remain on disk.",
            confirmLabel = "DELETE ALL",
            destructive = true,
            onConfirm = { viewModel.deleteAllSessions() },
            onDismiss = { confirmDeleteAll = false }
        )
    }
}
