package com.ffni.inspector.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ffni.inspector.core.CaptureState
import com.ffni.inspector.core.TimelineType
import com.ffni.inspector.core.formatBytes
import com.ffni.inspector.core.formatDateTime
import com.ffni.inspector.core.formatDuration
import com.ffni.inspector.ui.AppViewModel
import com.ffni.inspector.ui.components.EmptyState
import com.ffni.inspector.ui.components.ProtocolBadge
import com.ffni.inspector.ui.components.SectionCard
import com.ffni.inspector.ui.components.StatTile
import com.ffni.inspector.ui.components.WarningBanner
import com.ffni.inspector.ui.theme.FFNIError
import com.ffni.inspector.ui.theme.FFNIMuted
import com.ffni.inspector.ui.theme.FFNIPrimary
import com.ffni.inspector.ui.theme.FFNITertiary
import com.ffni.inspector.ui.theme.FFNIWarning
import kotlinx.coroutines.delay

@Composable
fun DashboardScreen(
    viewModel: AppViewModel,
    onRequestVpnConsent: (android.content.Intent) -> Unit,
    onToggleOverlay: () -> Unit,
    onOpenTimeline: () -> Unit,
    onOpenAnalysis: () -> Unit
) {
    val status by viewModel.status.collectAsStateWithLifecycle()
    val stats by viewModel.stats.collectAsStateWithLifecycle()
    val connections by viewModel.connections.collectAsStateWithLifecycle()
    val games by viewModel.games.collectAsStateWithLifecycle()
    val selectedPackages by viewModel.selectedPackages.collectAsStateWithLifecycle()
    val limitReached by viewModel.limitReached.collectAsStateWithLifecycle()
    val dropped by viewModel.droppedEvents.collectAsStateWithLifecycle()
    val overlayVisible by viewModel.overlayVisible.collectAsStateWithLifecycle()

    var now by remember { mutableStateOf(System.currentTimeMillis()) }
    LaunchedEffect(status.state, status.startedAt) {
        while (true) {
            now = System.currentTimeMillis()
            delay(1_000)
        }
    }
    val elapsed = if (status.startedAt > 0) (now - status.startedAt).coerceAtLeast(0L) else 0L

    val selectedGames = games.filter { it.packageName in selectedPackages }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            SectionCard(title = "CAPTURE CONTROL") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text(
                            text = status.state.name,
                            style = MaterialTheme.typography.titleLarge,
                            color = when (status.state) {
                                CaptureState.RUNNING -> FFNIPrimary
                                CaptureState.PAUSED -> FFNIWarning
                                CaptureState.ERROR -> FFNIError
                                else -> FFNIMuted
                            }
                        )
                        Text(
                            text = if (status.startedAt > 0) {
                                "elapsed ${formatDuration(elapsed)}"
                            } else {
                                "no active session"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = FFNIMuted
                        )
                    }
                    Text(
                        text = if (status.isActive) {
                            "${stats.packetsPerSecond}/s"
                        } else {
                            "0/s"
                        },
                        style = MaterialTheme.typography.titleMedium,
                        color = if (status.isActive) FFNIPrimary else FFNIMuted
                    )
                }

                Spacer(modifier = Modifier.height(12.dp))

                when (status.state) {
                    CaptureState.IDLE -> {
                        if (games.isEmpty()) {
                            WarningBanner(
                                "No Free Fire / Free Fire MAX installation detected. Install the game " +
                                    "or refresh the package scan in Settings."
                            )
                            Spacer(modifier = Modifier.height(8.dp))
                            OutlinedButton(onClick = viewModel::refreshGames) {
                                Text("REFRESH PACKAGE SCAN")
                            }
                        } else if (selectedPackages.isEmpty()) {
                            WarningBanner("Select at least one installed game package in Settings.")
                        } else {
                            Button(
                                onClick = { viewModel.beginStart(onRequestVpnConsent) },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("START CAPTURE")
                            }
                        }
                    }

                    CaptureState.STARTING, CaptureState.STOPPING -> {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = if (status.state == CaptureState.STARTING) {
                                "Establishing the VPN tunnel…"
                            } else {
                                "Closing the tunnel and committing the session…"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = FFNIMuted
                        )
                    }

                    CaptureState.RUNNING, CaptureState.PAUSED -> {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (status.state == CaptureState.RUNNING) {
                                OutlinedButton(
                                    onClick = viewModel::pauseCapture,
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("PAUSE")
                                }
                            } else {
                                Button(
                                    onClick = viewModel::resumeCapture,
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("RESUME")
                                }
                            }
                            Button(
                                onClick = viewModel::stopCapture,
                                modifier = Modifier.weight(1f),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = FFNIError,
                                    contentColor = androidx.compose.ui.graphics.Color(0xFF1A0606)
                                )
                            ) {
                                Text("STOP")
                            }
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = if (status.state == CaptureState.PAUSED) {
                                "Recording paused. The VPN still forwards game traffic so the game keeps working, but new events are not stored."
                            } else {
                                "Session: ${status.sessionName}"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = if (status.state == CaptureState.PAUSED) FFNIWarning else FFNIMuted
                        )
                    }

                    else -> Unit
                }

                if (selectedGames.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = selectedGames.joinToString("  •  ") {
                            "${it.label} (${it.packageName})"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = FFNITertiary,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }

        item {
            SectionCard(title = "PASSIVE PROTOCOL ANALYSIS", accent = FFNITertiary) {
                Text(
                    text = "Correlate DNS answers, TLS SNI, connections and packet timing. " +
                        "Review session totals, protocol distribution, top connections and " +
                        "evidence-labelled pattern observations, then export the analysis.",
                    style = MaterialTheme.typography.bodySmall,
                    color = FFNIMuted
                )
                Spacer(modifier = Modifier.height(8.dp))
                Button(
                    onClick = onOpenAnalysis,
                    modifier = Modifier.fillMaxWidth()
                ) { Text("OPEN ANALYSIS") }
            }
        }

        item {
            SectionCard(title = "LIVE POPUP MONITOR", accent = FFNITertiary) {
                Text(
                    text = "A floating panel stays on top of Free Fire and refreshes every second " +
                        "with PPS, upload/download, protocol counts and active flows. Drag the " +
                        "title bar to move it; drag the ◢ corner to resize it.",
                    style = MaterialTheme.typography.bodySmall,
                    color = FFNIMuted
                )
                Spacer(modifier = Modifier.height(8.dp))
                if (overlayVisible) {
                    OutlinedButton(
                        onClick = onToggleOverlay,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("CLOSE FLOATING MONITOR")
                    }
                } else {
                    Button(
                        onClick = onToggleOverlay,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("OPEN FLOATING MONITOR")
                    }
                }
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = if (overlayVisible) {
                        "Running. The panel remains visible while the game is in the foreground."
                    } else {
                        "Android will ask for 'Display over other apps' permission the first time."
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNITertiary
                )
            }
        }

        if (limitReached || dropped > 0) {
            item {
                WarningBanner(
                    text = buildString {
                        append("Event storage limit reached for this session")
                        if (dropped > 0) append(" ($dropped events dropped).")
                        append(" Increase the limit in Settings before the next capture.")
                    }
                )
            }
        }

        item {
            SectionCard(title = "TRAFFIC OVERVIEW") {
                Row(modifier = Modifier.fillMaxWidth()) {
                    StatTile(
                        label = "Upload",
                        value = formatBytes(stats.uploadBytes),
                        modifier = Modifier.weight(1f),
                        color = FFNIWarning
                    )
                    StatTile(
                        label = "Download",
                        value = formatBytes(stats.downloadBytes),
                        modifier = Modifier.weight(1f),
                        color = FFNIPrimary
                    )
                    StatTile(
                        label = "Packets",
                        value = stats.totalPackets.toString(),
                        modifier = Modifier.weight(1f),
                        color = FFNITertiary
                    )
                }
                Spacer(modifier = Modifier.height(10.dp))
                Row(modifier = Modifier.fillMaxWidth()) {
                    StatTile(
                        label = "PPS",
                        value = stats.packetsPerSecond.toString(),
                        modifier = Modifier.weight(1f)
                    )
                    StatTile(
                        label = "Active flows",
                        value = stats.activeConnections.toString(),
                        modifier = Modifier.weight(1f)
                    )
                    StatTile(
                        label = "Flows total",
                        value = stats.connectionsTotal.toString(),
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        item {
            SectionCard(title = "PROTOCOL MIX") {
                Row(modifier = Modifier.fillMaxWidth()) {
                    StatTile(
                        label = "TCP",
                        value = stats.tcpPackets.toString(),
                        modifier = Modifier.weight(1f),
                        color = FFNIPrimary
                    )
                    StatTile(
                        label = "UDP",
                        value = stats.udpPackets.toString(),
                        modifier = Modifier.weight(1f),
                        color = FFNITertiary
                    )
                    StatTile(
                        label = "DNS",
                        value = stats.dnsQueries.toString(),
                        modifier = Modifier.weight(1f),
                        color = FFNIWarning
                    )
                    StatTile(
                        label = "TLS",
                        value = stats.tlsHandshakes.toString(),
                        modifier = Modifier.weight(1f),
                        color = androidx.compose.ui.graphics.Color(0xFF93C5FD)
                    )
                }
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "TLS and QUIC labels are inferred from ports and observed handshakes. " +
                        "Encrypted payloads are never decrypted.",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIMuted
                )
            }
        }

        item {
            SectionCard(title = "ACTIVE CONNECTIONS") {
                if (connections.isEmpty()) {
                    EmptyState("No active relayed connections")
                } else {
                    connections.take(6).forEachIndexed { index, connection ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            ProtocolBadge(connection.protocol)
                            Spacer(modifier = Modifier.width(8.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = connection.hostname
                                        ?: "${connection.remoteIp}:${connection.remotePort}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = androidx.compose.ui.graphics.Color(0xFFDCFCE7),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = "${connection.remoteIp}:${connection.remotePort} · " +
                                        "${connection.state} · " +
                                        formatDuration(now - connection.startedAt),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = FFNIMuted,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            Column(horizontalAlignment = Alignment.End) {
                                Text(
                                    text = "↑${formatBytes(connection.uploadBytes)}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = FFNIWarning
                                )
                                Text(
                                    text = "↓${formatBytes(connection.downloadBytes)}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = FFNIPrimary
                                )
                            }
                        }
                        if (index < connections.take(6).lastIndex) {
                            HorizontalDivider(color = androidx.compose.ui.graphics.Color(0xFF1E3A1E))
                        }
                    }
                }
            }
        }

        item {
            SectionCard(title = "GAME ACTIVITY MARKERS") {
                Text(
                    text = "Tag game events, then open the timeline to compare network changes around each marker.",
                    style = MaterialTheme.typography.bodySmall,
                    color = FFNIMuted
                )
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf(
                        TimelineType.GAME_LAUNCHED,
                        TimelineType.LOGIN_COMPLETED,
                        TimelineType.MATCH_STARTED,
                        TimelineType.MATCH_ENDED,
                        TimelineType.LOBBY_OPENED,
                        TimelineType.GUILD_OPENED
                    ).forEach { type ->
                        AssistChip(
                            onClick = { viewModel.addTimelineEvent(type, "") },
                            label = {
                                Text(
                                    text = type.label,
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                        )
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedButton(onClick = onOpenTimeline) {
                    Text("OPEN TIMELINE")
                }
            }
        }

        item {
            SectionCard(title = "ANDROID VPN REALITY CHECK", accent = FFNIWarning) {
                val notes = listOf(
                    "Per-app VPN routing limits the tunnel to the selected Free Fire packages. Other apps bypass it.",
                    "Attribution is verified at the VPN scope: Android does not expose a per-socket app label inside the tunnel.",
                    "TLS, QUIC and proprietary game protocols stay encrypted. Only metadata, DNS names and TLS SNI are shown.",
                    "The VPN icon remains visible while capturing. Sustained capture increases battery use; pause when idle.",
                    "IPv6 traffic is not routed into this IPv4 tunnel and is therefore not captured.",
                    "The upstream DNS resolver is contacted directly (protected socket) to provide name correlation."
                )
                notes.forEach { note ->
                    Row(modifier = Modifier.padding(vertical = 2.dp)) {
                        Text("• ", color = FFNIWarning, style = MaterialTheme.typography.bodySmall)
                        Text(
                            text = note,
                            style = MaterialTheme.typography.bodySmall,
                            color = FFNIMuted
                        )
                    }
                }
            }
        }

        if (status.isActive) {
            item {
                SectionCard(title = "SESSION") {
                    Text(
                        text = status.sessionName,
                        style = MaterialTheme.typography.titleSmall,
                        color = FFNIPrimary
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "started ${formatDateTime(status.startedAt)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = FFNIMuted
                    )
                    Text(
                        text = "tunnel address ${status.vpnAddress}",
                        style = MaterialTheme.typography.bodySmall,
                        color = FFNIMuted
                    )
                }
            }
        }
    }
}
