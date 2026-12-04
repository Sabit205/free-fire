package com.ffni.inspector.ui.screens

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
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ffni.inspector.analysis.AnalysisEvent
import com.ffni.inspector.analysis.ConnectionDetail
import com.ffni.inspector.analysis.Evidence
import com.ffni.inspector.core.Dir
import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.formatBytes
import com.ffni.inspector.core.formatDateTime
import com.ffni.inspector.core.formatDuration
import com.ffni.inspector.core.formatTime
import com.ffni.inspector.ui.AppViewModel
import com.ffni.inspector.ui.components.DataRow
import com.ffni.inspector.ui.components.EmptyState
import com.ffni.inspector.ui.components.EvidenceBadge
import com.ffni.inspector.ui.components.SectionCard
import com.ffni.inspector.ui.theme.FFNIMuted
import com.ffni.inspector.ui.theme.FFNIPrimary
import com.ffni.inspector.ui.theme.FFNITertiary
import com.ffni.inspector.ui.theme.FFNIWarning

@Composable
fun ConnectionDetailScreen(
    viewModel: AppViewModel,
    onBack: () -> Unit
) {
    val sessionId by viewModel.selectedSessionId.collectAsStateWithLifecycle()
    val connectionId by viewModel.selectedConnectionId.collectAsStateWithLifecycle()
    var detail by remember { mutableStateOf<ConnectionDetail?>(null) }
    var loading by remember { mutableStateOf(true) }

    LaunchedEffect(sessionId, connectionId) {
        val session = sessionId
        val connection = connectionId
        if (session == null || connection == null) {
            detail = null
            loading = false
            return@LaunchedEffect
        }
        loading = true
        detail = runCatching { viewModel.connectionDetail(session, connection) }.getOrNull()
        loading = false
    }

    Column(modifier = Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            TextButton(onClick = onBack) {
                Text("← BACK", style = MaterialTheme.typography.labelMedium, color = FFNIMuted)
            }
        }

        val data = detail
        if (loading) {
            EmptyState("Loading connection timeline…")
            return@Column
        }
        if (data == null) {
            EmptyState("This connection was not found in the selected session.")
            return@Column
        }

        val connection = data.connection
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            item {
                SectionCard(
                    title = "CONNECTION · ${connection.transport}",
                    accent = if (connection.status == "FAILED") FFNIWarning else FFNIPrimary
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = connection.hostname ?: "(hostname not resolved)",
                            style = MaterialTheme.typography.titleSmall,
                            color = Color(0xFFDCFCE7),
                            modifier = Modifier.weight(1f),
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                        EvidenceBadge(connection.confidence)
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    DataRow("Remote", "${connection.remoteIp}:${connection.remotePort}")
                    DataRow("Local", "${connection.localIp.ifBlank { "-" }}:${connection.localPort}")
                    DataRow("SNI", connection.sni ?: "-")
                    DataRow("Status", connection.status)
                    DataRow("First seen", formatDateTime(connection.firstSeenAt))
                    DataRow("Last seen", formatDateTime(connection.lastSeenAt))
                    DataRow("Duration", formatDuration(connection.durationMs))
                    DataRow("Packets", connection.packets.toString())
                    DataRow("Bytes", formatBytes(connection.bytes))
                    DataRow("Upload", formatBytes(connection.uploadBytes))
                    DataRow("Download", formatBytes(connection.downloadBytes))
                    DataRow("Events", connection.eventCount.toString())
                    if (connection.evidence.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(6.dp))
                        connection.evidence.forEach { item ->
                            Text(
                                text = "· $item",
                                style = MaterialTheme.typography.labelSmall,
                                color = FFNITertiary
                            )
                        }
                    }
                }
            }

            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "PACKET / EVENT TIMELINE",
                        style = MaterialTheme.typography.titleSmall,
                        color = FFNIWarning
                    )
                    Spacer(modifier = Modifier.weight(1f))
                    Text(
                        text = "${data.events.size} entries",
                        style = MaterialTheme.typography.labelSmall,
                        color = FFNIMuted
                    )
                }
            }

            items(data.events, key = { it.id }) { event ->
                ConnectionEventRow(event)
                HorizontalDivider(color = Color(0xFF162716))
            }
        }
    }
}

@Composable
private fun ConnectionEventRow(event: AnalysisEvent) {
    Column(modifier = Modifier.fillMaxWidth().padding(vertical = 5.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = formatTime(event.timestamp),
                style = MaterialTheme.typography.labelMedium,
                color = FFNIMuted,
                modifier = Modifier.width(92.dp)
            )
            Text(
                text = event.kind,
                style = MaterialTheme.typography.labelSmall,
                color = when (event.kind) {
                    Kind.PACKET -> FFNIMuted
                    Kind.TLS -> Color(0xFF93C5FD)
                    Kind.DNS -> FFNIWarning
                    else -> FFNIPrimary
                },
                modifier = Modifier.width(92.dp)
            )
            Text(
                text = when (event.direction) {
                    Dir.OUT -> "→"
                    Dir.IN -> "←"
                    else -> "·"
                },
                style = MaterialTheme.typography.labelMedium,
                color = if (event.direction == Dir.OUT) FFNIWarning else FFNIPrimary
            )
            Spacer(modifier = Modifier.weight(1f))
            Text(
                text = formatBytes(event.sizeBytes.toLong()),
                style = MaterialTheme.typography.labelSmall,
                color = Color(0xFFDCFCE7)
            )
        }
        if (!event.state.isNullOrBlank() || !event.detail.isNullOrBlank()) {
            Text(
                text = buildString {
                    if (!event.state.isNullOrBlank()) append(event.state).append(" ")
                    if (!event.detail.isNullOrBlank()) append(event.detail)
                }.trim(),
                style = MaterialTheme.typography.labelSmall,
                color = FFNITertiary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
        Text(
            text = "confidence ${Evidence.from(event.attribution).label}",
            style = MaterialTheme.typography.labelSmall,
            color = FFNIMuted
        )
    }
}
