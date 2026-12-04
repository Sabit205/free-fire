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
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ffni.inspector.analysis.ConnectionInsight
import com.ffni.inspector.analysis.SessionAnalysis
import com.ffni.inspector.core.formatBytes
import com.ffni.inspector.core.formatDateTime
import com.ffni.inspector.core.formatDuration
import com.ffni.inspector.ui.AppViewModel
import com.ffni.inspector.ui.components.ChipRow
import com.ffni.inspector.ui.components.EmptyState
import com.ffni.inspector.ui.components.EvidenceBadge
import com.ffni.inspector.ui.components.SectionCard
import com.ffni.inspector.ui.theme.FFNIMuted
import com.ffni.inspector.ui.theme.FFNIPrimary
import com.ffni.inspector.ui.theme.FFNITertiary
import com.ffni.inspector.ui.theme.FFNIWarning

@Composable
fun ConnectionsScreen(
    viewModel: AppViewModel,
    onBack: () -> Unit,
    onOpenConnection: () -> Unit
) {
    val sessionId by viewModel.selectedSessionId.collectAsStateWithLifecycle()
    var analysis by remember { mutableStateOf<SessionAnalysis?>(null) }
    var loading by remember { mutableStateOf(true) }
    var query by rememberSaveable { mutableStateOf("") }
    var sort by rememberSaveable { mutableStateOf("BYTES") }

    LaunchedEffect(sessionId) {
        val id = sessionId
        if (id == null) {
            analysis = null
            loading = false
            return@LaunchedEffect
        }
        loading = true
        analysis = runCatching { viewModel.analyzeSession(id) }.getOrNull()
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
            Spacer(modifier = Modifier.weight(1f))
            Text(
                text = analysis?.summary?.sessionName ?: "connection explorer",
                style = MaterialTheme.typography.labelSmall,
                color = FFNIMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        val data = analysis
        if (sessionId == null) {
            EmptyState("Select a capture session first.")
            return@Column
        }
        if (loading) {
            EmptyState("Correlating connections…")
            return@Column
        }
        if (data == null) {
            EmptyState("Session not found.")
            return@Column
        }

        val filtered = remember(data, query, sort) {
            val needle = query.trim().lowercase()
            val list = data.connections.filter { connection ->
                needle.isEmpty() ||
                    connection.remoteIp.lowercase().contains(needle) ||
                    connection.hostname?.lowercase()?.contains(needle) == true ||
                    connection.sni?.lowercase()?.contains(needle) == true ||
                    connection.id.lowercase().contains(needle) ||
                    connection.transport.lowercase().contains(needle) ||
                    connection.status.lowercase().contains(needle)
            }
            when (sort) {
                "RECENT" -> list.sortedByDescending { it.lastSeenAt }
                "PACKETS" -> list.sortedByDescending { it.packets }
                else -> list.sortedByDescending { it.bytes }
            }
        }

        Column(modifier = Modifier.padding(horizontal = 12.dp)) {
            if (data.summary.imported) {
                Text(
                    text = "IMPORTED SESSION · read-only analysis",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIWarning
                )
                Spacer(modifier = Modifier.height(4.dp))
            }
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                modifier = Modifier.fillMaxWidth(),
                label = {
                    Text(
                        "SEARCH IP / HOST / SNI / TRANSPORT",
                        style = MaterialTheme.typography.labelSmall
                    )
                },
                textStyle = MaterialTheme.typography.bodySmall,
                singleLine = true
            )
            Spacer(modifier = Modifier.height(6.dp))
            ChipRow(
                options = listOf("BYTES", "RECENT", "PACKETS"),
                selected = sort,
                onSelect = { sort = it }
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "${filtered.size} of ${data.connections.size} connections · " +
                    "tap a row for its packet timeline",
                style = MaterialTheme.typography.labelSmall,
                color = FFNIMuted
            )
        }

        if (filtered.isEmpty()) {
            EmptyState("No connections match the current filter.")
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(filtered, key = { it.id }) { connection ->
                    ConnectionCard(
                        connection = connection,
                        onClick = {
                            viewModel.selectConnection(connection.id)
                            onOpenConnection()
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun ConnectionCard(connection: ConnectionInsight, onClick: () -> Unit) {
    SectionCard(
        title = "${connection.transport} · ${connection.status}",
        accent = when (connection.status) {
            "FAILED" -> FFNIWarning
            "OPEN" -> FFNIPrimary
            else -> FFNITertiary
        }
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable(onClick = onClick),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = connection.hostname ?: "(hostname not resolved)",
                    style = MaterialTheme.typography.bodySmall,
                    color = Color(0xFFDCFCE7),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "${connection.remoteIp}:${connection.remotePort}",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIMuted
                )
                if (connection.sni != null && connection.sni != connection.hostname) {
                    Text(
                        text = "SNI ${connection.sni}",
                        style = MaterialTheme.typography.labelSmall,
                        color = FFNITertiary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Spacer(modifier = Modifier.width(8.dp))
            EvidenceBadge(connection.confidence)
        }
        Spacer(modifier = Modifier.height(8.dp))
        Row(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    "PACKETS",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIMuted
                )
                Text(
                    connection.packets.toString(),
                    style = MaterialTheme.typography.titleMedium,
                    color = Color(0xFFDCFCE7)
                )
            }
            Column(modifier = Modifier.weight(1f)) {
                Text("BYTES", style = MaterialTheme.typography.labelSmall, color = FFNIMuted)
                Text(
                    formatBytes(connection.bytes),
                    style = MaterialTheme.typography.titleMedium,
                    color = FFNITertiary
                )
            }
            Column(modifier = Modifier.weight(1f)) {
                Text("UP / DOWN", style = MaterialTheme.typography.labelSmall, color = FFNIMuted)
                Text(
                    "↑${formatBytes(connection.uploadBytes)} ↓${formatBytes(connection.downloadBytes)}",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIMuted
                )
            }
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = "first ${formatDateTime(connection.firstSeenAt)} · " +
                "last ${formatDateTime(connection.lastSeenAt)} · " +
                formatDuration(connection.durationMs),
            style = MaterialTheme.typography.labelSmall,
            color = FFNIMuted
        )
        Text(
            text = "local ${connection.localIp.ifBlank { "-" }}:${connection.localPort} · " +
                "events ${connection.eventCount}",
            style = MaterialTheme.typography.labelSmall,
            color = FFNIMuted
        )
        if (connection.evidence.isNotEmpty()) {
            Spacer(modifier = Modifier.height(4.dp))
            connection.evidence.take(2).forEach { item ->
                Text(
                    text = "· $item",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNITertiary
                )
            }
        }
        TextButton(onClick = onClick) {
            Text(
                "OPEN PACKET TIMELINE →",
                style = MaterialTheme.typography.labelSmall,
                color = FFNIPrimary
            )
        }
    }
}
