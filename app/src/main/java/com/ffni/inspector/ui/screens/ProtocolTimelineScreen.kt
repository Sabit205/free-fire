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
import com.ffni.inspector.analysis.ProtocolTimelineEntry
import com.ffni.inspector.analysis.SessionAnalysis
import com.ffni.inspector.analysis.TimelineKind
import com.ffni.inspector.core.formatTime
import com.ffni.inspector.ui.AppViewModel
import com.ffni.inspector.ui.components.ChipRow
import com.ffni.inspector.ui.components.EmptyState
import com.ffni.inspector.ui.components.EvidenceBadge
import com.ffni.inspector.ui.theme.FFNIMuted
import com.ffni.inspector.ui.theme.FFNIPrimary
import com.ffni.inspector.ui.theme.FFNITertiary
import com.ffni.inspector.ui.theme.FFNIWarning

@Composable
fun ProtocolTimelineScreen(
    viewModel: AppViewModel,
    onBack: () -> Unit,
    onOpenConnection: () -> Unit
) {
    val sessionId by viewModel.selectedSessionId.collectAsStateWithLifecycle()
    var analysis by remember { mutableStateOf<SessionAnalysis?>(null) }
    var loading by remember { mutableStateOf(true) }
    var kindFilter by rememberSaveable { mutableStateOf("ALL") }
    var rangeFilter by rememberSaveable { mutableStateOf("ALL") }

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
                text = analysis?.summary?.sessionName ?: "protocol timeline",
                style = MaterialTheme.typography.labelSmall,
                color = FFNIMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        if (sessionId == null) {
            EmptyState("Select a capture session first.")
            return@Column
        }
        if (loading) {
            EmptyState("Building protocol timeline…")
            return@Column
        }
        val data = analysis
        if (data == null) {
            EmptyState("Session not found.")
            return@Column
        }

        val fromTo = remember(data, rangeFilter) {
            val start = data.summary.startedAt
            val end = data.summary.endedAt ?: (start + data.summary.durationMs)
            when (rangeFilter) {
                "FIRST 1M" -> start to (start + 60_000L)
                "FIRST 5M" -> start to (start + 300_000L)
                "LAST 1M" -> (end - 60_000L) to end
                "LAST 5M" -> (end - 300_000L) to end
                else -> Long.MIN_VALUE to Long.MAX_VALUE
            }
        }
        val filtered = remember(data, kindFilter, fromTo) {
            data.timeline.filter { entry ->
                (kindFilter == "ALL" || entry.kind.label == kindFilter) &&
                    entry.timestamp >= fromTo.first &&
                    entry.timestamp <= fromTo.second
            }
        }
        val connectionIds = remember(data) { data.connections.map { it.id }.toSet() }

        Column(modifier = Modifier.padding(horizontal = 12.dp)) {
            if (data.summary.imported) {
                Text(
                    text = "IMPORTED SESSION · timestamps preserved from file",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIWarning
                )
                Spacer(modifier = Modifier.height(4.dp))
            }
            ChipRow(
                options = listOf("ALL") + TimelineKind.entries.map { it.label },
                selected = kindFilter,
                onSelect = { kindFilter = it }
            )
            Spacer(modifier = Modifier.height(4.dp))
            ChipRow(
                options = listOf("ALL", "FIRST 1M", "FIRST 5M", "LAST 1M", "LAST 5M"),
                selected = rangeFilter,
                onSelect = { rangeFilter = it }
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "${filtered.size} of ${data.timeline.size} correlated entries · " +
                    "bursts are inferred, every other row is observed metadata",
                style = MaterialTheme.typography.labelSmall,
                color = FFNIMuted
            )
        }

        if (filtered.isEmpty()) {
            EmptyState(
                "No timeline entries match this filter. Try ALL or a wider time range."
            )
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(12.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                items(filtered) { entry ->
                    TimelineRow(
                        entry = entry,
                        canOpenConnection = entry.connectionId != null &&
                            entry.connectionId in connectionIds,
                        onOpenConnection = {
                            val id = entry.connectionId ?: return@TimelineRow
                            viewModel.selectConnection(id)
                            onOpenConnection()
                        }
                    )
                    HorizontalDivider(color = Color(0xFF162716))
                }
            }
        }
    }
}

@Composable
private fun TimelineRow(
    entry: ProtocolTimelineEntry,
    canOpenConnection: Boolean,
    onOpenConnection: () -> Unit
) {
    val color = when (entry.kind) {
        TimelineKind.DNS -> FFNIWarning
        TimelineKind.CONNECTION -> FFNIPrimary
        TimelineKind.TLS -> Color(0xFF93C5FD)
        TimelineKind.FAILURE -> Color(0xFFF87171)
        TimelineKind.CLOSE -> FFNIMuted
        TimelineKind.BURST -> FFNITertiary
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = canOpenConnection, onClick = onOpenConnection)
            .padding(vertical = 5.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = formatTime(entry.timestamp),
                style = MaterialTheme.typography.labelMedium,
                color = FFNIMuted,
                modifier = Modifier.width(92.dp)
            )
            Text(
                text = entry.kind.label,
                style = MaterialTheme.typography.labelSmall,
                color = color,
                modifier = Modifier.width(92.dp)
            )
            Text(
                text = entry.title,
                style = MaterialTheme.typography.bodySmall,
                color = Color(0xFFDCFCE7),
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(modifier = Modifier.width(6.dp))
            EvidenceBadge(entry.confidence)
        }
        if (entry.detail.isNotBlank()) {
            Text(
                text = entry.detail,
                style = MaterialTheme.typography.labelSmall,
                color = FFNITertiary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
        if (canOpenConnection) {
            Text(
                text = "connection ${entry.connectionId} · tap to open",
                style = MaterialTheme.typography.labelSmall,
                color = FFNIMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}
