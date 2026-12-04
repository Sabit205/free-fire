package com.ffni.inspector.ui.screens

import android.widget.Toast
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ffni.inspector.core.Dir
import com.ffni.inspector.core.formatDateTime
import com.ffni.inspector.data.EventEntity
import com.ffni.inspector.export.ExportFormat
import com.ffni.inspector.ui.AppViewModel
import com.ffni.inspector.ui.components.ChipRow
import com.ffni.inspector.ui.components.EmptyState
import com.ffni.inspector.ui.components.EventDetailDialog
import com.ffni.inspector.ui.components.EventRow
import com.ffni.inspector.ui.components.copyToClipboard
import com.ffni.inspector.ui.components.shareExport
import com.ffni.inspector.ui.theme.FFNIMuted
import com.ffni.inspector.ui.theme.FFNIPrimary
import com.ffni.inspector.ui.theme.FFNIWarning
import kotlinx.coroutines.delay

@Composable
fun ExplorerScreen(
    viewModel: AppViewModel,
    onOpenDecoder: (EventEntity) -> Unit
) {
    val context = LocalContext.current
    val sessionId by viewModel.selectedSessionId.collectAsStateWithLifecycle()
    val exporting by viewModel.exporting.collectAsStateWithLifecycle()
    val lastExport by viewModel.lastExport.collectAsStateWithLifecycle()

    var kind by rememberSaveable { mutableStateOf("ALL") }
    var protocol by rememberSaveable { mutableStateOf("ALL") }
    var direction by rememberSaveable { mutableStateOf("ALL") }
    var timeRange by rememberSaveable { mutableStateOf("ALL TIME") }
    var sortKey by rememberSaveable { mutableStateOf("time") }
    var query by rememberSaveable { mutableStateOf("") }
    var debouncedQuery by remember { mutableStateOf("") }
    LaunchedEffect(query) {
        delay(250)
        debouncedQuery = query
    }
    var selectedEvent by remember { mutableStateOf<EventEntity?>(null) }

    val session = sessionId
    if (session == null) {
        EmptyState("No capture session selected. Start a capture from the dashboard.")
        return
    }

    val rangeMinutes = when (timeRange) {
        "1 MIN" -> 1L
        "5 MIN" -> 5L
        else -> 0L
    }
    val fromTimestamp = remember(timeRange) {
        if (rangeMinutes > 0) System.currentTimeMillis() - rangeMinutes * 60_000L else 0L
    }

    val events by remember(session, kind, protocol, direction, debouncedQuery, sortKey, fromTimestamp) {
        viewModel.explore(
            sessionId = session,
            kind = kind,
            protocol = protocol,
            direction = direction,
            query = debouncedQuery,
            sortKey = sortKey,
            fromTimestamp = fromTimestamp,
            limit = 500
        )
    }.collectAsStateWithLifecycle(initialValue = emptyList<EventEntity>())

    Column(modifier = Modifier.fillMaxSize()) {
        Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                modifier = Modifier.fillMaxWidth(),
                label = { Text("SEARCH IP / HOSTNAME / DETAIL", style = MaterialTheme.typography.labelSmall) },
                textStyle = MaterialTheme.typography.bodySmall,
                singleLine = true
            )
            Spacer(modifier = Modifier.height(6.dp))
            ChipRow(
                options = listOf("ALL", "CONNECTION", "PACKET", "DNS", "TLS", "GAME"),
                selected = kind,
                onSelect = { kind = it }
            )
            Spacer(modifier = Modifier.height(4.dp))
            ChipRow(
                options = listOf("ALL", "TCP", "UDP", "DNS", "TLS", "QUIC"),
                selected = protocol,
                onSelect = { protocol = it }
            )
            Spacer(modifier = Modifier.height(4.dp))
            ChipRow(
                options = listOf("ALL", Dir.OUT, Dir.IN),
                selected = direction,
                onSelect = { direction = it }
            )
            Spacer(modifier = Modifier.height(4.dp))
            ChipRow(
                options = listOf("ALL TIME", "1 MIN", "5 MIN"),
                selected = timeRange,
                onSelect = { timeRange = it }
            )
            Spacer(modifier = Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "${events.size} entries · ${if (sortKey == "bytes") "largest first" else "newest first"}",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIMuted
                )
                TextButton(onClick = { sortKey = if (sortKey == "bytes") "time" else "bytes" }) {
                    Text(
                        text = if (sortKey == "bytes") "SORT: BYTES" else "SORT: TIME",
                        style = MaterialTheme.typography.labelSmall,
                        color = FFNIPrimary
                    )
                }
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                OutlinedButton(
                    onClick = { viewModel.export(ExportFormat.JSON) },
                    enabled = !exporting,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) { Text("JSON", style = MaterialTheme.typography.labelSmall) }
                OutlinedButton(
                    onClick = { viewModel.export(ExportFormat.CSV) },
                    enabled = !exporting,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) { Text("CSV", style = MaterialTheme.typography.labelSmall) }
                OutlinedButton(
                    onClick = { viewModel.export(ExportFormat.PCAP) },
                    enabled = !exporting,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) { Text("PCAP", style = MaterialTheme.typography.labelSmall) }
                OutlinedButton(
                    onClick = { viewModel.export(ExportFormat.JSON, shareAfter = true) },
                    enabled = !exporting,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) { Text("EXPORT + SHARE", style = MaterialTheme.typography.labelSmall) }
                OutlinedButton(
                    onClick = {
                        val export = lastExport
                        if (export == null) {
                            Toast.makeText(context, "Export a session first", Toast.LENGTH_SHORT).show()
                        } else {
                            shareExport(context, export)
                        }
                    },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) { Text("SHARE LAST", style = MaterialTheme.typography.labelSmall) }
                OutlinedButton(
                    onClick = {
                        val text = events.joinToString("\n") { event ->
                            "${formatDateTime(event.timestamp)} ${event.direction} ${event.protocol} " +
                                "${event.remoteIp}:${event.remotePort} ${event.sizeBytes}B " +
                                "${event.hostname.orEmpty()} ${event.detail.orEmpty()}"
                        }
                        copyToClipboard(context, "FFNI events", text)
                        Toast.makeText(context, "Copied ${events.size} entries", Toast.LENGTH_SHORT).show()
                    },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) { Text("COPY", style = MaterialTheme.typography.labelSmall) }
            }
            if (exporting) {
                Text(
                    text = "exporting…",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIWarning
                )
            }
        }

        if (events.isEmpty()) {
            EmptyState("No entries match the current filters.")
        } else {
            LazyColumn(modifier = Modifier.weight(1f)) {
                items(events, key = { it.id }) { event ->
                    EventRow(event = event, onClick = { selectedEvent = event })
                }
            }
        }
    }

    selectedEvent?.let { event ->
        EventDetailDialog(
            event = event,
            onDismiss = { selectedEvent = null },
            onDecode = {
                selectedEvent = null
                onOpenDecoder(event)
            }
        )
    }
}
