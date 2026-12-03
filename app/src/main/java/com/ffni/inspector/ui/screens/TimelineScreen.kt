package com.ffni.inspector.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ffni.inspector.core.TimelineType
import com.ffni.inspector.core.formatBytes
import com.ffni.inspector.core.formatDateTime
import com.ffni.inspector.core.formatTime
import com.ffni.inspector.data.EventEntity
import com.ffni.inspector.ui.AppViewModel
import com.ffni.inspector.ui.TimelineWindow
import com.ffni.inspector.ui.components.EmptyState
import com.ffni.inspector.ui.components.SectionCard
import com.ffni.inspector.ui.theme.FFNIMuted
import com.ffni.inspector.ui.theme.FFNIPrimary
import com.ffni.inspector.ui.theme.FFNISurface
import com.ffni.inspector.ui.theme.FFNITertiary
import com.ffni.inspector.ui.theme.FFNIWarning

@Composable
fun TimelineScreen(viewModel: AppViewModel, onBack: () -> Unit) {
    val sessionId by viewModel.selectedSessionId.collectAsStateWithLifecycle()
    var showAddDialog by remember { mutableStateOf(false) }
    var selectedType by remember { mutableStateOf(TimelineType.MATCH_STARTED) }
    var note by remember { mutableStateOf("") }

    val session = sessionId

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
            Button(
                onClick = { showAddDialog = true },
                enabled = session != null
            ) {
                Text("ADD EVENT")
            }
        }

        if (session == null) {
            EmptyState("Select or start a capture session first.")
        } else {
            val events by remember(session) { viewModel.timeline(session) }
                .collectAsStateWithLifecycle(initialValue = emptyList<EventEntity>())

            if (events.isEmpty()) {
                EmptyState(
                    "No markers yet. Tag game launched, login, match start/end or lobby events " +
                        "to correlate them with network activity."
                )
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(12.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    item {
                        Text(
                            text = "${events.size} markers · expanded markers analyse ±30 seconds of captured traffic",
                            style = MaterialTheme.typography.labelSmall,
                            color = FFNIMuted
                        )
                    }
                    items(events, key = { it.id }) { event ->
                        TimelineEventCard(event = event, viewModel = viewModel)
                    }
                }
            }
        }
    }

    if (showAddDialog) {
        AlertDialog(
            onDismissRequest = { showAddDialog = false },
            title = { Text("Mark game event", style = MaterialTheme.typography.titleMedium) },
            text = {
                Column {
                    Text(
                        text = "Event type",
                        style = MaterialTheme.typography.labelSmall,
                        color = FFNIMuted
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    TypeSelector(
                        selected = selectedType,
                        onSelected = { selectedType = it }
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedTextField(
                        value = note,
                        onValueChange = { note = it },
                        label = { Text("Optional note", style = MaterialTheme.typography.labelSmall) },
                        textStyle = MaterialTheme.typography.bodySmall,
                        maxLines = 3
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    viewModel.addTimelineEvent(selectedType, note)
                    note = ""
                    showAddDialog = false
                }) { Text("ADD") }
            },
            dismissButton = {
                TextButton(onClick = { showAddDialog = false }) { Text("CANCEL") }
            },
            containerColor = FFNISurface
        )
    }
}

@Composable
private fun TypeSelector(selected: TimelineType, onSelected: (TimelineType) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    Box {
        OutlinedButton(onClick = { expanded = true }) {
            Text(selected.label, style = MaterialTheme.typography.labelMedium)
        }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            TimelineType.entries.forEach { type ->
                DropdownMenuItem(
                    text = { Text(type.label, style = MaterialTheme.typography.bodySmall) },
                    onClick = {
                        onSelected(type)
                        expanded = false
                    }
                )
            }
        }
    }
}

@Composable
private fun TimelineEventCard(event: EventEntity, viewModel: AppViewModel) {
    val type = TimelineType.fromWire(event.state)
    var expanded by remember(event.id) { mutableStateOf(false) }
    var window by remember(event.id) { mutableStateOf<TimelineWindow?>(null) }
    var loading by remember(event.id) { mutableStateOf(false) }

    LaunchedEffect(expanded) {
        if (expanded && window == null) {
            loading = true
            window = viewModel.timelineWindow(event.timestamp)
            loading = false
        }
    }

    SectionCard(title = type.label.uppercase(), accent = FFNIWarning) {
        Text(
            text = formatDateTime(event.timestamp),
            style = MaterialTheme.typography.labelSmall,
            color = FFNIMuted
        )
        if (!event.detail.isNullOrBlank() && event.detail != type.label) {
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = event.detail,
                style = MaterialTheme.typography.bodySmall,
                color = FFNITertiary
            )
        }
        Spacer(modifier = Modifier.height(6.dp))
        TextButton(onClick = { expanded = !expanded }) {
            Text(
                text = if (expanded) "HIDE ±30s WINDOW" else "ANALYSE ±30s WINDOW",
                style = MaterialTheme.typography.labelSmall,
                color = FFNIPrimary
            )
        }

        if (expanded) {
            if (loading) {
                Text("loading window…", style = MaterialTheme.typography.bodySmall, color = FFNIMuted)
            } else {
                val data = window
                if (data == null || data.events.isEmpty()) {
                    Text(
                        "No captured traffic in this window.",
                        style = MaterialTheme.typography.bodySmall,
                        color = FFNIMuted
                    )
                } else {
                    Text(
                        text = "network activity −30s / +30s",
                        style = MaterialTheme.typography.labelSmall,
                        color = FFNIMuted
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    data.protocols.forEach { aggregate ->
                        Row(modifier = Modifier.fillMaxWidth()) {
                            Text(
                                text = aggregate.protocol,
                                style = MaterialTheme.typography.bodySmall,
                                color = FFNIPrimary,
                                modifier = Modifier.width(56.dp)
                            )
                            Text(
                                text = "${aggregate.count} packets",
                                style = MaterialTheme.typography.bodySmall,
                                color = FFNIMuted,
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                text = formatBytes(aggregate.bytes),
                                style = MaterialTheme.typography.bodySmall,
                                color = FFNIMuted
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    data.events.take(15).forEachIndexed { index, item ->
                        Text(
                            text = "${formatTime(item.timestamp)}  ${item.protocol}  " +
                                "${item.remoteIp}:${item.remotePort}",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (item.kind == "PACKET") FFNIMuted else FFNITertiary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (index < data.events.take(15).lastIndex) {
                            HorizontalDivider(color = androidx.compose.ui.graphics.Color(0xFF162716))
                        }
                    }
                    if (data.events.size > 15) {
                        Text(
                            text = "+${data.events.size - 15} more entries",
                            style = MaterialTheme.typography.labelSmall,
                            color = FFNIMuted
                        )
                    }
                }
            }
        }
    }
}
