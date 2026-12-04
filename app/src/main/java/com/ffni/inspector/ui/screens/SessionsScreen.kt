package com.ffni.inspector.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ffni.inspector.core.Proto
import com.ffni.inspector.core.SessionStatus
import com.ffni.inspector.core.formatBytes
import com.ffni.inspector.core.formatDateTime
import com.ffni.inspector.core.formatDuration
import com.ffni.inspector.data.SessionEntity
import com.ffni.inspector.export.ExportFormat
import com.ffni.inspector.ui.AppViewModel
import com.ffni.inspector.ui.components.ConfirmDialog
import com.ffni.inspector.ui.components.EmptyState
import com.ffni.inspector.ui.components.SectionCard
import com.ffni.inspector.ui.components.StatTile
import com.ffni.inspector.ui.theme.FFNIError
import com.ffni.inspector.ui.theme.FFNIMuted
import com.ffni.inspector.ui.theme.FFNIPrimary
import com.ffni.inspector.ui.theme.FFNISurface
import com.ffni.inspector.ui.theme.FFNIWarning

@Composable
fun SessionsScreen(viewModel: AppViewModel, onOpenAnalysis: (Long) -> Unit) {
    val sessions by viewModel.sessions.collectAsStateWithLifecycle()
    val selectedId by viewModel.selectedSessionId.collectAsStateWithLifecycle()
    val exporting by viewModel.exporting.collectAsStateWithLifecycle()
    val importing by viewModel.importing.collectAsStateWithLifecycle()

    var renameTarget by remember { mutableStateOf<SessionEntity?>(null) }
    var renameValue by remember { mutableStateOf("") }
    var deleteTarget by remember { mutableStateOf<SessionEntity?>(null) }

    val importLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            viewModel.importSession(uri)
        }
    }

    if (sessions.isEmpty()) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "No sessions stored.",
                    style = MaterialTheme.typography.bodySmall,
                    color = FFNIMuted,
                    modifier = Modifier.weight(1f)
                )
                OutlinedButton(
                    onClick = { importLauncher.launch(arrayOf("*/*")) },
                    enabled = !importing
                ) { Text("IMPORT JSON") }
            }
            EmptyState("Start a capture or import an ffni.session.export.v1 file.")
        }
        return
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "${sessions.size} sessions · metadata stored locally only",
                        style = MaterialTheme.typography.labelSmall,
                        color = FFNIMuted
                    )
                    if (importing) {
                        Text(
                            text = "importing and validating JSON…",
                            style = MaterialTheme.typography.labelSmall,
                            color = FFNIWarning
                        )
                    }
                }
                OutlinedButton(
                    onClick = { importLauncher.launch(arrayOf("*/*")) },
                    enabled = !importing
                ) { Text("IMPORT JSON") }
            }
        }
        items(sessions, key = { it.id }) { session ->
            val selected = session.id == selectedId
            SectionCard(
                title = buildString {
                    append("SESSION ${session.id}")
                    if (session.imported) append(" · IMPORTED")
                    if (selected) append(" · SELECTED")
                },
                accent = when {
                    session.imported -> FFNIWarning
                    selected -> FFNIPrimary
                    else -> FFNIMuted
                }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = session.name,
                            style = MaterialTheme.typography.titleSmall,
                            color = Color(0xFFDCFCE7),
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = "${session.status} · ${formatDuration(session.durationMs)}" +
                                if (session.imported) " · imported" else "",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (session.imported) FFNIWarning else statusColor(session.status)
                        )
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    SessionActions(
                        exporting = exporting,
                        onSelect = { viewModel.selectSession(session.id) },
                        onExport = { format ->
                            viewModel.selectSession(session.id)
                            viewModel.export(format)
                        },
                        onExportAndShare = { format ->
                            viewModel.selectSession(session.id)
                            viewModel.export(format, shareAfter = true)
                        },
                        onRename = {
                            renameTarget = session
                            renameValue = session.name
                        },
                        onAnalyze = {
                            viewModel.selectSession(session.id)
                            onOpenAnalysis(session.id)
                        },
                        onDelete = { deleteTarget = session }
                    )
                }

                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = "started ${formatDateTime(session.startedAt)}" +
                        session.endedAt?.let { " · ended ${formatDateTime(it)}" }.orEmpty(),
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIMuted
                )
                Text(
                    text = "packages ${session.packages.ifBlank { "-" }}",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIMuted,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )

                Spacer(modifier = Modifier.height(10.dp))
                Row(modifier = Modifier.fillMaxWidth()) {
                    StatTile(
                        label = "Events",
                        value = session.eventCount.toString(),
                        modifier = Modifier.weight(1f)
                    )
                    StatTile(
                        label = "Packets",
                        value = session.packetCount.toString(),
                        modifier = Modifier.weight(1f)
                    )
                    StatTile(
                        label = "Bytes",
                        value = formatBytes(session.byteCount),
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(modifier = Modifier.height(6.dp))
                Row(modifier = Modifier.fillMaxWidth()) {
                    StatTile(
                        label = "Upload",
                        value = formatBytes(session.uploadBytes),
                        modifier = Modifier.weight(1f),
                        color = FFNIWarning
                    )
                    StatTile(
                        label = "Download",
                        value = formatBytes(session.downloadBytes),
                        modifier = Modifier.weight(1f),
                        color = FFNIPrimary
                    )
                    StatTile(
                        label = "Duration",
                        value = formatDuration(session.durationMs),
                        modifier = Modifier.weight(1f)
                    )
                }

                if (!selected) {
                    TextButton(onClick = { viewModel.selectSession(session.id) }) {
                        Text("SELECT THIS SESSION", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
    }

    renameTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { renameTarget = null },
            title = { Text("Rename session", style = MaterialTheme.typography.titleMedium) },
            text = {
                OutlinedTextField(
                    value = renameValue,
                    onValueChange = { renameValue = it },
                    label = { Text("Session name", style = MaterialTheme.typography.labelSmall) },
                    textStyle = MaterialTheme.typography.bodySmall,
                    singleLine = true
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    viewModel.renameSession(target.id, renameValue)
                    renameTarget = null
                }) { Text("SAVE") }
            },
            dismissButton = {
                TextButton(onClick = { renameTarget = null }) { Text("CANCEL") }
            },
            containerColor = FFNISurface
        )
    }

    deleteTarget?.let { target ->
        ConfirmDialog(
            title = "Delete session?",
            text = "This permanently deletes \"${target.name}\" and its ${target.eventCount} stored events. Exported files are not affected.",
            confirmLabel = "DELETE",
            destructive = true,
            onConfirm = { viewModel.deleteSession(target.id) },
            onDismiss = { deleteTarget = null }
        )
    }
}

@Composable
private fun SessionActions(
    exporting: Boolean,
    onSelect: () -> Unit,
    onExport: (ExportFormat) -> Unit,
    onExportAndShare: (ExportFormat) -> Unit,
    onRename: () -> Unit,
    onAnalyze: () -> Unit,
    onDelete: () -> Unit
) {
    var menu by remember { mutableStateOf(false) }
    Box {
        TextButton(onClick = { menu = true }, enabled = !exporting) {
            Text("ACTIONS", style = MaterialTheme.typography.labelSmall)
        }
        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
            DropdownMenuItem(
                text = { Text("Select", style = MaterialTheme.typography.bodySmall) },
                onClick = {
                    onSelect()
                    menu = false
                }
            )
            HorizontalDivider()
            DropdownMenuItem(
                text = { Text("Analyze session", style = MaterialTheme.typography.bodySmall) },
                onClick = {
                    onAnalyze()
                    menu = false
                }
            )
            analysisExportItems().forEach { format ->
                DropdownMenuItem(
                    text = {
                        Text(
                            "Export ${format.label}",
                            style = MaterialTheme.typography.bodySmall
                        )
                    },
                    onClick = {
                        onExport(format)
                        menu = false
                    }
                )
            }
            HorizontalDivider()
            DropdownMenuItem(
                text = { Text("Export JSON", style = MaterialTheme.typography.bodySmall) },
                onClick = {
                    onExport(ExportFormat.JSON)
                    menu = false
                }
            )
            DropdownMenuItem(
                text = { Text("Export CSV", style = MaterialTheme.typography.bodySmall) },
                onClick = {
                    onExport(ExportFormat.CSV)
                    menu = false
                }
            )
            DropdownMenuItem(
                text = { Text("Export PCAP (headers)", style = MaterialTheme.typography.bodySmall) },
                onClick = {
                    onExport(ExportFormat.PCAP)
                    menu = false
                }
            )
            DropdownMenuItem(
                text = { Text("Export JSON + share", style = MaterialTheme.typography.bodySmall) },
                onClick = {
                    onExportAndShare(ExportFormat.JSON)
                    menu = false
                }
            )
            DropdownMenuItem(
                text = { Text("Export PCAP + share", style = MaterialTheme.typography.bodySmall) },
                onClick = {
                    onExportAndShare(ExportFormat.PCAP)
                    menu = false
                }
            )
            HorizontalDivider()
            DropdownMenuItem(
                text = { Text("Rename", style = MaterialTheme.typography.bodySmall) },
                onClick = {
                    onRename()
                    menu = false
                }
            )
            DropdownMenuItem(
                text = { Text("Delete", style = MaterialTheme.typography.bodySmall, color = FFNIError) },
                onClick = {
                    onDelete()
                    menu = false
                }
            )
        }
    }
}

private fun statusColor(status: String): Color = when (status) {
    SessionStatus.RUNNING -> FFNIPrimary
    SessionStatus.COMPLETED -> FFNIMuted
    SessionStatus.INTERRUPTED -> FFNIWarning
    else -> FFNIError
}
