package com.ffni.inspector.ui.components

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.ffni.inspector.analysis.Evidence
import com.ffni.inspector.core.Attribution
import com.ffni.inspector.core.Dir
import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.Proto
import com.ffni.inspector.core.formatBytes
import com.ffni.inspector.core.formatDateTime
import com.ffni.inspector.core.formatHexDump
import com.ffni.inspector.core.formatTime
import com.ffni.inspector.data.EventEntity
import com.ffni.inspector.export.ExportResult
import com.ffni.inspector.ui.theme.FFNIBlue
import com.ffni.inspector.ui.theme.FFNIBorder
import com.ffni.inspector.ui.theme.FFNIError
import com.ffni.inspector.ui.theme.FFNIMuted
import com.ffni.inspector.ui.theme.FFNIPrimary
import com.ffni.inspector.ui.theme.FFNISurface
import com.ffni.inspector.ui.theme.FFNISurfaceVariant
import com.ffni.inspector.ui.theme.FFNITertiary
import com.ffni.inspector.ui.theme.FFNIWarning

fun protocolColor(protocol: String): Color = when (protocol) {
    Proto.TCP -> FFNIPrimary
    Proto.UDP -> FFNITertiary
    Proto.DNS -> FFNIWarning
    Proto.TLS -> FFNIBlue
    Proto.QUIC -> Color(0xFFE879F9)
    Proto.GAME -> Color(0xFFFB923C)
    Proto.ICMP -> FFNIMuted
    else -> FFNIMuted
}

fun attributionColor(attribution: String): Color = when (attribution) {
    Attribution.VERIFIED -> FFNIPrimary
    Attribution.INFERRED -> FFNIWarning
    else -> FFNIMuted
}

fun evidenceColor(evidence: Evidence): Color = when (evidence) {
    Evidence.VERIFIED -> FFNIPrimary
    Evidence.INFERRED -> FFNIWarning
    Evidence.UNKNOWN -> FFNIMuted
}

@Composable
fun EvidenceBadge(evidence: Evidence, modifier: Modifier = Modifier) {
    val color = evidenceColor(evidence)
    Surface(
        modifier = modifier,
        color = color.copy(alpha = 0.1f),
        shape = RoundedCornerShape(3.dp),
        border = BorderStroke(1.dp, color.copy(alpha = 0.45f))
    ) {
        Text(
            text = evidence.label,
            style = MaterialTheme.typography.labelSmall,
            color = color,
            modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
        )
    }
}

fun kindLabel(kind: String): String = when (kind) {
    Kind.PACKET -> "PACKET"
    Kind.CONNECTION_OPEN -> "CONNECT"
    Kind.CONNECTION_CLOSE -> "CLOSE"
    Kind.DNS -> "DNS"
    Kind.TLS -> "TLS"
    Kind.GAME_EVENT -> "GAME"
    else -> kind
}

@Composable
fun SectionCard(
    title: String? = null,
    modifier: Modifier = Modifier,
    accent: Color = FFNIPrimary,
    content: @Composable ColumnScope.() -> Unit
) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(6.dp),
        border = BorderStroke(1.dp, FFNIBorder),
        colors = CardDefaults.cardColors(containerColor = FFNISurface)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            if (title != null) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .width(3.dp)
                            .height(14.dp)
                            .background(accent)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleSmall,
                        color = accent
                    )
                }
                Spacer(modifier = Modifier.height(10.dp))
            }
            content()
        }
    }
}

@Composable
fun StatTile(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    color: Color = FFNITextColor
) {
    Column(modifier = modifier) {
        Text(
            text = label.uppercase(),
            style = MaterialTheme.typography.labelSmall,
            color = FFNIMuted,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        Text(
            text = value,
            style = MaterialTheme.typography.titleMedium,
            color = color,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

private val FFNITextColor = Color(0xFFDCFCE7)

@Composable
fun DataRow(label: String, value: String, valueColor: Color = FFNITextColor) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = FFNIMuted,
            modifier = Modifier.width(116.dp)
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            color = valueColor,
            modifier = Modifier.weight(1f)
        )
    }
}

@Composable
fun ProtocolBadge(protocol: String, modifier: Modifier = Modifier) {
    val color = protocolColor(protocol)
    Surface(
        modifier = modifier,
        color = color.copy(alpha = 0.1f),
        shape = RoundedCornerShape(3.dp),
        border = BorderStroke(1.dp, color.copy(alpha = 0.45f))
    ) {
        Text(
            text = protocol,
            style = MaterialTheme.typography.labelSmall,
            color = color,
            modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
        )
    }
}

@Composable
fun EventRow(event: EventEntity, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = formatTime(event.timestamp),
                    style = MaterialTheme.typography.labelMedium,
                    color = FFNIMuted
                )
                Spacer(modifier = Modifier.width(8.dp))
                ProtocolBadge(event.protocol)
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = directionGlyph(event.direction),
                    style = MaterialTheme.typography.labelMedium,
                    color = if (event.direction == Dir.OUT) FFNIWarning else FFNIPrimary
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = kindLabel(event.kind),
                    style = MaterialTheme.typography.labelSmall,
                    color = if (event.kind == Kind.PACKET) FFNIMuted else FFNIBlue
                )
            }
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = buildString {
                    append(event.remoteIp)
                    if (event.remotePort > 0) append(":").append(event.remotePort)
                    if (event.localPort > 0) append("  local:").append(event.localPort)
                },
                style = MaterialTheme.typography.bodySmall,
                color = FFNITextColor,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (!event.hostname.isNullOrBlank() || !event.detail.isNullOrBlank()) {
                Text(
                    text = event.hostname ?: event.detail.orEmpty(),
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNITertiary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        Spacer(modifier = Modifier.width(8.dp))
        Column(horizontalAlignment = Alignment.End) {
            Text(
                text = formatBytes(event.sizeBytes.toLong()),
                style = MaterialTheme.typography.labelMedium,
                color = FFNITextColor
            )
            Text(
                text = if (event.connectionId.length > 18) {
                    event.connectionId.takeLast(18)
                } else {
                    event.connectionId
                },
                style = MaterialTheme.typography.labelSmall,
                color = FFNIMuted,
                maxLines = 1
            )
        }
    }
    HorizontalDivider(color = FFNIBorder.copy(alpha = 0.6f))
}

private fun directionGlyph(direction: String): String = when (direction) {
    Dir.OUT -> "→"
    Dir.IN -> "←"
    else -> "·"
}

@Composable
fun EventDetailDialog(
    event: EventEntity,
    onDismiss: () -> Unit,
    onDecode: (() -> Unit)? = null
) {
    val context = LocalContext.current
    val fullText = buildString {
        appendLine("event_id=${event.id}")
        appendLine("timestamp=${formatDateTime(event.timestamp)} (${event.timestamp})")
        appendLine("kind=${event.kind}")
        appendLine("protocol=${event.protocol}")
        appendLine("direction=${event.direction}")
        appendLine("local=${event.localIp}:${event.localPort}")
        appendLine("remote=${event.remoteIp}:${event.remotePort}")
        appendLine("size_bytes=${event.sizeBytes}")
        appendLine("connection_id=${event.connectionId}")
        appendLine("hostname=${event.hostname.orEmpty()}")
        appendLine("state=${event.state.orEmpty()}")
        appendLine("attribution=${event.attribution}")
        appendLine("app_package=${event.appPackage.orEmpty()}")
        appendLine("detail=${event.detail.orEmpty()}")
    }

    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(8.dp),
            color = FFNISurface,
            border = BorderStroke(1.dp, FFNIBorder)
        ) {
            Column(
                modifier = Modifier
                    .padding(16.dp)
                    .verticalScroll(rememberScrollState())
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "EVENT #${event.id}",
                        style = MaterialTheme.typography.titleMedium,
                        color = FFNIPrimary
                    )
                    ProtocolBadge(event.protocol)
                }
                Spacer(modifier = Modifier.height(10.dp))

                DataRow("Timestamp", formatDateTime(event.timestamp))
                DataRow("Kind", event.kind)
                DataRow("Direction", event.direction)
                DataRow("Local", "${event.localIp}:${event.localPort}")
                DataRow("Remote", "${event.remoteIp}:${event.remotePort}")
                DataRow("Size", "${event.sizeBytes} bytes")
                DataRow("Connection", event.connectionId)
                DataRow("Hostname", event.hostname ?: "-")
                DataRow("State", event.state ?: "-")
                DataRow(
                    "Attribution",
                    event.attribution,
                    attributionColor(event.attribution)
                )
                DataRow("App package", event.appPackage ?: "-")
                DataRow("Detail", event.detail ?: "-")

                Spacer(modifier = Modifier.height(12.dp))
                Text(
                    text = if (!event.packetHex.isNullOrBlank()) {
                        "CAPTURED PACKET BYTES (PREFIX)"
                    } else {
                        "CAPTURED HEADER BYTES"
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIMuted
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = formatHexDump(event.packetHex ?: event.headerHex),
                    style = MaterialTheme.typography.bodySmall.copy(fontSize = 10.sp),
                    color = FFNITertiary
                )

                Spacer(modifier = Modifier.height(14.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End
                ) {
                    if (onDecode != null && !(event.packetHex ?: event.headerHex).isNullOrBlank()) {
                        OutlinedButton(onClick = onDecode) {
                            Text("DECODE")
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                    }
                    OutlinedButton(
                        onClick = {
                            copyToClipboard(context, "FFNI event", fullText)
                        }
                    ) {
                        Text("COPY")
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Button(onClick = onDismiss) {
                        Text("CLOSE")
                    }
                }
            }
        }
    }
}

@Composable
fun EmptyState(text: String) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(24.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.bodySmall,
            color = FFNIMuted
        )
    }
}

@Composable
fun WarningBanner(text: String, color: Color = FFNIWarning) {    Surface(
        color = color.copy(alpha = 0.08f),
        shape = RoundedCornerShape(4.dp),
        border = BorderStroke(1.dp, color.copy(alpha = 0.35f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.bodySmall,
            color = color,
            modifier = Modifier.padding(10.dp)
        )
    }
}

@Composable
fun ConfirmDialog(
    title: String,
    text: String,
    confirmLabel: String,
    destructive: Boolean = false,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    androidx.compose.material3.AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title, style = MaterialTheme.typography.titleMedium) },
        text = { Text(text, style = MaterialTheme.typography.bodySmall) },
        confirmButton = {
            TextButton(onClick = {
                onConfirm()
                onDismiss()
            }) {
                Text(
                    confirmLabel,
                    color = if (destructive) FFNIError else FFNIPrimary,
                    fontWeight = FontWeight.Bold
                )
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("CANCEL") }
        },
        containerColor = FFNISurface
    )
}

@Composable
fun ChipRow(
    options: List<String>,
    selected: String,
    modifier: Modifier = Modifier,
    onSelect: (String) -> Unit
) {
    Row(
        modifier = modifier.horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        options.forEach { option ->
            FilterChip(
                selected = option == selected,
                onClick = { onSelect(option) },
                label = {
                    Text(
                        text = option,
                        style = MaterialTheme.typography.labelSmall,
                        maxLines = 1
                    )
                }
            )
        }
    }
}

@Composable
fun LabeledValueRow(label: String, value: String, valueColor: Color = FFNITextColor) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = FFNIMuted,
            modifier = Modifier.width(88.dp)
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            color = valueColor,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

fun copyToClipboard(context: Context, label: String, text: String) {
    val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    manager.setPrimaryClip(ClipData.newPlainText(label, text))
}

fun shareExport(context: Context, result: ExportResult) {
    val send = Intent(Intent.ACTION_SEND).apply {
        type = result.format.mimeType
        putExtra(Intent.EXTRA_STREAM, result.uri)
        putExtra(Intent.EXTRA_SUBJECT, result.displayName)
        clipData = ClipData.newRawUri(result.displayName, result.uri)
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }
    val chooser = Intent.createChooser(send, "Share ${result.displayName}").apply {
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    runCatching { context.startActivity(chooser) }
}
