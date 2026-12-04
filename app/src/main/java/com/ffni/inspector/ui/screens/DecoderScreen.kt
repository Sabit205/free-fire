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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ffni.inspector.core.formatHexDump
import com.ffni.inspector.core.net.DecodedPacket
import com.ffni.inspector.core.net.PacketDecoder
import com.ffni.inspector.ui.AppViewModel
import com.ffni.inspector.ui.components.DataRow
import com.ffni.inspector.ui.components.SectionCard
import com.ffni.inspector.ui.components.WarningBanner
import com.ffni.inspector.ui.components.copyToClipboard
import com.ffni.inspector.ui.theme.FFNIMuted
import com.ffni.inspector.ui.theme.FFNIPrimary
import com.ffni.inspector.ui.theme.FFNITertiary
import com.ffni.inspector.ui.theme.FFNIWarning

@Composable
fun DecoderScreen(viewModel: AppViewModel, onBack: () -> Unit) {
    val target by viewModel.decoderTarget.collectAsStateWithLifecycle()
    val context = LocalContext.current
    var manualHex by rememberSaveable { mutableStateOf("") }

    val targetHex = target?.hex?.takeIf { it.isNotBlank() }
    val activeHex = targetHex ?: manualHex
    val result = remember(activeHex) {
        if (activeHex.isBlank()) null else PacketDecoder.decodeHex(activeHex)
    }
    val decoded = result?.getOrNull()
    val error = result?.exceptionOrNull()?.message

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
                    text = "PACKET DECODER",
                    style = MaterialTheme.typography.titleMedium,
                    color = FFNIPrimary
                )
                if (targetHex != null) {
                    TextButton(
                        onClick = {
                            viewModel.clearDecoder()
                            manualHex = ""
                        }
                    ) {
                        Text("NEW", style = MaterialTheme.typography.labelSmall, color = FFNITertiary)
                    }
                }
            }
        }

        if (target != null && targetHex != null) {
            item {
                SectionCard(title = "SOURCE", accent = FFNITertiary) {
                    Text(
                        text = target?.label.orEmpty(),
                        style = MaterialTheme.typography.bodyMedium,
                        color = FFNIPrimary
                    )
                    Text(
                        text = "${decoded?.byteCount ?: 0} bytes captured · decoded on-device",
                        style = MaterialTheme.typography.labelSmall,
                        color = FFNIMuted
                    )
                }
            }
        } else {
            item {
                SectionCard(title = "PASTE PACKET HEX", accent = FFNITertiary) {
                    Text(
                        text = "Paste an IPv4/IPv6 packet, an Ethernet frame, a DNS message or a " +
                            "TLS record. Spaces, colons and 0x prefixes are ignored.",
                        style = MaterialTheme.typography.bodySmall,
                        color = FFNIMuted
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedTextField(
                        value = manualHex,
                        onValueChange = { manualHex = it },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("HEX BYTES", style = MaterialTheme.typography.labelSmall) },
                        textStyle = MaterialTheme.typography.bodySmall,
                        minLines = 4,
                        maxLines = 8,
                        placeholder = {
                            Text(
                                "4500003c...",
                                style = MaterialTheme.typography.bodySmall,
                                color = FFNIMuted
                            )
                        }
                    )
                }
            }
        }

        if (error != null) {
            item {
                WarningBanner("Decode error: $error")
            }
        }

        if (decoded != null) {
            item { DecodeSummaryCard(decoded) }

            if (decoded.notes.isNotEmpty()) {
                item {
                    SectionCard(title = "NOTES", accent = FFNIWarning) {
                        decoded.notes.forEach { note ->
                            Text(
                                text = "• $note",
                                style = MaterialTheme.typography.bodySmall,
                                color = FFNIWarning
                            )
                        }
                    }
                }
            }

            items(decoded.layers) { layer ->
                SectionCard(title = layer.title) {
                    layer.fields.forEach { field ->
                        DataRow(field.name, field.value)
                    }
                }
            }

            item {
                SectionCard(title = "HEX + ASCII") {
                    Text(
                        text = formatHexDump(decoded.hex),
                        style = MaterialTheme.typography.bodySmall,
                        color = FFNITertiary
                    )
                }
            }

            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End
                ) {
                    OutlinedButton(
                        onClick = {
                            copyToClipboard(context, "FFNI decoded packet", decodeAsText(decoded))
                        }
                    ) {
                        Text("COPY DECODE")
                    }
                }
            }

            item {
                Text(
                    text = "Headers and plaintext metadata only. TLS and QUIC payloads are " +
                        "reported as opaque bytes and are never decrypted.",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIMuted
                )
            }
        } else if (activeHex.isBlank()) {
            item {
                Text(
                    text = "Open a captured packet and press DECODE, or paste hex above.",
                    style = MaterialTheme.typography.bodySmall,
                    color = FFNIMuted,
                    modifier = Modifier.padding(vertical = 12.dp)
                )
            }
        }
    }
}

@Composable
private fun DecodeSummaryCard(decoded: DecodedPacket) {
    SectionCard(title = "SUMMARY", accent = FFNIPrimary) {
        Text(
            text = decoded.summary,
            style = MaterialTheme.typography.bodyMedium,
            color = FFNIPrimary
        )
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = "${decoded.byteCount} bytes · ${decoded.layers.size} layers" +
                if (decoded.truncated) " · prefix truncated" else "",
            style = MaterialTheme.typography.labelSmall,
            color = FFNIMuted
        )
        if (decoded.truncated) {
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "The stored prefix is shorter than the packet's declared length. " +
                    "Fields beyond ${PacketDecoder.MAX_STORED_BYTES} bytes may be missing.",
                style = MaterialTheme.typography.labelSmall,
                color = FFNIWarning
            )
        }
    }
}

private fun decodeAsText(decoded: DecodedPacket): String = buildString {
    appendLine(decoded.summary)
    appendLine("${decoded.byteCount} bytes")
    decoded.layers.forEach { layer ->
        appendLine()
        appendLine("[${layer.title}]")
        layer.fields.forEach { field ->
            appendLine("${field.name}: ${field.value}")
        }
    }
    appendLine()
    appendLine(formatHexDump(decoded.hex))
}
