package com.ffni.inspector.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import com.ffni.inspector.analysis.ConnectionInsight
import com.ffni.inspector.analysis.DnsQueryInsight
import com.ffni.inspector.analysis.SessionAnalysis
import com.ffni.inspector.analysis.TrafficBucket
import com.ffni.inspector.core.formatBytes
import com.ffni.inspector.core.formatDateTime
import com.ffni.inspector.core.formatDuration
import com.ffni.inspector.core.SessionStatus
import com.ffni.inspector.export.ExportFormat
import com.ffni.inspector.ui.AppViewModel
import com.ffni.inspector.ui.components.EmptyState
import com.ffni.inspector.ui.components.EvidenceBadge
import com.ffni.inspector.ui.components.SectionCard
import com.ffni.inspector.ui.components.StatTile
import com.ffni.inspector.ui.theme.FFNIMuted
import com.ffni.inspector.ui.theme.FFNIPrimary
import com.ffni.inspector.ui.theme.FFNITertiary
import com.ffni.inspector.ui.theme.FFNIWarning
import java.util.Locale

@Composable
fun AnalysisScreen(
    viewModel: AppViewModel,
    onOpenConnections: () -> Unit,
    onOpenTimeline: () -> Unit,
    onOpenConnectionDetail: () -> Unit
) {
    val sessionId by viewModel.selectedSessionId.collectAsStateWithLifecycle()
    val exporting by viewModel.exporting.collectAsStateWithLifecycle()
    var refreshKey by remember { mutableStateOf(0) }
    var analysis by remember { mutableStateOf<SessionAnalysis?>(null) }
    var loading by remember { mutableStateOf(true) }
    var error by remember { mutableStateOf<String?>(null) }
    var exportMenu by remember { mutableStateOf(false) }

    LaunchedEffect(sessionId, refreshKey) {
        val id = sessionId
        if (id == null) {
            analysis = null
            loading = false
            return@LaunchedEffect
        }
        loading = true
        error = null
        analysis = runCatching { viewModel.analyzeSession(id) }
            .onFailure { error = it.message ?: "Analysis failed" }
            .getOrNull()
        loading = false
    }

    if (sessionId == null) {
        EmptyState("Select or start a capture session to analyse.")
        return
    }

    val data = analysis
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            SectionCard(title = "PASSIVE PROTOCOL ANALYSIS", accent = FFNITertiary) {
                if (loading) {
                    Text("analysing stored metadata…", style = MaterialTheme.typography.bodySmall, color = FFNIMuted)
                } else if (error != null) {
                    Text("Analysis failed: $error", style = MaterialTheme.typography.bodySmall, color = FFNIWarning)
                } else if (data == null) {
                    Text("Session not found.", style = MaterialTheme.typography.bodySmall, color = FFNIMuted)
                } else {
                    val summary = data.summary
                    Text(
                        text = summary.sessionName,
                        style = MaterialTheme.typography.titleSmall,
                        color = Color(0xFFDCFCE7),
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        EvidenceBadge(summary.confidence)
                        if (summary.imported) {
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                "IMPORTED",
                                style = MaterialTheme.typography.labelSmall,
                                color = FFNIWarning
                            )
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "${summary.status} · ${formatDuration(summary.durationMs)}",
                            style = MaterialTheme.typography.labelSmall,
                            color = FFNIMuted
                        )
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "started ${formatDateTime(summary.startedAt)}" +
                            summary.endedAt?.let { ended ->
                                if (summary.status == SessionStatus.RUNNING) {
                                    " · last event ${formatDateTime(ended)}"
                                } else {
                                    " · ended ${formatDateTime(ended)}"
                                }
                            }.orEmpty(),
                        style = MaterialTheme.typography.labelSmall,
                        color = FFNIMuted
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        OutlinedButton(
                            onClick = { refreshKey++ },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                        ) { Text("REFRESH", style = MaterialTheme.typography.labelSmall) }
                        Button(
                            onClick = onOpenConnections,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                        ) { Text("CONNECTIONS", style = MaterialTheme.typography.labelSmall) }
                        OutlinedButton(
                            onClick = onOpenTimeline,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                        ) { Text("TIMELINE", style = MaterialTheme.typography.labelSmall) }
                        Box {
                            OutlinedButton(
                                onClick = { exportMenu = true },
                                enabled = !exporting,
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                            ) { Text("EXPORT", style = MaterialTheme.typography.labelSmall) }
                            DropdownMenu(
                                expanded = exportMenu,
                                onDismissRequest = { exportMenu = false }
                            ) {
                                analysisExportItems().forEach { format ->
                                    DropdownMenuItem(
                                        text = {
                                            Text(
                                                format.label,
                                                style = MaterialTheme.typography.bodySmall
                                            )
                                        },
                                        onClick = {
                                            exportMenu = false
                                            viewModel.export(format)
                                        }
                                    )
                                }
                                HorizontalDivider()
                                DropdownMenuItem(
                                    text = {
                                        Text(
                                            "PCAP (headers only)",
                                            style = MaterialTheme.typography.bodySmall
                                        )
                                    },
                                    onClick = {
                                        exportMenu = false
                                        viewModel.export(ExportFormat.PCAP)
                                    }
                                )
                            }
                        }
                    }
                    if (exporting) {
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            "exporting…",
                            style = MaterialTheme.typography.labelSmall,
                            color = FFNIWarning
                        )
                    }
                }
            }
        }

        if (data != null) {
            item { SummarySection(data) }
            item { ProtocolSection(data) }
            item { TrafficSection(data.buckets) }
            item {
                SectionCard(title = "TOP CONNECTIONS") {
                    if (data.topConnections.isEmpty()) {
                        EmptyState("No correlated connections in this session.")
                    } else {
                        data.topConnections.forEachIndexed { index, connection ->
                            ConnectionLine(
                                connection = connection,
                                onClick = {
                                    viewModel.selectConnection(connection.id)
                                    onOpenConnectionDetail()
                                }
                            )
                            if (index < data.topConnections.lastIndex) {
                                HorizontalDivider(color = Color(0xFF162716))
                            }
                        }
                    }
                }
            }
            item {
                SectionCard(title = "DNS NAMES") {
                    if (data.dnsQueries.isEmpty()) {
                        EmptyState("No DNS metadata observed.")
                    } else {
                        data.dnsQueries.take(8).forEachIndexed { index, dns ->
                            DnsLine(dns)
                            if (index < data.dnsQueries.take(8).lastIndex) {
                                HorizontalDivider(color = Color(0xFF162716))
                            }
                        }
                    }
                }
            }
            item {
                SectionCard(title = "PATTERN OBSERVATIONS", accent = FFNIWarning) {
                    data.patterns.forEachIndexed { index, pattern ->
                        Row(verticalAlignment = Alignment.Top) {
                            EvidenceBadge(pattern.confidence)
                            Spacer(modifier = Modifier.width(8.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = pattern.title,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = Color(0xFFDCFCE7)
                                )
                                Text(
                                    text = pattern.detail,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = FFNIMuted
                                )
                                pattern.evidence.take(3).forEach { item ->
                                    Text(
                                        text = "· $item",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = FFNITertiary
                                    )
                                }
                            }
                        }
                        if (index < data.patterns.lastIndex) {
                            Spacer(modifier = Modifier.height(10.dp))
                            HorizontalDivider(color = Color(0xFF162716))
                            Spacer(modifier = Modifier.height(10.dp))
                        }
                    }
                }
            }
            item {
                SectionCard(title = "METHOD & CAVEATS") {
                    Text(
                        text = "Analysis is passive. It reads stored connection, packet, DNS and TLS " +
                            "metadata only; payloads are never decrypted and no requests are generated.",
                        style = MaterialTheme.typography.bodySmall,
                        color = FFNIMuted
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    data.notes.forEach { note ->
                        Text(
                            text = "· $note",
                            style = MaterialTheme.typography.labelSmall,
                            color = FFNITertiary
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SummarySection(data: SessionAnalysis) {
    val summary = data.summary
    SectionCard(title = "SESSION TOTALS") {
        Row(modifier = Modifier.fillMaxWidth()) {
            StatTile("Packets", summary.totalPackets.toString(), Modifier.weight(1f), FFNIPrimary)
            StatTile("Bytes", formatBytes(summary.capturedBytes), Modifier.weight(1f), FFNITertiary)
            StatTile("Events", summary.totalEvents.toString(), Modifier.weight(1f))
        }
        Spacer(modifier = Modifier.height(10.dp))
        Row(modifier = Modifier.fillMaxWidth()) {
            StatTile("Upload", formatBytes(summary.uploadBytes), Modifier.weight(1f), FFNIWarning)
            StatTile("Download", formatBytes(summary.downloadBytes), Modifier.weight(1f), FFNIPrimary)
            StatTile(
                "Up/down",
                if (summary.downloadBytes > 0) {
                    String.format(Locale.US, "%.2f:1", summary.uploadDownloadRatio)
                } else {
                    "—"
                },
                Modifier.weight(1f)
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        Row(modifier = Modifier.fillMaxWidth()) {
            StatTile("Remote IPs", summary.uniqueRemoteIps.toString(), Modifier.weight(1f))
            StatTile("Domains", summary.uniqueDomains.toString(), Modifier.weight(1f))
            StatTile(
                "Avg packet",
                if (summary.averagePacketSize > 0) {
                    formatBytes(summary.averagePacketSize.toLong())
                } else {
                    "—"
                },
                Modifier.weight(1f)
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        Row(modifier = Modifier.fillMaxWidth()) {
            StatTile("TCP", summary.tcpConnections.toString(), Modifier.weight(1f), FFNIPrimary)
            StatTile("UDP", summary.udpConnections.toString(), Modifier.weight(1f), FFNITertiary)
            StatTile("TLS", summary.tlsConnections.toString(), Modifier.weight(1f), Color(0xFF93C5FD))
        }
        Spacer(modifier = Modifier.height(10.dp))
        Row(modifier = Modifier.fillMaxWidth()) {
            StatTile("DNS queries", summary.dnsQueries.toString(), Modifier.weight(1f), FFNIWarning)
            StatTile("Answers", summary.dnsResponses.toString(), Modifier.weight(1f), FFNIPrimary)
            StatTile("DNS failures", summary.dnsFailures.toString(), Modifier.weight(1f))
        }
    }
}

@Composable
private fun ProtocolSection(data: SessionAnalysis) {
    SectionCard(title = "PROTOCOL DISTRIBUTION") {
        if (data.protocols.isEmpty()) {
            EmptyState("No protocol metadata stored.")
        } else {
            data.protocols.forEach { stat ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 3.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = stat.protocol,
                        style = MaterialTheme.typography.labelMedium,
                        color = FFNIPrimary,
                        modifier = Modifier.width(52.dp)
                    )
                    LinearProgressIndicator(
                        progress = { (stat.sharePercent / 100.0).toFloat() },
                        modifier = Modifier
                            .weight(1f)
                            .height(6.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "${stat.packets}  ${String.format(Locale.US, "%.1f", stat.sharePercent)}%",
                        style = MaterialTheme.typography.labelSmall,
                        color = FFNIMuted,
                        modifier = Modifier.width(82.dp)
                    )
                    Text(
                        text = formatBytes(stat.bytes),
                        style = MaterialTheme.typography.labelSmall,
                        color = FFNIMuted,
                        modifier = Modifier.width(66.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun TrafficSection(buckets: List<TrafficBucket>) {
    SectionCard(title = "TRAFFIC TIMELINE") {
        if (buckets.isEmpty()) {
            EmptyState("No packet bytes available for a traffic timeline.")
        } else {
            val maxBytes = buckets.maxOfOrNull { it.bytes }?.coerceAtLeast(1L) ?: 1L
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(72.dp),
                horizontalArrangement = Arrangement.spacedBy(1.dp),
                verticalAlignment = Alignment.Bottom
            ) {
                buckets.forEach { bucket ->
                    val fraction = (bucket.bytes.toFloat() / maxBytes.toFloat())
                        .coerceIn(0.02f, 1f)
                    val color = if (bucket.uploadBytes > bucket.downloadBytes) {
                        FFNIWarning.copy(alpha = 0.75f)
                    } else {
                        FFNIPrimary.copy(alpha = 0.75f)
                    }
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight(fraction)
                            .background(color)
                    )
                }
            }
            Spacer(modifier = Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = formatDateTime(buckets.first().startMs),
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIMuted
                )
                Text(
                    text = "${buckets.size} buckets · amber = upload-heavy",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIMuted
                )
                Text(
                    text = formatDateTime(buckets.last().startMs),
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIMuted
                )
            }
        }
    }
}

@Composable
fun ConnectionLine(connection: ConnectionInsight, onClick: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(vertical = 6.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = connection.transport,
                style = MaterialTheme.typography.labelMedium,
                color = FFNITertiary,
                modifier = Modifier.width(48.dp)
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = connection.hostname
                        ?: "${connection.remoteIp}:${connection.remotePort}",
                    style = MaterialTheme.typography.bodySmall,
                    color = Color(0xFFDCFCE7),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "${connection.remoteIp}:${connection.remotePort} · " +
                        "${connection.status} · ${formatDuration(connection.durationMs)}",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Column(horizontalAlignment = Alignment.End) {
                Text(
                    text = formatBytes(connection.bytes),
                    style = MaterialTheme.typography.labelMedium,
                    color = FFNIPrimary
                )
                Text(
                    text = "${connection.packets} pkt",
                    style = MaterialTheme.typography.labelSmall,
                    color = FFNIMuted
                )
            }
            Spacer(modifier = Modifier.width(6.dp))
            EvidenceBadge(connection.confidence)
        }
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
}

@Composable
fun DnsLine(dns: DnsQueryInsight) {
    Column(modifier = Modifier.padding(vertical = 4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = dns.name,
                style = MaterialTheme.typography.bodySmall,
                color = Color(0xFFDCFCE7),
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = "${dns.queryCount}q/${dns.responseCount}a",
                style = MaterialTheme.typography.labelSmall,
                color = FFNIMuted
            )
            Spacer(modifier = Modifier.width(6.dp))
            EvidenceBadge(dns.confidence)
        }
        if (dns.resolvedIps.isNotEmpty()) {
            Text(
                text = dns.resolvedIps.take(4).joinToString(", "),
                style = MaterialTheme.typography.labelSmall,
                color = FFNITertiary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        } else if (dns.failureCount > 0) {
            Text(
                text = "${dns.failureCount} failure indicator(s)",
                style = MaterialTheme.typography.labelSmall,
                color = FFNIWarning
            )
        }
    }
}

fun analysisExportItems(): List<ExportFormat> = listOf(
    ExportFormat.SUMMARY_JSON,
    ExportFormat.CONNECTIONS_CSV,
    ExportFormat.DNS_CSV,
    ExportFormat.TIMELINE_JSON
)
