package com.ffni.inspector.analysis

import com.ffni.inspector.core.formatDateTime
import com.ffni.inspector.core.jsonEscape
import java.util.Locale

/**
 * Deterministic text builders for the analysis report exports. Keeping them
 * free of Android APIs makes them unit-testable and guarantees the exported
 * values are exactly the values shown in the UI.
 */
object AnalysisExportWriter {

    const val SUMMARY_SCHEMA = "ffni.analysis.summary.v1"
    const val TIMELINE_SCHEMA = "ffni.analysis.timeline.v1"

    fun summaryJson(
        analysis: SessionAnalysis,
        generatedAt: Long = System.currentTimeMillis()
    ): String {
        val summary = analysis.summary
        val builder = StringBuilder(4_096)
        builder.append("{\n")
        builder.append("  \"schema\": \"$SUMMARY_SCHEMA\",\n")
        builder.append("  \"generated_at\": $generatedAt,\n")
        builder.append("  \"source_schema\": \"ffni.session.export.v1\",\n")
        appendSession(builder, summary, indent = "  ")
        builder.append(",\n")
        builder.append("  \"summary\": {\n")
        builder.append("    \"total_events\": ${summary.totalEvents},\n")
        builder.append("    \"packet_events\": ${summary.packetEvents},\n")
        builder.append("    \"total_packets\": ${summary.totalPackets},\n")
        builder.append("    \"captured_bytes\": ${summary.capturedBytes},\n")
        builder.append("    \"upload_bytes\": ${summary.uploadBytes},\n")
        builder.append("    \"download_bytes\": ${summary.downloadBytes},\n")
        builder.append("    \"upload_download_ratio\": ${decimal(summary.uploadDownloadRatio)},\n")
        builder.append("    \"unique_remote_ips\": ${summary.uniqueRemoteIps},\n")
        builder.append("    \"unique_domains\": ${summary.uniqueDomains},\n")
        builder.append("    \"tcp_connections\": ${summary.tcpConnections},\n")
        builder.append("    \"udp_connections\": ${summary.udpConnections},\n")
        builder.append("    \"tls_connections\": ${summary.tlsConnections},\n")
        builder.append("    \"dns_queries\": ${summary.dnsQueries},\n")
        builder.append("    \"dns_responses\": ${summary.dnsResponses},\n")
        builder.append("    \"dns_failures\": ${summary.dnsFailures},\n")
        builder.append("    \"average_packet_size\": ${decimal(summary.averagePacketSize)},\n")
        builder.append("    \"confidence\": \"${summary.confidence.label}\",\n")
        appendStringArray(builder, "evidence", summary.evidence, "    ")
        builder.append("\n  },\n")

        builder.append("  \"protocols\": [")
        analysis.protocols.forEachIndexed { index, protocol ->
            if (index > 0) builder.append(",")
            builder.append("\n    {")
            builder.append("\"protocol\": \"${jsonEscape(protocol.protocol)}\", ")
            builder.append("\"packets\": ${protocol.packets}, ")
            builder.append("\"bytes\": ${protocol.bytes}, ")
            builder.append("\"share_percent\": ${decimal(protocol.sharePercent)}")
            builder.append("}")
        }
        builder.append(if (analysis.protocols.isEmpty()) "],\n" else "\n  ],\n")

        builder.append("  \"top_connections\": [")
        analysis.topConnections.forEachIndexed { index, connection ->
            if (index > 0) builder.append(",")
            builder.append("\n    ")
            appendConnection(builder, connection)
        }
        builder.append(if (analysis.topConnections.isEmpty()) "],\n" else "\n  ],\n")

        builder.append("  \"dns_queries\": [")
        analysis.dnsQueries.forEachIndexed { index, dns ->
            if (index > 0) builder.append(",")
            builder.append("\n    {")
            builder.append("\"name\": \"${jsonEscape(dns.name)}\", ")
            builder.append("\"first_seen_at\": ${dns.firstSeenAt}, ")
            builder.append("\"last_seen_at\": ${dns.lastSeenAt}, ")
            builder.append("\"query_count\": ${dns.queryCount}, ")
            builder.append("\"response_count\": ${dns.responseCount}, ")
            builder.append("\"failure_count\": ${dns.failureCount}, ")
            appendStringArray(builder, "resolved_ips", dns.resolvedIps, "")
            builder.append(", \"confidence\": \"${dns.confidence.label}\", ")
            appendStringArray(builder, "evidence", dns.evidence, "")
            builder.append("}")
        }
        builder.append(if (analysis.dnsQueries.isEmpty()) "],\n" else "\n  ],\n")

        builder.append("  \"patterns\": [")
        analysis.patterns.forEachIndexed { index, pattern ->
            if (index > 0) builder.append(",")
            builder.append("\n    {")
            builder.append("\"title\": \"${jsonEscape(pattern.title)}\", ")
            builder.append("\"detail\": \"${jsonEscape(pattern.detail)}\", ")
            builder.append("\"confidence\": \"${pattern.confidence.label}\", ")
            appendStringArray(builder, "evidence", pattern.evidence, "")
            builder.append("}")
        }
        builder.append(if (analysis.patterns.isEmpty()) "],\n" else "\n  ],\n")

        appendStringArray(builder, "notes", analysis.notes, "  ")
        builder.append("\n}\n")
        return builder.toString()
    }

    fun connectionsCsv(analysis: SessionAnalysis): String {
        val builder = StringBuilder(1_024 + analysis.connections.size * 220)
        builder.append(
            "connection_id,transport,local_ip,local_port,remote_ip,remote_port," +
                "first_seen_ms,last_seen_ms,duration_ms,packets,bytes,upload_bytes," +
                "download_bytes,hostname,sni,status,confidence,evidence\n"
        )
        analysis.connections.forEach { connection ->
            builder.append(
                listOf(
                    connection.id,
                    connection.transport,
                    connection.localIp,
                    connection.localPort.toString(),
                    connection.remoteIp,
                    connection.remotePort.toString(),
                    connection.firstSeenAt.toString(),
                    connection.lastSeenAt.toString(),
                    connection.durationMs.toString(),
                    connection.packets.toString(),
                    connection.bytes.toString(),
                    connection.uploadBytes.toString(),
                    connection.downloadBytes.toString(),
                    connection.hostname.orEmpty(),
                    connection.sni.orEmpty(),
                    connection.status,
                    connection.confidence.label,
                    connection.evidence.joinToString(" | ")
                ).joinToString(",") { csvEscape(it) }
            )
            builder.append("\n")
        }
        return builder.toString()
    }

    fun dnsCsv(analysis: SessionAnalysis): String {
        val builder = StringBuilder(512 + analysis.dnsQueries.size * 180)
        builder.append(
            "name,first_seen_ms,last_seen_ms,query_count,response_count,failure_count," +
                "resolved_ips,confidence,evidence\n"
        )
        analysis.dnsQueries.forEach { dns ->
            builder.append(
                listOf(
                    dns.name,
                    dns.firstSeenAt.toString(),
                    dns.lastSeenAt.toString(),
                    dns.queryCount.toString(),
                    dns.responseCount.toString(),
                    dns.failureCount.toString(),
                    dns.resolvedIps.joinToString("; "),
                    dns.confidence.label,
                    dns.evidence.joinToString(" | ")
                ).joinToString(",") { csvEscape(it) }
            )
            builder.append("\n")
        }
        return builder.toString()
    }

    fun timelineJson(
        analysis: SessionAnalysis,
        generatedAt: Long = System.currentTimeMillis()
    ): String {
        val summary = analysis.summary
        val builder = StringBuilder(2_048 + analysis.timeline.size * 260)
        builder.append("{\n")
        builder.append("  \"schema\": \"$TIMELINE_SCHEMA\",\n")
        builder.append("  \"generated_at\": $generatedAt,\n")
        builder.append("  \"source_schema\": \"ffni.session.export.v1\",\n")
        appendSession(builder, summary, indent = "  ")
        builder.append(",\n")
        builder.append("  \"entry_count\": ${analysis.timeline.size},\n")
        builder.append("  \"counts\": {")
        TimelineKind.entries.forEachIndexed { index, kind ->
            if (index > 0) builder.append(", ")
            builder.append("\"${kind.label}\": ${analysis.timeline.count { it.kind == kind }}")
        }
        builder.append("},\n")
        builder.append("  \"entries\": [")
        analysis.timeline.forEachIndexed { index, entry ->
            if (index > 0) builder.append(",")
            builder.append("\n    {")
            builder.append("\"timestamp\": ${entry.timestamp}, ")
            builder.append("\"time\": \"${jsonEscape(formatDateTime(entry.timestamp))}\", ")
            builder.append("\"kind\": \"${entry.kind.label}\", ")
            builder.append("\"title\": \"${jsonEscape(entry.title)}\", ")
            builder.append("\"detail\": \"${jsonEscape(entry.detail)}\", ")
            builder.append(
                "\"connection_id\": " +
                    (entry.connectionId?.let { "\"${jsonEscape(it)}\"" } ?: "null") + ", "
            )
            builder.append("\"confidence\": \"${entry.confidence.label}\", ")
            appendStringArray(builder, "evidence", entry.evidence, "")
            builder.append("}")
        }
        builder.append(if (analysis.timeline.isEmpty()) "]\n" else "\n  ]\n")
        builder.append("}\n")
        return builder.toString()
    }

    private fun appendSession(
        builder: StringBuilder,
        summary: SessionSummary,
        indent: String
    ) {
        builder.append("${indent}\"session\": {")
        builder.append("\"id\": ${summary.sessionId}, ")
        builder.append("\"name\": \"${jsonEscape(summary.sessionName)}\", ")
        builder.append("\"imported\": ${summary.imported}, ")
        builder.append("\"status\": \"${jsonEscape(summary.status)}\", ")
        builder.append("\"started_at\": ${summary.startedAt}, ")
        builder.append("\"ended_at\": ${summary.endedAt ?: "null"}, ")
        builder.append("\"duration_ms\": ${summary.durationMs}}")
    }

    private fun appendConnection(builder: StringBuilder, connection: ConnectionInsight) {
        builder.append("{")
        builder.append("\"id\": \"${jsonEscape(connection.id)}\", ")
        builder.append("\"transport\": \"${jsonEscape(connection.transport)}\", ")
        builder.append("\"local_ip\": \"${jsonEscape(connection.localIp)}\", ")
        builder.append("\"local_port\": ${connection.localPort}, ")
        builder.append("\"remote_ip\": \"${jsonEscape(connection.remoteIp)}\", ")
        builder.append("\"remote_port\": ${connection.remotePort}, ")
        builder.append("\"first_seen_at\": ${connection.firstSeenAt}, ")
        builder.append("\"last_seen_at\": ${connection.lastSeenAt}, ")
        builder.append("\"duration_ms\": ${connection.durationMs}, ")
        builder.append("\"packets\": ${connection.packets}, ")
        builder.append("\"bytes\": ${connection.bytes}, ")
        builder.append("\"upload_bytes\": ${connection.uploadBytes}, ")
        builder.append("\"download_bytes\": ${connection.downloadBytes}, ")
        builder.append(
            "\"hostname\": " +
                (connection.hostname?.let { "\"${jsonEscape(it)}\"" } ?: "null") + ", "
        )
        builder.append(
            "\"sni\": " + (connection.sni?.let { "\"${jsonEscape(it)}\"" } ?: "null") + ", "
        )
        builder.append("\"status\": \"${jsonEscape(connection.status)}\", ")
        builder.append("\"confidence\": \"${connection.confidence.label}\", ")
        appendStringArray(builder, "evidence", connection.evidence, "")
        builder.append("}")
    }

    private fun appendStringArray(
        builder: StringBuilder,
        key: String,
        values: List<String>,
        indent: String
    ) {
        builder.append("$indent\"$key\": [")
        values.forEachIndexed { index, value ->
            if (index > 0) builder.append(", ")
            builder.append("\"${jsonEscape(value)}\"")
        }
        builder.append("]")
    }

    private fun decimal(value: Double): String {
        if (!value.isFinite()) return "0"
        return String.format(Locale.US, "%.4f", value)
    }

    private fun csvEscape(value: String): String {
        val needsQuotes = value.any { it == ',' || it == '"' || it == '\n' || it == '\r' }
        val escaped = value.replace("\"", "\"\"")
        return if (needsQuotes) "\"$escaped\"" else escaped
    }
}
