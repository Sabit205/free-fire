package com.ffni.inspector.export

import android.content.Context
import android.net.Uri
import androidx.core.content.FileProvider
import com.ffni.inspector.analysis.AnalysisExportWriter
import com.ffni.inspector.analysis.SessionAnalysis
import com.ffni.inspector.analysis.SessionAnalyzer
import com.ffni.inspector.core.formatBytes
import com.ffni.inspector.core.formatDateTime
import com.ffni.inspector.core.formatFileTimestamp
import com.ffni.inspector.core.jsonEscape
import com.ffni.inspector.data.AppDatabase
import com.ffni.inspector.data.EventEntity
import com.ffni.inspector.data.IntelligenceEventEntity
import com.ffni.inspector.data.SessionEntity
import java.io.File
import java.util.Locale

enum class ExportFormat(val extension: String, val mimeType: String, val label: String) {
    JSON("json", "application/json", "JSON"),
    CSV("csv", "text/csv", "CSV"),
    PCAP("pcap", "application/vnd.tcpdump.pcap", "PCAP (headers only)"),
    SUMMARY_JSON("analysis.json", "application/json", "Analysis summary JSON"),
    CONNECTIONS_CSV("connections.csv", "text/csv", "Connections CSV"),
    DNS_CSV("dns.csv", "text/csv", "DNS CSV"),
    TIMELINE_JSON("timeline.json", "application/json", "Protocol timeline JSON");

    val isAnalysis: Boolean
        get() = this == SUMMARY_JSON || this == CONNECTIONS_CSV ||
            this == DNS_CSV || this == TIMELINE_JSON
}

data class ExportResult(
    val file: File,
    val uri: Uri,
    val format: ExportFormat,
    val eventCount: Int,
    val note: String
) {
    val displayName: String get() = file.name
    val sizeLabel: String get() = formatBytes(file.length())
}

/**
 * Exports only metadata that the app actually captured. No payload, token or
 * credential is ever included.
 */
class ExportManager(
    private val context: Context,
    private val database: AppDatabase,
    private val analyzer: SessionAnalyzer = SessionAnalyzer()
) {

    suspend fun exportSession(sessionId: Long, format: ExportFormat): ExportResult {
        val session = database.sessionDao().get(sessionId)
            ?: throw IllegalStateException("Session $sessionId was not found")

        val directory = File(
            context.getExternalFilesDir(null) ?: context.filesDir,
            "exports"
        ).apply { mkdirs() }

        val baseName = "${sanitize(session.name)}-${formatFileTimestamp(System.currentTimeMillis())}"
        val file = File(directory, "$baseName.${format.extension}")

        var eventCount: Int
        var note: String

        if (format.isAnalysis) {
            val events = database.eventDao().analysisEvents(sessionId)
            val analysis = analyzer.analyze(session, events)
            when (format) {
                ExportFormat.SUMMARY_JSON -> writeText(
                    file,
                    AnalysisExportWriter.summaryJson(analysis)
                )

                ExportFormat.CONNECTIONS_CSV -> writeText(
                    file,
                    AnalysisExportWriter.connectionsCsv(analysis)
                )

                ExportFormat.DNS_CSV -> writeText(
                    file,
                    AnalysisExportWriter.dnsCsv(analysis)
                )

                ExportFormat.TIMELINE_JSON -> writeText(
                    file,
                    AnalysisExportWriter.timelineJson(analysis)
                )

                else -> error("Not an analysis format: $format")
            }
            eventCount = analysis.summary.totalEvents
            note = analysisNote(format, analysis)
        } else {
            val events = database.eventDao().allForSession(sessionId)
            val intelligenceEvents = database.intelligenceDao().allForSession(sessionId)
            when (format) {
                ExportFormat.JSON -> writeJson(file, session, events, intelligenceEvents)
                ExportFormat.CSV -> writeCsv(file, events)
                ExportFormat.PCAP -> writePcap(file, events)
                else -> error("Unsupported live export format: $format")
            }
            eventCount = if (format == ExportFormat.JSON) {
                events.size + intelligenceEvents.size
            } else {
                events.size
            }
            note = when (format) {
                ExportFormat.PCAP ->
                    "PCAP contains observed IP/TCP/UDP headers only. Payloads are omitted; original IP lengths are preserved."

                else ->
                    "Export contains captured connection and packet metadata only. No payloads or credentials are included."
            }
        }

        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            file
        )
        return ExportResult(
            file = file,
            uri = uri,
            format = format,
            eventCount = eventCount,
            note = note
        )
    }

    private fun analysisNote(format: ExportFormat, analysis: SessionAnalysis): String {
        val imported = if (analysis.summary.imported) " Imported session data is included." else ""
        return when (format) {
            ExportFormat.SUMMARY_JSON ->
                "Derived analysis only: counts, correlations and observations from stored metadata.$imported"

            ExportFormat.CONNECTIONS_CSV ->
                "One row per correlated connection. Values are derived from stored events.$imported"

            ExportFormat.DNS_CSV ->
                "One row per observed DNS name. Address records and correlations are listed.$imported"

            ExportFormat.TIMELINE_JSON ->
                "Correlated protocol events. Burst entries are observations, not captured packets.$imported"

            else -> "Derived analysis export.$imported"
        }
    }

    private fun writeText(file: File, text: String) {
        file.writeText(text)
    }

    private fun writeJson(
        file: File,
        session: SessionEntity,
        events: List<EventEntity>,
        intelligenceEvents: List<IntelligenceEventEntity>
    ) {
        file.bufferedWriter().use { writer ->
            writer.write("{\n")
            writer.write("  \"schema\": \"ffni.session.export.v1\",\n")
            writer.write("  \"exported_at\": ${System.currentTimeMillis()},\n")
            writer.write("  \"session\": {\n")
            writer.write("    \"id\": ${session.id},\n")
            writer.write("    \"name\": \"${jsonEscape(session.name)}\",\n")
            writer.write("    \"started_at\": ${session.startedAt},\n")
            writer.write("    \"ended_at\": ${session.endedAt ?: 0L},\n")
            writer.write("    \"packages\": \"${jsonEscape(session.packages)}\",\n")
            writer.write("    \"status\": \"${jsonEscape(session.status)}\",\n")
            writer.write("    \"packet_count\": ${session.packetCount},\n")
            writer.write("    \"byte_count\": ${session.byteCount},\n")
            writer.write("    \"event_count\": ${session.eventCount},\n")
            writer.write("    \"upload_bytes\": ${session.uploadBytes},\n")
            writer.write("    \"download_bytes\": ${session.downloadBytes},\n")
            writer.write("    \"imported\": ${session.imported}\n")
            writer.write("  },\n")
            writer.write("  \"events\": [\n")
            events.forEachIndexed { index, event ->
                writer.write("    {")
                writer.write("\"id\":${event.id},")
                writer.write("\"timestamp\":${event.timestamp},")
                writer.write("\"kind\":\"${jsonEscape(event.kind)}\",")
                writer.write("\"protocol\":\"${jsonEscape(event.protocol)}\",")
                writer.write("\"direction\":\"${jsonEscape(event.direction)}\",")
                writer.write("\"local_ip\":\"${jsonEscape(event.localIp)}\",")
                writer.write("\"local_port\":${event.localPort},")
                writer.write("\"remote_ip\":\"${jsonEscape(event.remoteIp)}\",")
                writer.write("\"remote_port\":${event.remotePort},")
                writer.write("\"size_bytes\":${event.sizeBytes},")
                writer.write("\"connection_id\":\"${jsonEscape(event.connectionId)}\",")
                writer.write("\"hostname\":${event.hostname?.let { "\"${jsonEscape(it)}\"" } ?: "null"},")
                writer.write("\"state\":${event.state?.let { "\"${jsonEscape(it)}\"" } ?: "null"},")
                writer.write("\"attribution\":\"${jsonEscape(event.attribution)}\",")
                writer.write("\"app_package\":${event.appPackage?.let { "\"${jsonEscape(it)}\"" } ?: "null"},")
                writer.write("\"detail\":${event.detail?.let { "\"${jsonEscape(it)}\"" } ?: "null"},")
                writer.write("\"header_hex\":${event.headerHex?.let { "\"${jsonEscape(it)}\"" } ?: "null"}")
                writer.write("}")
                if (index < events.lastIndex) writer.write(",")
                writer.write("\n")
            }
            writer.write("  ],\n")
            writer.write("  \"intelligence_events\": [\n")
            intelligenceEvents.forEachIndexed { index, event ->
                writer.write("    {")
                writer.write("\"timestamp\":${event.timestamp},")
                writer.write("\"category\":\"${jsonEscape(event.category)}\",")
                writer.write("\"source\":\"${jsonEscape(event.source)}\",")
                writer.write("\"detector\":\"${jsonEscape(event.detector)}\",")
                writer.write("\"confidence\":\"${jsonEscape(event.confidence)}\",")
                writer.write("\"status\":\"${jsonEscape(event.status)}\",")
                writer.write("\"evidence\":\"${jsonEscape(event.evidence)}\",")
                writer.write("\"mode\":${event.mode?.let { "\"${jsonEscape(it)}\"" } ?: "null"}")
                writer.write("}")
                if (index < intelligenceEvents.lastIndex) writer.write(",")
                writer.write("\n")
            }
            writer.write("  ]\n")
            writer.write("}\n")
        }
    }

    private fun writeCsv(file: File, events: List<EventEntity>) {
        file.bufferedWriter().use { writer ->
            writer.write(
                "id,timestamp_ms,timestamp,kind,protocol,direction,local_ip,local_port," +
                    "remote_ip,remote_port,size_bytes,connection_id,hostname,state," +
                    "attribution,app_package,detail\n"
            )
            for (event in events) {
                writer.write(
                    listOf(
                        event.id.toString(),
                        event.timestamp.toString(),
                        formatDateTime(event.timestamp),
                        event.kind,
                        event.protocol,
                        event.direction,
                        event.localIp,
                        event.localPort.toString(),
                        event.remoteIp,
                        event.remotePort.toString(),
                        event.sizeBytes.toString(),
                        event.connectionId,
                        event.hostname.orEmpty(),
                        event.state.orEmpty(),
                        event.attribution,
                        event.appPackage.orEmpty(),
                        event.detail.orEmpty()
                    ).joinToString(",") { csvEscape(it) }
                )
                writer.write("\n")
            }
        }
    }

    private fun writePcap(file: File, events: List<EventEntity>) {
        val records = PcapFormat.recordsFromEvents(events)
        file.outputStream().use { output -> PcapFormat.write(output, records) }
    }

    private fun csvEscape(value: String): String {
        val needsQuotes = value.any { it == ',' || it == '"' || it == '\n' || it == '\r' }
        val escaped = value.replace("\"", "\"\"")
        return if (needsQuotes) "\"$escaped\"" else escaped
    }

    private fun sanitize(name: String): String {
        val base = name.trim().lowercase(Locale.US)
            .replace(Regex("[^a-z0-9._-]+"), "-")
            .trim('-')
            .take(48)
        return base.ifBlank { "capture" }
    }
}
