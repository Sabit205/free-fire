package com.ffni.inspector.terminal

import com.ffni.inspector.capture.CaptureController
import com.ffni.inspector.core.CaptureState
import com.ffni.inspector.core.Dir
import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.formatBytes
import com.ffni.inspector.core.formatDateTime
import com.ffni.inspector.core.formatDuration
import com.ffni.inspector.core.formatTime
import com.ffni.inspector.data.AppDatabase
import com.ffni.inspector.export.ExportFormat
import com.ffni.inspector.export.ExportManager
import java.util.Locale

/**
 * The terminal is intentionally a read-only diagnostics console. It operates
 * only on the app's own captured metadata and export directory; it cannot run
 * shell commands or reach other applications' private data.
 */
class TerminalEngine(
    private val database: AppDatabase,
    private val captureController: CaptureController,
    private val exportManager: ExportManager
) {

    suspend fun execute(rawCommand: String, selectedSessionId: Long?): List<String> {
        val commandLine = rawCommand.trim()
        if (commandLine.isEmpty()) return emptyList()
        val parts = commandLine.split(Regex("\\s+"))
        val command = parts.first().lowercase(Locale.US)
        val args = parts.drop(1)

        return try {
            when (command) {
                "help" -> help()
                "status" -> status()
                "connections" -> connections()
                "packets" -> packets(selectedSessionId, args.firstOrNull()?.toIntOrNull() ?: 20)
                "protocols" -> protocols(selectedSessionId)
                "dns" -> dns(selectedSessionId)
                "traffic" -> traffic(selectedSessionId)
                "statistics", "stats" -> statistics(selectedSessionId)
                "sessions" -> sessions(selectedSessionId)
                "export" -> export(selectedSessionId, args.firstOrNull())
                else -> listOf(
                    "unknown command: $command",
                    "type 'help' to list available commands"
                )
            }
        } catch (t: Throwable) {
            listOf("error: ${t.message ?: t.javaClass.simpleName}")
        }
    }

    private fun help(): List<String> = listOf(
        "Free Fire Network Inspector terminal",
        "",
        "  help                 show this command list",
        "  status               capture state and live counters",
        "  connections          active relayed connections",
        "  packets [n]          most recent stored packets (default 20)",
        "  protocols            packet/protocol distribution",
        "  dns                  recent DNS lookups",
        "  traffic              upload/download totals and top destinations",
        "  statistics           session totals and averages",
        "  sessions             capture session history",
        "  export [json|csv|pcap|analysis|connections|dns|timeline]",
        "                       export the selected session",
        "  clear                clear the terminal output",
        "",
        "This console only reads data captured by this app."
    )

    private fun status(): List<String> {
        val status = captureController.status.value
        val stats = captureController.stats.value
        val lines = mutableListOf<String>()
        lines += "state        : ${status.state.name}"
        lines += "session      : ${status.sessionName.ifBlank { "-" }} (id=${status.sessionId})"
        lines += "vpn address  : ${status.vpnAddress}"
        lines += "packages     : ${status.packages.joinToString(", ").ifBlank { "-" }}"
        if (status.startedAt > 0) {
            lines += "elapsed      : ${formatDuration(System.currentTimeMillis() - status.startedAt)}"
        }
        lines += "recording    : ${status.state == CaptureState.RUNNING}"
        lines += "packets      : ${stats.totalPackets} (${stats.packetsPerSecond}/s)"
        lines += "traffic      : up ${formatBytes(stats.uploadBytes)} / down ${formatBytes(stats.downloadBytes)}"
        lines += "connections  : ${stats.activeConnections} active / ${stats.connectionsTotal} total"
        lines += "dns / tls    : ${stats.dnsQueries} queries / ${stats.tlsHandshakes} ClientHellos"
        if (status.message != null) lines += "message      : ${status.message}"
        return lines
    }

    private fun connections(): List<String> {
        val active = captureController.connections.value
        if (active.isEmpty()) return listOf("(no active relayed connections)")
        val lines = mutableListOf(
            String.format(Locale.US, "%-5s %-7s %-22s %-10s %10s %10s", "PROTO", "STATE", "REMOTE", "HOST", "UP", "DOWN")
        )
        active.take(30).forEach { connection ->
            lines += String.format(
                Locale.US,
                "%-5s %-7s %-22s %-10s %10s %10s",
                connection.protocol,
                connection.state.take(7),
                "${connection.remoteIp}:${connection.remotePort}",
                connection.hostname?.take(10) ?: "-",
                formatBytes(connection.uploadBytes),
                formatBytes(connection.downloadBytes)
            )
        }
        return lines
    }

    private suspend fun packets(sessionId: Long?, limit: Int): List<String> {
        val session = resolveSession(sessionId) ?: return listOf("(no session selected)")
        val safeLimit = limit.coerceIn(1, 100)
        val events = database.eventDao().recentPackets(session.id, safeLimit)
        if (events.isEmpty()) return listOf("(no packets stored for session ${session.id})")
        val lines = mutableListOf(
            String.format(
                Locale.US,
                "%-8s %-12s %-5s %-4s %-24s %7s",
                "ID", "TIME", "PROTO", "DIR", "REMOTE", "SIZE"
            )
        )
        events.forEach { event ->
            lines += String.format(
                Locale.US,
                "%-8d %-12s %-5s %-4s %-24s %6dB",
                event.id,
                formatTime(event.timestamp),
                event.protocol,
                event.direction,
                "${event.remoteIp}:${event.remotePort}",
                event.sizeBytes
            )
        }
        return lines
    }

    private suspend fun protocols(sessionId: Long?): List<String> {
        val session = resolveSession(sessionId) ?: return listOf("(no session selected)")
        val aggregates = database.eventDao().protocolAggregates(session.id)
        if (aggregates.isEmpty()) return listOf("(no packet metadata stored yet)")
        val lines = mutableListOf(
            String.format(Locale.US, "%-8s %10s %12s", "PROTO", "PACKETS", "BYTES")
        )
        aggregates.forEach { aggregate ->
            lines += String.format(
                Locale.US,
                "%-8s %10d %12s",
                aggregate.protocol,
                aggregate.count,
                formatBytes(aggregate.bytes)
            )
        }
        return lines
    }

    private suspend fun dns(sessionId: Long?): List<String> {
        val session = resolveSession(sessionId) ?: return listOf("(no session selected)")
        val events = database.eventDao().recentDns(session.id, 30)
        if (events.isEmpty()) return listOf("(no DNS metadata stored)")
        val lines = mutableListOf<String>()
        events.forEach { event ->
            lines += String.format(
                Locale.US,
                "%s  %-6s %-28s %s",
                formatTime(event.timestamp),
                event.direction,
                event.hostname ?: "-",
                event.detail.orEmpty()
            )
        }
        return lines
    }

    private suspend fun traffic(sessionId: Long?): List<String> {
        val session = resolveSession(sessionId) ?: return listOf("(no session selected)")
        val directions = database.eventDao().directionAggregates(session.id)
        val top = database.eventDao().topDestinations(session.id, 10)
        val lines = mutableListOf<String>()
        val outbound = directions.firstOrNull { it.direction == Dir.OUT }
        val inbound = directions.firstOrNull { it.direction == Dir.IN }
        lines += "outbound : ${outbound?.count ?: 0} packets / ${formatBytes(outbound?.bytes ?: 0)}"
        lines += "inbound  : ${inbound?.count ?: 0} packets / ${formatBytes(inbound?.bytes ?: 0)}"
        lines += ""
        lines += "top destinations:"
        if (top.isEmpty()) {
            lines += "  (none)"
        } else {
            top.forEach { destination ->
                lines += String.format(
                    Locale.US,
                    "  %-16s %8d packets %12s",
                    destination.remoteIp,
                    destination.count,
                    formatBytes(destination.bytes)
                )
            }
        }
        return lines
    }

    private suspend fun statistics(sessionId: Long?): List<String> {
        val session = resolveSession(sessionId) ?: return listOf("(no session selected)")
        val packetCount = database.eventDao().packetCount(session.id)
        val dnsCount = database.eventDao().countByKind(session.id, Kind.DNS)
        val tlsCount = database.eventDao().countByKind(session.id, Kind.TLS)
        val connectionEvents = database.eventDao().countByKind(session.id, Kind.CONNECTION_OPEN)
        val sizeBuckets = database.eventDao().sizeBuckets(session.id)
        val lines = mutableListOf<String>()
        lines += "session      : ${session.name} (id=${session.id})"
        lines += "status       : ${session.status}"
        lines += "started      : ${formatDateTime(session.startedAt)}"
        lines += "ended        : ${session.endedAt?.let { formatDateTime(it) } ?: "live"}"
        lines += "duration     : ${formatDuration(session.durationMs)}"
        lines += "packets      : $packetCount"
        lines += "bytes        : ${formatBytes(session.byteCount)}"
        lines += "dns / tls    : $dnsCount / $tlsCount"
        lines += "connections  : $connectionEvents"
        if (packetCount > 0) {
            lines += "avg packet   : ${formatBytes(session.byteCount / packetCount.coerceAtLeast(1))}"
        }
        if (sizeBuckets.isNotEmpty()) {
            lines += "size buckets : " + sizeBuckets.joinToString("  ") {
                "${it.bucket}=${it.count}"
            }
        }
        return lines
    }

    private suspend fun sessions(selectedSessionId: Long?): List<String> {
        val all = database.sessionDao().allSessions()
        if (all.isEmpty()) return listOf("(no capture sessions)")
        val lines = mutableListOf(
            String.format(Locale.US, "%-4s %-28s %-10s %10s %12s", "ID", "NAME", "STATUS", "EVENTS", "BYTES")
        )
        all.take(40).forEach { session ->
            val marker = if (session.id == selectedSessionId) "*" else " "
            lines += String.format(
                Locale.US,
                "%s%-3d %-28s %-10s %10d %12s",
                marker,
                session.id,
                session.name.take(28),
                session.status,
                session.eventCount,
                formatBytes(session.byteCount)
            )
        }
        return lines
    }

    private suspend fun export(sessionId: Long?, formatArgument: String?): List<String> {
        val session = resolveSession(sessionId) ?: return listOf("(no session selected)")
        val format = when (formatArgument?.lowercase(Locale.US)) {
            null, "json" -> ExportFormat.JSON
            "csv" -> ExportFormat.CSV
            "pcap" -> ExportFormat.PCAP
            "analysis", "summary" -> ExportFormat.SUMMARY_JSON
            "connections" -> ExportFormat.CONNECTIONS_CSV
            "dns" -> ExportFormat.DNS_CSV
            "timeline" -> ExportFormat.TIMELINE_JSON
            else -> return listOf(
                "usage: export [json|csv|pcap|analysis|connections|dns|timeline]"
            )
        }
        val result = exportManager.exportSession(session.id, format)
        return listOf(
            "exported ${result.eventCount} events (${result.format.label})",
            "file: ${result.file.absolutePath}",
            "size: ${result.sizeLabel}",
            result.note
        )
    }

    private suspend fun resolveSession(sessionId: Long?) =
        if (sessionId != null) {
            database.sessionDao().get(sessionId)
        } else {
            database.sessionDao().latest()
        }
}
