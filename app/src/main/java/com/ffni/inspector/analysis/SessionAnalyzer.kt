package com.ffni.inspector.analysis

import com.ffni.inspector.core.Dir
import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.Proto
import com.ffni.inspector.core.SessionStatus
import com.ffni.inspector.core.formatDuration
import com.ffni.inspector.core.formatTime
import com.ffni.inspector.data.SessionEntity
import java.util.Locale
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sqrt

/**
 * Pure-Kotlin analysis of one stored session.
 *
 * Every result is derived from events the app actually stored. When a value
 * cannot be established (for example packet counts with packet-event recording
 * disabled) the result says so instead of inventing a number.
 */
class SessionAnalyzer {

    fun analyze(session: SessionEntity, events: List<AnalysisEvent>): SessionAnalysis {
        val ordered = events.sortedWith(compareBy({ it.timestamp }, { it.id }))
        val packetEvents = ordered.filter { it.kind == Kind.PACKET }
        val dnsEvents = ordered.filter { it.kind == Kind.DNS }
        val tlsEvents = ordered.filter { it.kind == Kind.TLS }

        val eventFirst = ordered.minOfOrNull { it.timestamp }
        val eventLast = ordered.maxOfOrNull { it.timestamp }
        val startedAt = when {
            session.startedAt > 0 -> session.startedAt
            eventFirst != null -> eventFirst
            else -> 0L
        }
        val endedAt = session.endedAt?.takeIf { it > 0 }
            ?: eventLast?.takeIf { it >= startedAt }
        val durationMs = max(0L, (endedAt ?: startedAt) - startedAt)

        val connections = buildConnections(session, ordered)
        val dnsQueries = buildDnsQueries(dnsEvents, connections)

        val eventUpload = packetEvents.filter { it.direction == Dir.OUT }
            .sumOf { it.sizeBytes.toLong().coerceAtLeast(0L) }
        val eventDownload = packetEvents.filter { it.direction == Dir.IN }
            .sumOf { it.sizeBytes.toLong().coerceAtLeast(0L) }
        val eventBytes = eventUpload + eventDownload

        // Prefer stored packet events. Fall back to the session counters with
        // an explicit evidence line when packet events were not stored.
        val usingSessionCounters = packetEvents.isEmpty() &&
            (session.packetCount > 0 || session.byteCount > 0)
        val uploadBytes = if (usingSessionCounters) session.uploadBytes else eventUpload
        val downloadBytes = if (usingSessionCounters) session.downloadBytes else eventDownload
        val capturedBytes = if (usingSessionCounters) {
            session.byteCount
        } else {
            eventBytes
        }
        val totalPackets = if (usingSessionCounters) {
            session.packetCount
        } else {
            packetEvents.size.toLong()
        }

        val protocols = buildProtocols(packetEvents, ordered)
        val buckets = buildBuckets(packetEvents, startedAt, endedAt ?: eventLast)

        val uniqueRemoteIps = ordered.map { it.remoteIp }
            .filter { isValidRemote(it) }
            .distinct()
            .size
        val uniqueDomains = ordered.mapNotNull { it.hostname?.trim()?.takeIf(String::isNotBlank) }
            .map { it.lowercase(Locale.US) }
            .distinct()
            .size

        val dnsQueryCount = dnsEvents.count { it.state == "QUERY" }
        val dnsResponseCount = dnsEvents.count {
            it.state == "ANSWERED" || it.state == "RCODE_0"
        }
        val dnsFailures = dnsEvents.count { isDnsFailure(it) } +
            ordered.count { it.kind == Kind.NOTE && it.protocol == Proto.DNS && it.state == "FAILED" }

        val tlsConnectionIds = tlsEvents.map { it.connectionId }.filter { it.isNotBlank() }.distinct()
        val tcpConnections = connections.count { it.transport == Proto.TCP || it.transport == "TLS" }
        val udpConnections = connections.count { it.transport == Proto.UDP || it.transport == Proto.QUIC }
        val tlsConnections = if (tlsConnectionIds.isNotEmpty()) {
            tlsConnectionIds.size
        } else {
            connections.count { it.transport == "TLS" }
        }

        val confidence = overallEvidence(ordered)
        val summaryEvidence = buildList {
            add("${ordered.size} stored events analysed")
            if (usingSessionCounters) {
                add("packet and byte totals come from session counters; no PACKET events were stored")
            } else {
                add("packet and byte totals come from ${packetEvents.size} stored PACKET events")
            }
            add("${connections.size} connections grouped by captured connection id")
            if (dnsEvents.isNotEmpty()) add("${dnsEvents.size} DNS events observed directly")
            if (tlsEvents.isNotEmpty()) add("${tlsEvents.size} TLS ClientHello events observed directly")
        }

        val summary = SessionSummary(
            sessionId = session.id,
            sessionName = session.name,
            imported = session.imported,
            status = session.status,
            startedAt = startedAt,
            endedAt = endedAt,
            durationMs = durationMs,
            totalEvents = ordered.size,
            packetEvents = packetEvents.size,
            totalPackets = totalPackets,
            capturedBytes = capturedBytes,
            uploadBytes = uploadBytes,
            downloadBytes = downloadBytes,
            uploadDownloadRatio = if (downloadBytes > 0) {
                uploadBytes.toDouble() / downloadBytes.toDouble()
            } else {
                0.0
            },
            uniqueRemoteIps = uniqueRemoteIps,
            uniqueDomains = uniqueDomains,
            tcpConnections = tcpConnections,
            udpConnections = udpConnections,
            tlsConnections = tlsConnections,
            dnsQueries = dnsQueryCount,
            dnsResponses = dnsResponseCount,
            dnsFailures = dnsFailures,
            averagePacketSize = if (packetEvents.isNotEmpty()) {
                eventBytes.toDouble() / packetEvents.size
            } else if (totalPackets > 0) {
                capturedBytes.toDouble() / totalPackets
            } else {
                0.0
            },
            confidence = confidence,
            evidence = summaryEvidence
        )

        val bursts = detectBursts(packetEvents)
        val patterns = buildPatterns(
            ordered = ordered,
            packetEvents = packetEvents,
            dnsQueries = dnsQueries,
            buckets = buckets,
            bursts = bursts,
            durationMs = durationMs,
            uploadBytes = uploadBytes,
            downloadBytes = downloadBytes
        )

        val timelineBuild = buildTimeline(ordered, bursts.windows)
        val notes = buildNotes(
            session = session,
            ordered = ordered,
            packetEvents = packetEvents,
            dnsEvents = dnsEvents,
            timelineTruncated = timelineBuild.truncated,
            timelineTotal = timelineBuild.total
        )

        return SessionAnalysis(
            summary = summary,
            protocols = protocols,
            connections = connections,
            topConnections = connections.take(8),
            dnsQueries = dnsQueries,
            patterns = patterns,
            timeline = timelineBuild.entries,
            buckets = buckets,
            notes = notes
        )
    }

    fun connectionDetail(
        session: SessionEntity,
        events: List<AnalysisEvent>,
        connectionId: String
    ): ConnectionDetail? {
        val analysis = analyze(session, events)
        val connection = analysis.connections.firstOrNull { it.id == connectionId }
            ?: return null
        val group = events
            .filter { it.connectionId == connectionId && it.kind != Kind.GAME_EVENT }
            .sortedWith(compareBy({ it.timestamp }, { it.id }))
        return ConnectionDetail(connection = connection, events = group)
    }

    // --- connections ------------------------------------------------------

    private fun buildConnections(
        session: SessionEntity,
        events: List<AnalysisEvent>
    ): List<ConnectionInsight> {
        val groups = events
            .filter { it.connectionId.isNotBlank() }
            .filter { it.kind != Kind.DNS && it.kind != Kind.GAME_EVENT }
            .filter { !it.connectionId.startsWith("manual:") && !it.connectionId.startsWith("dns:") }
            .groupBy { it.connectionId }

        return groups.mapNotNull { (id, group) ->
            if (group.isEmpty()) return@mapNotNull null
            val firstSeenAt = group.minOf { it.timestamp }
            val lastSeenAt = group.maxOf { it.timestamp }
            val packetEvents = group.filter { it.kind == Kind.PACKET }
            val open = group.filter { it.kind == Kind.CONNECTION_OPEN }.minByOrNull { it.timestamp }
            val closes = group.filter { it.kind == Kind.CONNECTION_CLOSE }
            val lastClose = closes.maxByOrNull { it.timestamp }
            val tlsEvents = group.filter { it.kind == Kind.TLS }

            val endpoint = group.firstOrNull { isValidRemote(it.remoteIp) }
            val remoteIp = endpoint?.remoteIp ?: "-"
            val remotePort = endpoint?.remotePort ?: 0
            val localIp = group.firstOrNull { it.localIp.isNotBlank() }?.localIp ?: ""
            val localPort = group.firstOrNull { it.localPort > 0 }?.localPort ?: 0

            val eventUpload = packetEvents.filter { it.direction == Dir.OUT }
                .sumOf { it.sizeBytes.toLong().coerceAtLeast(0L) }
            val eventDownload = packetEvents.filter { it.direction == Dir.IN }
                .sumOf { it.sizeBytes.toLong().coerceAtLeast(0L) }
            val closeCounters = parseCloseCounters(lastClose?.detail)
            val upload = if (packetEvents.isNotEmpty()) eventUpload else closeCounters?.first ?: 0L
            val download = if (packetEvents.isNotEmpty()) eventDownload else closeCounters?.second ?: 0L
            val bytes = if (packetEvents.isNotEmpty()) eventUpload + eventDownload else upload + download

            val sni = tlsEvents.firstNotNullOfOrNull {
                it.hostname?.trim()?.takeIf(String::isNotBlank)
            }
            val hostname = sni
                ?: group.firstNotNullOfOrNull { it.hostname?.trim()?.takeIf(String::isNotBlank) }

            val transport = resolveTransport(open, group, tlsEvents)
            val status = when {
                lastClose?.state == "FAILED" -> "FAILED"
                lastClose != null -> lastClose.state?.takeIf { it.isNotBlank() } ?: "CLOSED"
                open != null -> if (session.imported) "NO_CLOSE" else "OPEN"
                else -> "OBSERVED"
            }

            val evidenceLevels = group.map { Evidence.from(it.attribution) }
            val confidence = when {
                !isValidRemote(remoteIp) -> Evidence.UNKNOWN
                evidenceLevels.any { it == Evidence.VERIFIED } -> Evidence.VERIFIED
                evidenceLevels.any { it == Evidence.INFERRED } -> Evidence.INFERRED
                else -> Evidence.UNKNOWN
            }

            val evidence = buildList {
                if (open != null) {
                    add("CONNECTION_OPEN observed at ${formatTime(open.timestamp)}")
                }
                if (lastClose != null) {
                    add("CONNECTION_CLOSE observed at ${formatTime(lastClose.timestamp)} (${lastClose.state ?: "CLOSED"})")
                }
                if (packetEvents.isNotEmpty()) {
                    add("${packetEvents.size} PACKET events")
                } else if (closeCounters != null) {
                    add("byte totals read from the relay close summary; no PACKET events stored")
                } else {
                    add("no PACKET events stored for this connection")
                }
                if (sni != null) add("TLS ClientHello SNI observed directly: $sni")
                if (hostname != null && sni == null) add("hostname correlated from observed DNS answers")
                if (group.any { Evidence.from(it.attribution) == Evidence.INFERRED }) {
                    add("transport/protocol was inferred from ports")
                }
            }

            ConnectionInsight(
                id = id,
                transport = transport,
                localIp = localIp,
                localPort = localPort,
                remoteIp = remoteIp,
                remotePort = remotePort,
                firstSeenAt = firstSeenAt,
                lastSeenAt = lastSeenAt,
                durationMs = max(0L, lastSeenAt - firstSeenAt),
                packets = packetEvents.size.toLong(),
                bytes = bytes,
                uploadBytes = upload,
                downloadBytes = download,
                hostname = hostname,
                sni = sni,
                status = status,
                confidence = confidence,
                evidence = evidence,
                eventCount = group.size
            )
        }.sortedWith(compareByDescending<ConnectionInsight> { it.bytes }.thenByDescending { it.lastSeenAt })
    }

    private fun resolveTransport(
        open: AnalysisEvent?,
        group: List<AnalysisEvent>,
        tlsEvents: List<AnalysisEvent>
    ): String {
        val base = when (open?.protocol) {
            Proto.TCP, Proto.UDP -> open.protocol
            else -> group.groupingBy { it.protocol }
                .eachCount()
                .maxByOrNull { it.value }
                ?.key
                ?: Proto.OTHER
        }
        val tlsSeen = tlsEvents.isNotEmpty() || group.any { it.protocol == Proto.TLS }
        val quicSeen = group.any { it.protocol == Proto.QUIC }
        return when {
            tlsSeen -> "TLS"
            base == Proto.UDP && quicSeen -> Proto.QUIC
            else -> base
        }
    }

    private fun parseCloseCounters(detail: String?): Pair<Long, Long>? {
        if (detail.isNullOrBlank()) return null
        val match = CLOSE_COUNTER_REGEX.find(detail) ?: return null
        val up = match.groupValues[1].toLongOrNull() ?: return null
        val down = match.groupValues[2].toLongOrNull() ?: return null
        return up to down
    }

    // --- DNS --------------------------------------------------------------

    private fun buildDnsQueries(
        dnsEvents: List<AnalysisEvent>,
        connections: List<ConnectionInsight>
    ): List<DnsQueryInsight> {
        if (dnsEvents.isEmpty()) return emptyList()

        val correlated = connections
            .mapNotNull { connection ->
                val host = connection.hostname?.lowercase(Locale.US) ?: return@mapNotNull null
                if (!isValidRemote(connection.remoteIp)) return@mapNotNull null
                host to connection.remoteIp
            }
            .groupBy({ it.first }, { it.second })
            .mapValues { it.value.toSet() }

        return dnsEvents
            .filter { !it.hostname.isNullOrBlank() }
            .groupBy { it.hostname!!.lowercase(Locale.US) }
            .map { (name, group) ->
                val queryCount = group.count { it.state == "QUERY" }
                val responseCount = group.count {
                    it.state == "ANSWERED" || it.state == "RCODE_0"
                }
                val failureCount = group.count { isDnsFailure(it) }
                val answerIps = LinkedHashSet<String>()
                group.forEach { event -> answerIps += extractDnsAddresses(event.detail) }
                val correlatedIps = correlated[name].orEmpty()
                val resolved = (answerIps + correlatedIps).take(24)

                val evidence = buildList {
                    add("$queryCount DNS QUERY event(s) observed")
                    if (responseCount > 0) add("$responseCount DNS response event(s) with success code")
                    if (failureCount > 0) add("$failureCount DNS failure indicator(s)")
                    if (answerIps.isNotEmpty()) {
                        add("address records read from DNS answers: ${answerIps.take(6).joinToString(", ")}")
                    }
                    if (correlatedIps.isNotEmpty()) {
                        add("${correlatedIps.size} remote IP(s) correlated through observed connections")
                    }
                }
                val confidence = when {
                    queryCount > 0 || responseCount > 0 -> Evidence.VERIFIED
                    resolved.isNotEmpty() -> Evidence.INFERRED
                    else -> Evidence.UNKNOWN
                }

                DnsQueryInsight(
                    name = group.firstNotNullOfOrNull { it.hostname } ?: name,
                    firstSeenAt = group.minOf { it.timestamp },
                    lastSeenAt = group.maxOf { it.timestamp },
                    queryCount = queryCount,
                    responseCount = responseCount,
                    failureCount = failureCount,
                    resolvedIps = resolved,
                    confidence = confidence,
                    evidence = evidence
                )
            }
            .sortedWith(compareByDescending<DnsQueryInsight> { it.queryCount }.thenByDescending { it.lastSeenAt })
    }

    private fun extractDnsAddresses(detail: String?): List<String> {
        if (detail.isNullOrBlank()) return emptyList()
        val result = LinkedHashSet<String>()
        DNS_ADDRESS_REGEX.findAll(detail).forEach { match ->
            val address = match.groupValues[1].trim().trimEnd('.')
            if (address.isNotEmpty() && address != "0.0.0.0") result += address
        }
        IPV4_REGEX.findAll(detail).forEach { match ->
            if (match.value != "0.0.0.0") result += match.value
        }
        return result.toList()
    }

    private fun isDnsFailure(event: AnalysisEvent): Boolean {
        val state = event.state.orEmpty()
        if (state == "FAILED") return true
        if (state.startsWith("RCODE_")) return state != "RCODE_0"
        return false
    }

    // --- protocol mix / traffic buckets ----------------------------------

    private fun buildProtocols(
        packetEvents: List<AnalysisEvent>,
        allEvents: List<AnalysisEvent>
    ): List<ProtocolStat> {
        val counts: Map<String, Pair<Long, Long>> = if (packetEvents.isNotEmpty()) {
            packetEvents.groupBy { it.protocol.ifBlank { Proto.OTHER } }
                .mapValues { (_, group) ->
                    group.size.toLong() to group.sumOf { it.sizeBytes.toLong().coerceAtLeast(0L) }
                }
        } else {
            allEvents.filter { it.kind == Kind.CONNECTION_OPEN || it.kind == Kind.TLS }
                .groupBy { it.protocol.ifBlank { Proto.OTHER } }
                .mapValues { (_, group) -> group.size.toLong() to 0L }
        }
        val total = counts.values.sumOf { it.first }
        return counts.entries
            .sortedByDescending { it.value.first }
            .map { (protocol, value) ->
                ProtocolStat(
                    protocol = protocol,
                    packets = value.first,
                    bytes = value.second,
                    sharePercent = if (total > 0) value.first * 100.0 / total else 0.0
                )
            }
    }

    private fun buildBuckets(
        packetEvents: List<AnalysisEvent>,
        start: Long,
        end: Long?
    ): List<TrafficBucket> {
        if (packetEvents.isEmpty()) return emptyList()
        val effectiveEnd = max(end ?: packetEvents.maxOf { it.timestamp }, start + 1L)
        val span = max(1_000L, effectiveEnd - start + 1L)
        val count = (span / 1_000L).coerceIn(1L, 30L).toInt()
        val width = max(1_000L, span / count)
        val buckets = ArrayList<TrafficBucket>(count)
        for (index in 0 until count) {
            buckets += TrafficBucket(
                startMs = start + index * width,
                packets = 0,
                bytes = 0,
                uploadBytes = 0,
                downloadBytes = 0
            )
        }
        packetEvents.forEach { event ->
            val index = ((event.timestamp - start) / width).toInt().coerceIn(0, count - 1)
            val current = buckets[index]
            val bytes = event.sizeBytes.toLong().coerceAtLeast(0L)
            buckets[index] = current.copy(
                packets = current.packets + 1,
                bytes = current.bytes + bytes,
                uploadBytes = current.uploadBytes + if (event.direction == Dir.OUT) bytes else 0L,
                downloadBytes = current.downloadBytes + if (event.direction == Dir.IN) bytes else 0L
            )
        }
        return buckets
    }

    // --- patterns ---------------------------------------------------------

    private class BurstDetection(
        val windows: List<Pair<Long, Int>>,
        val totalWindows: Int
    )

    private fun detectBursts(packetEvents: List<AnalysisEvent>): BurstDetection {
        if (packetEvents.size < 20) return BurstDetection(emptyList(), 0)
        val perSecond = packetEvents.groupingBy { it.timestamp / 1_000L }.eachCount()
        if (perSecond.size < 3) return BurstDetection(emptyList(), 0)
        val values = perSecond.values.map { it.toDouble() }
        val mean = values.average()
        val variance = values.sumOf { (it - mean) * (it - mean) } / values.size
        val std = sqrt(variance)
        val threshold = max(5.0, mean + 2.0 * std)
        val allWindows = perSecond.entries
            .filter { it.value >= threshold }
            .sortedBy { it.key }
        val windows = allWindows
            .sortedByDescending { it.value }
            .take(20)
            .sortedBy { it.key }
            .map { it.key * 1_000L to it.value }
        return BurstDetection(windows = windows, totalWindows = allWindows.size)
    }

    private fun buildPatterns(
        ordered: List<AnalysisEvent>,
        packetEvents: List<AnalysisEvent>,
        dnsQueries: List<DnsQueryInsight>,
        buckets: List<TrafficBucket>,
        bursts: BurstDetection,
        durationMs: Long,
        uploadBytes: Long,
        downloadBytes: Long
    ): List<PatternObservation> {
        val observations = mutableListOf<PatternObservation>()

        if (packetEvents.isEmpty()) {
            observations += PatternObservation(
                title = "Insufficient packet events for pattern analysis",
                detail = "This session contains ${ordered.size} event(s) but no PACKET events. " +
                    "Bursts, idle gaps, packet-size repetition and volume changes cannot be measured. " +
                    "Enable packet event recording before the next capture.",
                confidence = Evidence.UNKNOWN,
                evidence = listOf("0 PACKET events stored")
            )
            return observations
        }

        // Bursts.
        if (bursts.totalWindows > 0) {
            val peak = bursts.windows.maxByOrNull { it.second }
            val perSecond = packetEvents.groupingBy { it.timestamp / 1_000L }.eachCount()
            val mean = perSecond.values.average()
            observations += PatternObservation(
                title = "Burst activity detected",
                detail = "${bursts.totalWindows} one-second interval(s) exceeded an adaptive threshold " +
                    "(mean ${"%.1f".format(Locale.US, mean)} packets/s" +
                    (peak?.let { ", peak ${it.second} at ${formatTime(it.first)}" } ?: "") +
                    "). Counts only; no content is inferred.",
                confidence = Evidence.INFERRED,
                evidence = listOf(
                    "${packetEvents.size} PACKET events grouped per second",
                    "threshold = max(5, mean + 2 standard deviations)"
                )
            )
        }

        // Idle periods.
        val timestamps = packetEvents.map { it.timestamp }
        val gaps = timestamps.zipWithNext { first, second -> second - first }
        if (gaps.isNotEmpty()) {
            val sorted = gaps.sorted()
            val median = sorted[sorted.size / 2]
            val threshold = max(30_000L, median * 3L)
            val idleGaps = timestamps.zipWithNext()
                .map { (first, second) -> first to (second - first) }
                .filter { it.second >= threshold }
            if (idleGaps.isNotEmpty()) {
                val longest = idleGaps.maxByOrNull { it.second }!!
                observations += PatternObservation(
                    title = "Idle period(s) observed",
                    detail = "${idleGaps.size} gap(s) of at least ${formatDuration(threshold)} " +
                        "occurred between packets. Longest gap: ${formatDuration(longest.second)} " +
                        "starting at ${formatTime(longest.first)}.",
                    confidence = Evidence.INFERRED,
                    evidence = listOf(
                        "gap threshold = max(30 s, 3 x median inter-packet gap)",
                        "median inter-packet gap = ${median} ms"
                    )
                )
            }
        }

        // Repeated packet sizes.
        val sizeCounts = packetEvents
            .filter { it.sizeBytes > 0 }
            .groupingBy { it.sizeBytes }
            .eachCount()
        val repeatedThreshold = max(8, min(500, packetEvents.size / 100))
        val repeated = sizeCounts.entries
            .filter { it.value >= repeatedThreshold }
            .sortedByDescending { it.value }
            .take(3)
        if (repeated.isNotEmpty()) {
            observations += PatternObservation(
                title = "Repeated packet size observed",
                detail = repeated.joinToString("; ") { (size, count) ->
                    "$size B repeated $count times (${"%.1f".format(Locale.US, count * 100.0 / packetEvents.size)}%)"
                } + ". Repetition can indicate fixed-format control messages, keep-alives or " +
                    "padding; the app does not assume which.",
                confidence = Evidence.VERIFIED,
                evidence = listOf(
                    "${packetEvents.size} packet sizes counted",
                    "report threshold = max(8 packets, 1% of packets capped at 500)"
                )
            )
        }

        // Directional imbalance.
        if (uploadBytes > 0 && downloadBytes > 0) {
            val ratio = uploadBytes.toDouble() / downloadBytes.toDouble()
            if (ratio >= 5.0 || ratio <= 0.2) {
                val direction = if (ratio > 1.0) "upload" else "download"
                observations += PatternObservation(
                    title = "Directional volume imbalance",
                    detail = "$direction dominates the captured volume " +
                        "(${ratioLabel(uploadBytes, downloadBytes)}). " +
                        "This is a measurement, not a conclusion about game behaviour.",
                    confidence = Evidence.VERIFIED,
                    evidence = listOf("upload ${uploadBytes} B", "download ${downloadBytes} B")
                )
            }
        } else if (uploadBytes == 0L && downloadBytes > 0) {
            observations += PatternObservation(
                title = "Download-only volume observed",
                detail = "Captured packets contain only inbound bytes. Upload payload may not have " +
                    "been stored, or this endpoint only sent data during the captured window.",
                confidence = Evidence.INFERRED,
                evidence = listOf("upload 0 B", "download $downloadBytes B")
            )
        }

        // Repeated connection attempts.
        val openEvents = ordered.filter {
            it.kind == Kind.CONNECTION_OPEN && isValidRemote(it.remoteIp)
        }
        val attempts = openEvents
            .groupBy { "${it.remoteIp}:${it.remotePort}" }
            .filter { it.value.size >= 3 }
            .entries
            .sortedByDescending { it.value.size }
            .take(3)
        if (attempts.isNotEmpty()) {
            val detail = attempts.joinToString("; ") { (endpoint, group) ->
                val first = group.minOf { it.timestamp }
                val last = group.maxOf { it.timestamp }
                "$endpoint opened ${group.size} times between ${formatTime(first)} and ${formatTime(last)}"
            }
            observations += PatternObservation(
                title = "Repeated connection attempts",
                detail = "$detail. Reconnects can be normal (lobby refresh, matchmaking) or a sign of " +
                    "instability; the app reports the count only.",
                confidence = Evidence.VERIFIED,
                evidence = listOf("${openEvents.size} CONNECTION_OPEN events grouped by endpoint")
            )
        }

        // DNS frequency and repeated names.
        val dnsQueryTotal = dnsQueries.sumOf { it.queryCount }
        if (dnsQueryTotal > 0) {
            val minutes = max(durationMs, 1_000L) / 60_000.0
            val perMinute = dnsQueryTotal / minutes
            if (perMinute >= 10.0 && dnsQueryTotal >= 10) {
                observations += PatternObservation(
                    title = "High DNS query rate",
                    detail = "$dnsQueryTotal DNS queries in ${formatDuration(durationMs)} " +
                        "(${"%.1f".format(Locale.US, perMinute)}/min). A high rate can reflect " +
                        "retries, CDN rotation or short TTLs.",
                    confidence = Evidence.INFERRED,
                    evidence = listOf("DNS QUERY events counted", "session duration ${durationMs} ms")
                )
            }
            val repeatedNames = dnsQueries
                .filter { it.queryCount >= 5 }
                .sortedByDescending { it.queryCount }
                .take(3)
            if (repeatedNames.isNotEmpty()) {
                observations += PatternObservation(
                    title = "Repeated DNS lookups",
                    detail = repeatedNames.joinToString("; ") { "${it.name} x${it.queryCount}" } +
                        ". Repeated lookups may indicate cache misses or per-connection resolution.",
                    confidence = Evidence.VERIFIED,
                    evidence = repeatedNames.take(1).flatMap { it.evidence }
                )
            }
        }

        // Volume change across the session.
        if (buckets.size >= 2) {
            val midpoint = buckets.size / 2
            val firstHalf = buckets.take(midpoint).sumOf { it.bytes }
            val secondHalf = buckets.drop(midpoint).sumOf { it.bytes }
            if (firstHalf + secondHalf > 0 && abs(firstHalf - secondHalf) >= 1_024) {
                val ratio = if (secondHalf > 0) {
                    firstHalf.toDouble() / secondHalf.toDouble()
                } else {
                    Double.POSITIVE_INFINITY
                }
                if (ratio >= 3.0 || ratio <= 1.0 / 3.0) {
                    val direction = if (firstHalf > secondHalf) "decreased" else "increased"
                    observations += PatternObservation(
                        title = "Traffic volume changed during the session",
                        detail = "Captured volume $direction from the first half to the second half " +
                            "(${firstHalf} B then ${secondHalf} B). This is a bucket measurement only.",
                        confidence = Evidence.VERIFIED,
                        evidence = listOf("${buckets.size} traffic buckets compared at the midpoint")
                    )
                }
            }
        }

        // Failures and retransmissions.
        val failures = ordered.filter { isFailureIndicator(it) }
        if (failures.isNotEmpty()) {
            val reasons = failures
                .groupBy { it.state?.takeIf(String::isNotBlank) ?: it.kind }
                .entries
                .sortedByDescending { it.value.size }
                .take(3)
                .joinToString("; ") { "${it.key} x${it.value.size}" }
            observations += PatternObservation(
                title = "Failure indicators observed",
                detail = "${failures.size} failure indicator(s): $reasons. " +
                    "These are observed event states, not a diagnosis of the game or server.",
                confidence = Evidence.VERIFIED,
                evidence = listOf("FAILED/RCODE/timeout states counted from stored events")
            )
        }
        val retransmissions = ordered.count { it.state == "RETRANSMIT" }
        if (retransmissions >= 3) {
            observations += PatternObservation(
                title = "TCP retransmissions observed",
                detail = "$retransmissions retransmission/overlap note(s) were recorded. " +
                    "This can indicate loss, reordering or a stalled receiver.",
                confidence = Evidence.INFERRED,
                evidence = listOf("NOTE events with state RETRANSMIT")
            )
        }

        if (observations.isEmpty()) {
            observations += PatternObservation(
                title = "No threshold-crossing pattern detected",
                detail = "${packetEvents.size} packet events were analysed. No burst, idle, " +
                    "repeated-size, direction, retry or failure threshold was crossed.",
                confidence = Evidence.INFERRED,
                evidence = listOf("threshold-based analysis over stored PACKET events")
            )
        }

        return observations
    }

    private fun isFailureIndicator(event: AnalysisEvent): Boolean {
        val state = event.state.orEmpty()
        if (state == "FAILED") return true
        if (state.startsWith("RCODE_") && state != "RCODE_0") return true
        if (event.kind == Kind.CONNECTION_CLOSE) {
            val detail = event.detail.orEmpty().lowercase(Locale.US)
            return detail.contains("failed") ||
                detail.contains("timeout") ||
                detail.contains("reset")
        }
        if (event.kind == Kind.NOTE && event.protocol == Proto.DNS) {
            return state == "FAILED"
        }
        return false
    }

    // --- timeline ---------------------------------------------------------

    private class TimelineBuild(
        val entries: List<ProtocolTimelineEntry>,
        val total: Int,
        val truncated: Boolean
    )

    private fun buildTimeline(
        events: List<AnalysisEvent>,
        bursts: List<Pair<Long, Int>>
    ): TimelineBuild {
        val entries = ArrayList<ProtocolTimelineEntry>()
        events.forEach { event ->
            when (event.kind) {
                Kind.DNS -> {
                    val host = event.hostname ?: "unknown name"
                    val failed = isDnsFailure(event)
                    val kind = if (failed) TimelineKind.FAILURE else TimelineKind.DNS
                    val title = when {
                        failed -> "DNS failure $host"
                        event.state == "QUERY" -> "DNS query $host"
                        else -> "DNS answer $host"
                    }
                    entries += timelineEntry(event, kind, title, event.detail.orEmpty())
                }

                Kind.CONNECTION_OPEN -> {
                    val endpoint = endpointLabel(event)
                    entries += timelineEntry(
                        event,
                        TimelineKind.CONNECTION,
                        "OPEN ${event.protocol} $endpoint",
                        event.hostname?.takeIf(String::isNotBlank)
                            ?: event.detail.orEmpty()
                    )
                }

                Kind.TLS -> {
                    entries += timelineEntry(
                        event,
                        TimelineKind.TLS,
                        "TLS SNI ${event.hostname ?: "not visible"}",
                        event.detail.orEmpty()
                    )
                }

                Kind.CONNECTION_CLOSE -> {
                    val failed = event.state == "FAILED" || isFailureIndicator(event)
                    entries += timelineEntry(
                        event,
                        if (failed) TimelineKind.FAILURE else TimelineKind.CLOSE,
                        if (failed) "CLOSE failed ${endpointLabel(event)}" else "CLOSE ${endpointLabel(event)}",
                        event.detail.orEmpty()
                    )
                }

                Kind.NOTE -> {
                    if (isFailureIndicator(event)) {
                        entries += timelineEntry(
                            event,
                            TimelineKind.FAILURE,
                            "${event.protocol} ${event.state ?: "NOTE"} ${endpointLabel(event)}",
                            event.detail.orEmpty()
                        )
                    }
                }
            }
        }

        bursts.forEach { (timestamp, count) ->
            entries += ProtocolTimelineEntry(
                timestamp = timestamp,
                kind = TimelineKind.BURST,
                title = "BURST $count packets/s",
                detail = "Adaptive burst threshold crossed at ${formatTime(timestamp)}",
                connectionId = null,
                confidence = Evidence.INFERRED,
                evidence = listOf("packet timestamps grouped per second")
            )
        }

        entries.sortWith(compareBy({ it.timestamp }, { it.kind.ordinal }))
        val total = entries.size
        val truncated = total > MAX_TIMELINE_ENTRIES
        return TimelineBuild(
            entries = if (truncated) entries.take(MAX_TIMELINE_ENTRIES) else entries,
            total = total,
            truncated = truncated
        )
    }

    private fun timelineEntry(
        event: AnalysisEvent,
        kind: TimelineKind,
        title: String,
        detail: String
    ): ProtocolTimelineEntry = ProtocolTimelineEntry(
        timestamp = event.timestamp,
        kind = kind,
        title = title,
        detail = detail,
        connectionId = event.connectionId.takeIf { it.isNotBlank() },
        confidence = Evidence.from(event.attribution),
        evidence = listOf("${event.kind} event #${event.id} observed at ${formatTime(event.timestamp)}")
    )

    private fun endpointLabel(event: AnalysisEvent): String {
        val ip = event.remoteIp.takeIf { isValidRemote(it) } ?: "unknown"
        return if (event.remotePort > 0) "$ip:${event.remotePort}" else ip
    }

    // --- notes / helpers --------------------------------------------------

    private fun buildNotes(
        session: SessionEntity,
        ordered: List<AnalysisEvent>,
        packetEvents: List<AnalysisEvent>,
        dnsEvents: List<AnalysisEvent>,
        timelineTruncated: Boolean,
        timelineTotal: Int
    ): List<String> = buildList {
        if (session.imported) {
            add("Imported session: timestamps and metadata were preserved from the JSON file. " +
                "Imported data is labelled separately and is never mixed with live capture evidence.")
        }
        if (session.status == SessionStatus.RUNNING) {
            add("The session is still running; this analysis reflects stored events up to the newest event.")
        }
        if (ordered.isEmpty()) {
            add("No events are stored for this session.")
        }
        if (packetEvents.isEmpty() && ordered.isNotEmpty()) {
            add("No PACKET events were stored, so burst, idle and packet-size observations are unavailable. " +
                "Connection lifecycle, DNS and TLS metadata are still analysed.")
        }
        if (packetEvents.isNotEmpty() && session.packetCount > packetEvents.size) {
            add("The session counter reports ${session.packetCount} packets but ${packetEvents.size} PACKET " +
                "events are stored; pure ACKs are not stored as events, so the two totals differ.")
        }
        if (packetEvents.isNotEmpty() && session.byteCount > 0) {
            add("Byte totals can differ from the session counters: stored event sizes include IP/transport " +
                "headers, while session counters track relayed payload bytes.")
        }
        if (dnsEvents.isEmpty() && ordered.any { it.kind == Kind.PACKET || it.kind == Kind.CONNECTION_OPEN }) {
            add("No DNS metadata was observed. DoH/DoT, cached lookups made before capture, or missing DNS " +
                "events will leave hostnames unresolved.")
        }
        if (timelineTruncated) {
            add("The protocol timeline was truncated to the first $MAX_TIMELINE_ENTRIES of $timelineTotal entries.")
        }
        add("Patterns are observations, not conclusions about gameplay, cheating or server behaviour.")
    }

    private fun overallEvidence(events: List<AnalysisEvent>): Evidence {
        if (events.isEmpty()) return Evidence.UNKNOWN
        val levels = events.map { Evidence.from(it.attribution) }
        return when {
            levels.any { it == Evidence.VERIFIED } -> Evidence.VERIFIED
            levels.any { it == Evidence.INFERRED } -> Evidence.INFERRED
            else -> Evidence.UNKNOWN
        }
    }

    private fun isValidRemote(ip: String?): Boolean =
        !ip.isNullOrBlank() && ip != "-" && ip != "0.0.0.0"

    private fun ratioLabel(upload: Long, download: Long): String {
        if (download <= 0) return "$upload B up / 0 B down"
        val ratio = upload.toDouble() / download.toDouble()
        return "${"%.2f".format(Locale.US, ratio)}:1 (up $upload B / down $download B)"
    }

    companion object {
        const val MAX_TIMELINE_ENTRIES = 3_000

        private val CLOSE_COUNTER_REGEX = Regex("""up=(\d+)\s*B\s+down=(\d+)\s*B""")
        private val DNS_ADDRESS_REGEX = Regex("""(?i)\b(?:A|AAAA)\s+([0-9a-f:.]+)""")
        private val IPV4_REGEX = Regex("""\b(?:\d{1,3}\.){3}\d{1,3}\b""")
    }
}
