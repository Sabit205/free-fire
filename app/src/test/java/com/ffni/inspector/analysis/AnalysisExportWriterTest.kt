package com.ffni.inspector.analysis

import com.ffni.inspector.core.Dir
import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.Proto
import com.ffni.inspector.core.SessionStatus
import com.ffni.inspector.data.SessionEntity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AnalysisExportWriterTest {

    private val analyzer = SessionAnalyzer()

    private fun sampleAnalysis(): SessionAnalysis {
        val events = listOf(
            AnalysisEvent(
                id = 1,
                timestamp = 1_000,
                kind = Kind.DNS,
                protocol = Proto.DNS,
                direction = Dir.OUT,
                localIp = "10.215.173.2",
                localPort = 5000,
                remoteIp = "10.215.173.1",
                remotePort = 53,
                sizeBytes = 50,
                connectionId = "dns:5000",
                hostname = "api.example.com",
                state = "QUERY",
                attribution = "VERIFIED",
                detail = "query A api.example.com"
            ),
            AnalysisEvent(
                id = 2,
                timestamp = 1_100,
                kind = Kind.DNS,
                protocol = Proto.DNS,
                direction = Dir.IN,
                localIp = "10.215.173.2",
                localPort = 5000,
                remoteIp = "10.215.173.1",
                remotePort = 53,
                sizeBytes = 70,
                connectionId = "dns:5000",
                hostname = "api.example.com",
                state = "ANSWERED",
                attribution = "VERIFIED",
                detail = "A 1.2.3.4 TTL 60"
            ),
            AnalysisEvent(
                id = 3,
                timestamp = 1_200,
                kind = Kind.CONNECTION_OPEN,
                protocol = Proto.TCP,
                direction = Dir.NONE,
                localIp = "10.215.173.2",
                localPort = 5000,
                remoteIp = "1.2.3.4",
                remotePort = 443,
                sizeBytes = 0,
                connectionId = "tcp:5000-1.2.3.4:443",
                hostname = "api.example.com",
                state = "ESTABLISHED",
                attribution = "VERIFIED",
                detail = "handshake completed"
            ),
            AnalysisEvent(
                id = 4,
                timestamp = 1_300,
                kind = Kind.TLS,
                protocol = Proto.TLS,
                direction = Dir.OUT,
                localIp = "10.215.173.2",
                localPort = 5000,
                remoteIp = "1.2.3.4",
                remotePort = 443,
                sizeBytes = 300,
                connectionId = "tcp:5000-1.2.3.4:443",
                hostname = "api.example.com",
                state = "CLIENT_HELLO",
                attribution = "VERIFIED",
                detail = "TLS ClientHello SNI observed"
            ),
            AnalysisEvent(
                id = 5,
                timestamp = 1_400,
                kind = Kind.PACKET,
                protocol = Proto.TCP,
                direction = Dir.OUT,
                localIp = "10.215.173.2",
                localPort = 5000,
                remoteIp = "1.2.3.4",
                remotePort = 443,
                sizeBytes = 100,
                connectionId = "tcp:5000-1.2.3.4:443",
                hostname = "api.example.com",
                state = null,
                attribution = "VERIFIED",
                detail = "TCP PSH,ACK payload=60 B"
            )
        )
        val session = SessionEntity(
            id = 12,
            name = "Export \"sample\", session",
            startedAt = 1_000,
            endedAt = 1_500,
            status = SessionStatus.COMPLETED
        )
        return analyzer.analyze(session, events)
    }

    @Test
    fun summaryJsonIsValidAndCarriesEvidence() {
        val analysis = sampleAnalysis()
        val json = AnalysisExportWriter.summaryJson(analysis, generatedAt = 42L)
        val root = JsonParser.parse(json).asObjectOrNull()!!

        assertEquals(AnalysisExportWriter.SUMMARY_SCHEMA, root.string("schema"))
        assertEquals(42L, root.long("generated_at"))
        val session = root.child("session")!!
        assertEquals(12L, session.long("id"))
        assertEquals("Export \"sample\", session", session.string("name"))
        assertEquals(false, session.bool("imported"))
        val summary = root.child("summary")!!
        assertEquals(analysis.summary.totalEvents.toLong(), summary.long("total_events"))
        assertEquals("VERIFIED", summary.string("confidence"))
        assertTrue(summary.array("evidence")!!.values.isNotEmpty())
        assertEquals(1, root.array("protocols")!!.values.size)
        assertTrue(root.array("top_connections")!!.values.isNotEmpty())
        assertEquals(1, root.array("dns_queries")!!.values.size)
        assertTrue(root.array("patterns")!!.values.isNotEmpty())
        assertTrue(root.array("notes")!!.values.isNotEmpty())
    }

    @Test
    fun timelineJsonContainsCorrelatedEntries() {
        val analysis = sampleAnalysis()
        val json = AnalysisExportWriter.timelineJson(analysis, generatedAt = 7L)
        val root = JsonParser.parse(json).asObjectOrNull()!!
        assertEquals(AnalysisExportWriter.TIMELINE_SCHEMA, root.string("schema"))
        assertEquals(7L, root.long("generated_at"))
        assertEquals(analysis.timeline.size.toLong(), root.long("entry_count"))
        val entries = root.array("entries")!!.values
        assertEquals(analysis.timeline.size, entries.size)
        val first = entries.first().asObjectOrNull()!!
        assertTrue(first.long("timestamp")!! >= 1_000L)
        assertTrue(first.string("kind")!!.isNotBlank())
    }

    @Test
    fun connectionAndDnsCsvHaveStableHeadersAndRows() {
        val analysis = sampleAnalysis()
        val connectionRows = AnalysisExportWriter.connectionsCsv(analysis)
            .lines()
            .filter { it.isNotEmpty() }
        assertEquals(analysis.connections.size + 1, connectionRows.size)
        assertTrue(connectionRows.first().startsWith("connection_id,transport"))
        assertTrue(connectionRows.drop(1).any { it.contains("api.example.com") })

        val dnsRows = AnalysisExportWriter.dnsCsv(analysis)
            .lines()
            .filter { it.isNotEmpty() }
        assertEquals(analysis.dnsQueries.size + 1, dnsRows.size)
        assertTrue(dnsRows.first().startsWith("name,first_seen_ms"))
        assertTrue(dnsRows.drop(1).any { it.contains("1.2.3.4") })
    }
}
