package com.ffni.inspector.analysis

import com.ffni.inspector.core.Attribution
import com.ffni.inspector.core.Dir
import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.Proto
import com.ffni.inspector.core.SessionStatus
import com.ffni.inspector.data.SessionEntity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SessionAnalyzerTest {

    private val analyzer = SessionAnalyzer()

    @Test
    fun correlatesConnectionsDnsTlsAndPatterns() {
        val connection = "tcp:5000-1.2.3.4:443"
        val events = mutableListOf(
            event(
                id = 1, timestamp = 1_000, kind = Kind.DNS, protocol = Proto.DNS,
                direction = Dir.OUT, remoteIp = "10.215.173.1", remotePort = 53,
                size = 40, connectionId = "dns:5000", hostname = "api.example.com",
                state = "QUERY", detail = "query A api.example.com"
            ),
            event(
                id = 2, timestamp = 1_100, kind = Kind.DNS, protocol = Proto.DNS,
                direction = Dir.IN, remoteIp = "10.215.173.1", remotePort = 53,
                size = 60, connectionId = "dns:5000", hostname = "api.example.com",
                state = "ANSWERED", detail = "A 1.2.3.4 TTL 60"
            ),
            event(
                id = 3, timestamp = 1_200, kind = Kind.CONNECTION_OPEN, protocol = Proto.TCP,
                direction = Dir.NONE, size = 0, connectionId = connection,
                hostname = "api.example.com", state = "ESTABLISHED",
                detail = "TCP handshake completed"
            ),
            event(
                id = 4, timestamp = 1_300, kind = Kind.PACKET, protocol = Proto.TCP,
                direction = Dir.OUT, size = 100, connectionId = connection,
                hostname = "api.example.com"
            ),
            event(
                id = 5, timestamp = 1_400, kind = Kind.TLS, protocol = Proto.TLS,
                direction = Dir.OUT, size = 300, connectionId = connection,
                hostname = "api.example.com", state = "CLIENT_HELLO",
                detail = "TLS ClientHello SNI observed"
            ),
            event(
                id = 6, timestamp = 1_500, kind = Kind.PACKET, protocol = Proto.TCP,
                direction = Dir.IN, size = 200, connectionId = connection,
                hostname = "api.example.com"
            )
        )
        repeat(10) { index ->
            events += event(
                id = 10L + index, timestamp = 1_600L + index, kind = Kind.PACKET,
                protocol = Proto.TCP, direction = Dir.OUT, size = 1_000,
                connectionId = connection, hostname = "api.example.com"
            )
        }
        events += event(
            id = 30, timestamp = 1_800, kind = Kind.CONNECTION_CLOSE, protocol = Proto.TCP,
            direction = Dir.NONE, size = 0, connectionId = connection,
            hostname = "api.example.com", state = "CLOSED",
            detail = "closed: connection closed | up=10100 B down=200 B"
        )
        val failed = "udp:6000-5.6.7.8:8443"
        events += event(
            id = 31, timestamp = 2_000, kind = Kind.CONNECTION_OPEN, protocol = Proto.UDP,
            direction = Dir.NONE, remoteIp = "5.6.7.8", remotePort = 8443, size = 0,
            connectionId = failed, state = "OPEN", detail = "UDP flow observed"
        )
        events += event(
            id = 32, timestamp = 2_100, kind = Kind.CONNECTION_CLOSE, protocol = Proto.UDP,
            direction = Dir.NONE, remoteIp = "5.6.7.8", remotePort = 8443, size = 0,
            connectionId = failed, state = "FAILED", detail = "connection failed: timeout"
        )

        val session = SessionEntity(
            id = 7,
            name = "test session",
            startedAt = 1_000,
            endedAt = 2_100,
            status = SessionStatus.COMPLETED
        )
        val analysis = analyzer.analyze(session, events)

        assertEquals(7L, analysis.summary.sessionId)
        assertEquals(events.size, analysis.summary.totalEvents)
        assertEquals(12, analysis.summary.packetEvents)
        assertEquals(3, analysis.summary.uniqueRemoteIps)
        assertEquals(1, analysis.summary.uniqueDomains)
        assertEquals(1, analysis.summary.tlsConnections)
        assertEquals(1, analysis.summary.dnsQueries)
        assertEquals(1, analysis.summary.dnsResponses)
        assertEquals(Evidence.VERIFIED, analysis.summary.confidence)
        assertEquals(10_100L, analysis.summary.uploadBytes)
        assertEquals(200L, analysis.summary.downloadBytes)

        assertEquals(2, analysis.connections.size)
        val tcp = analysis.connections.first { it.id == connection }
        assertEquals("TLS", tcp.transport)
        assertEquals("api.example.com", tcp.hostname)
        assertEquals("api.example.com", tcp.sni)
        assertEquals("CLOSED", tcp.status)
        assertEquals(12L, tcp.packets)
        assertEquals(10_300L, tcp.bytes)
        assertEquals(Evidence.VERIFIED, tcp.confidence)
        assertTrue(tcp.evidence.any { it.contains("SNI") })

        val udp = analysis.connections.first { it.id == failed }
        assertEquals("UDP", udp.transport)
        assertEquals("FAILED", udp.status)

        val dns = analysis.dnsQueries.single()
        assertEquals("api.example.com", dns.name)
        assertEquals(1, dns.queryCount)
        assertEquals(1, dns.responseCount)
        assertTrue(dns.resolvedIps.contains("1.2.3.4"))
        assertEquals(Evidence.VERIFIED, dns.confidence)

        assertTrue(analysis.patterns.any { it.title == "Repeated packet size observed" })
        assertTrue(analysis.patterns.any { it.title == "Failure indicators observed" })
        assertTrue(analysis.patterns.any { it.title == "Directional volume imbalance" })

        val kinds = analysis.timeline.map { it.kind }.toSet()
        assertTrue(TimelineKind.DNS in kinds)
        assertTrue(TimelineKind.CONNECTION in kinds)
        assertTrue(TimelineKind.TLS in kinds)
        assertTrue(TimelineKind.CLOSE in kinds)
        assertTrue(TimelineKind.FAILURE in kinds)

        val detail = analyzer.connectionDetail(session, events, connection)
        assertNotNull(detail)
        assertEquals(15, detail!!.events.size)
        assertTrue(detail.events.zipWithNext().all { (a, b) -> a.timestamp <= b.timestamp })
    }

    @Test
    fun detectsBurstsWithEnoughBaselineSeconds() {
        val events = mutableListOf<AnalysisEvent>()
        var id = 1L
        repeat(25) { index ->
            events += event(
                id = id++, timestamp = 10_000L + index, kind = Kind.PACKET,
                protocol = Proto.UDP, direction = Dir.OUT, size = 64,
                connectionId = "udp:1-9.9.9.9:9999"
            )
        }
        repeat(9) { second ->
            events += event(
                id = id++, timestamp = 11_000L + second * 1_000L, kind = Kind.PACKET,
                protocol = Proto.UDP, direction = Dir.OUT, size = 64,
                connectionId = "udp:1-9.9.9.9:9999"
            )
        }
        val session = SessionEntity(
            id = 1, name = "burst", startedAt = 10_000, endedAt = 20_000,
            status = SessionStatus.COMPLETED
        )
        val analysis = analyzer.analyze(session, events)
        assertTrue(analysis.patterns.any { it.title == "Burst activity detected" })
        assertTrue(analysis.timeline.any { it.kind == TimelineKind.BURST })
    }

    @Test
    fun usesSessionCountersWhenNoPacketEventsAreStored() {
        val session = SessionEntity(
            id = 2, name = "counters", startedAt = 1_000, endedAt = 2_000,
            status = SessionStatus.COMPLETED, packetCount = 500, byteCount = 20_000,
            uploadBytes = 8_000, downloadBytes = 12_000, eventCount = 2
        )
        val events = listOf(
            event(
                id = 1, timestamp = 1_100, kind = Kind.CONNECTION_OPEN, protocol = Proto.TCP,
                direction = Dir.NONE, size = 0, connectionId = "tcp:1-1.1.1.1:443"
            ),
            event(
                id = 2, timestamp = 1_900, kind = Kind.CONNECTION_CLOSE, protocol = Proto.TCP,
                direction = Dir.NONE, size = 0, connectionId = "tcp:1-1.1.1.1:443",
                state = "CLOSED", detail = "closed: done | up=8000 B down=12000 B"
            )
        )
        val analysis = analyzer.analyze(session, events)
        assertEquals(500L, analysis.summary.totalPackets)
        assertEquals(20_000L, analysis.summary.capturedBytes)
        assertEquals(8_000L, analysis.summary.uploadBytes)
        assertEquals(12_000L, analysis.summary.downloadBytes)
        assertTrue(analysis.notes.any { it.contains("No PACKET events") })
        assertEquals(0, analysis.summary.packetEvents)
        val pieced = analysis.patterns.single()
        assertEquals("Insufficient packet events for pattern analysis", pieced.title)
        assertEquals(Evidence.UNKNOWN, pieced.confidence)
        val connection = analysis.connections.single()
        assertEquals(8_000L, connection.uploadBytes)
        assertEquals(12_000L, connection.downloadBytes)
        assertTrue(connection.evidence.any { it.contains("relay close summary") })
    }

    @Test
    fun emptySessionIsUnknownNotFabricated() {
        val session = SessionEntity(
            id = 3, name = "empty", startedAt = 1_000, endedAt = 2_000,
            status = SessionStatus.COMPLETED
        )
        val analysis = analyzer.analyze(session, emptyList())
        assertEquals(0, analysis.summary.totalEvents)
        assertEquals(0L, analysis.summary.totalPackets)
        assertEquals(Evidence.UNKNOWN, analysis.summary.confidence)
        assertTrue(analysis.connections.isEmpty())
        assertTrue(analysis.notes.any { it.contains("No events") })
    }

    @Test
    fun importedSessionIsLabelledAndHasNoLiveAssumptions() {
        val session = SessionEntity(
            id = 4, name = "imported", startedAt = 1_000, endedAt = null,
            status = SessionStatus.COMPLETED, imported = true
        )
        val events = listOf(
            event(
                id = 1, timestamp = 1_100, kind = Kind.CONNECTION_OPEN, protocol = Proto.TCP,
                direction = Dir.NONE, size = 0, connectionId = "tcp:1-1.1.1.1:443"
            )
        )
        val analysis = analyzer.analyze(session, events)
        assertEquals(true, analysis.summary.imported)
        assertEquals("NO_CLOSE", analysis.connections.single().status)
        assertTrue(analysis.notes.any { it.contains("Imported session") })
        assertNull(analysis.connections.single().sni)
    }

    private fun event(
        id: Long,
        timestamp: Long,
        kind: String,
        protocol: String,
        direction: String,
        remoteIp: String = "1.2.3.4",
        remotePort: Int = 443,
        size: Int = 100,
        connectionId: String = "tcp:5000-1.2.3.4:443",
        hostname: String? = null,
        state: String? = null,
        detail: String? = null,
        attribution: String = Attribution.VERIFIED
    ): AnalysisEvent = AnalysisEvent(
        id = id,
        timestamp = timestamp,
        kind = kind,
        protocol = protocol,
        direction = direction,
        localIp = "10.215.173.2",
        localPort = 5000,
        remoteIp = remoteIp,
        remotePort = remotePort,
        sizeBytes = size,
        connectionId = connectionId,
        hostname = hostname,
        state = state,
        attribution = attribution,
        detail = detail
    )
}
