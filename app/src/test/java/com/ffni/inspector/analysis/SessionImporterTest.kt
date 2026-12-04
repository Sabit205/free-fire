package com.ffni.inspector.analysis

import com.ffni.inspector.core.Dir
import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.Proto
import com.ffni.inspector.core.SessionStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SessionImporterTest {

    private val importer = SessionImporter()

    @Test
    fun importsValidExportAndPreservesTimestampsAndMetadata() {
        val json = """
            {
              "schema": "ffni.session.export.v1",
              "exported_at": 1700000009000,
              "unknown_root": {"kept": "ignored"},
              "session": {
                "id": 99,
                "name": "Imported \"test\"",
                "started_at": 1700000000000,
                "ended_at": 1700000005000,
                "packages": "com.dts.freefireth",
                "status": "COMPLETED",
                "packet_count": 2,
                "byte_count": 300,
                "event_count": 3,
                "upload_bytes": 100,
                "download_bytes": 200,
                "unknown_field": true
              },
              "events": [
                {
                  "id": 1,
                  "timestamp": 1700000000100,
                  "kind": "packet",
                  "protocol": "tcp",
                  "direction": "out",
                  "local_ip": "10.215.173.2",
                  "local_port": 1234,
                  "remote_ip": "1.2.3.4",
                  "remote_port": 443,
                  "size_bytes": 100,
                  "connection_id": "tcp:1234-1.2.3.4:443",
                  "hostname": "api.example.com",
                  "attribution": "VERIFIED",
                  "detail": "hello, \"world\"",
                  "custom_event_field": 42
                },
                {
                  "id": 2,
                  "timestamp": 1700000000200,
                  "kind": "DNS",
                  "protocol": "DNS",
                  "direction": "IN",
                  "remote_ip": "8.8.8.8",
                  "remote_port": 53,
                  "size_bytes": 200,
                  "state": "ANSWERED",
                  "attribution": "INFERRED",
                  "detail": "A 1.2.3.4 TTL 60",
                  "header_hex": "00112233"
                },
                {
                  "id": 3,
                  "timestamp": 1700000000300,
                  "kind": "NOTE",
                  "detail": "unknown optional fields are tolerated"
                }
              ]
            }
        """.trimIndent()

        val outcome = importer.parse(json)
        assertTrue(outcome is ImportOutcome.Success)
        val imported = (outcome as ImportOutcome.Success).imported

        assertEquals(SessionImporter.EXPECTED_SCHEMA, imported.schema)
        assertTrue(imported.session.imported)
        assertEquals("Imported \"test\"", imported.session.name)
        assertEquals(1700000000000L, imported.session.startedAt)
        assertEquals(1700000005000L, imported.session.endedAt)
        assertEquals(SessionStatus.COMPLETED, imported.session.status)
        assertEquals(2L, imported.session.packetCount)
        assertEquals(300L, imported.session.byteCount)
        assertEquals(3L, imported.session.eventCount)
        assertEquals(100L, imported.session.uploadBytes)
        assertEquals(200L, imported.session.downloadBytes)
        assertEquals(0L, imported.session.id)
        assertEquals(3, imported.events.size)
        assertEquals(0, imported.skippedEvents)

        val first = imported.events[0]
        assertEquals(0L, first.sessionId)
        assertEquals(Kind.PACKET, first.kind)
        assertEquals(Proto.TCP, first.protocol)
        assertEquals(Dir.OUT, first.direction)
        assertEquals("api.example.com", first.hostname)
        assertEquals("hello, \"world\"", first.detail)
        assertNull(first.headerHex)

        val second = imported.events[1]
        assertEquals("00112233", second.headerHex)
        assertEquals("INFERRED", second.attribution)

        val third = imported.events[2]
        assertEquals(Proto.OTHER, third.protocol)
        assertEquals(Dir.NONE, third.direction)
        assertEquals("UNKNOWN", third.attribution)
    }

    @Test
    fun rejectsWrongSchema() {
        val outcome = importer.parse(
            """{"schema":"other.v9","session":{"started_at":1},"events":[]}"""
        )
        assertTrue(outcome is ImportOutcome.Failure)
        assertTrue((outcome as ImportOutcome.Failure).message.contains("Unsupported schema"))
    }

    @Test
    fun skipsMalformedEventsAndFallsBackToEventTimestamp() {
        val json = """
            {
              "schema": "ffni.session.export.v1",
              "session": {"name": "", "status": "RUNNING"},
              "events": [
                {"timestamp": 1700000000000},
                {"kind": "PACKET"},
                {"timestamp": 1700000000100, "kind": "PACKET", "size_bytes": 10,
                 "protocol": "TCP", "direction": "OUT", "attribution": "VERIFIED"}
              ]
            }
        """.trimIndent()

        val outcome = importer.parse(json, fallbackName = "Fallback")
        assertTrue(outcome is ImportOutcome.Success)
        val imported = (outcome as ImportOutcome.Success).imported
        assertEquals("Fallback", imported.session.name)
        assertEquals(1700000000000L, imported.session.startedAt)
        assertEquals(SessionStatus.COMPLETED, imported.session.status)
        assertNull(imported.session.endedAt)
        assertEquals(2, imported.skippedEvents)
        assertEquals(1, imported.events.size)
        assertEquals(1L, imported.session.packetCount)
        assertEquals(10L, imported.session.byteCount)
        assertEquals(1L, imported.session.eventCount)
        assertTrue(imported.warnings.any { it.contains("Skipped 2") })
        assertTrue(imported.warnings.any { it.contains("RUNNING") })
    }

    @Test
    fun ignoresInvalidHexWithoutDroppingTheEvent() {
        val json = """
            {
              "schema": "ffni.session.export.v1",
              "session": {"started_at": 1700000000000},
              "events": [
                {"timestamp": 1700000000100, "kind": "PACKET", "header_hex": "ZZZ", "packet_hex": "ABC"}
              ]
            }
        """.trimIndent()
        val imported = (importer.parse(json) as ImportOutcome.Success).imported
        assertEquals(1, imported.events.size)
        assertNull(imported.events.single().headerHex)
        assertNull(imported.events.single().packetHex)
        assertTrue(imported.warnings.any { it.contains("invalid hex") })
    }

    @Test
    fun rejectsMissingEventsArray() {
        val outcome = importer.parse(
            """{"schema":"ffni.session.export.v1","session":{"started_at":1}}"""
        )
        assertTrue(outcome is ImportOutcome.Failure)
    }
}
