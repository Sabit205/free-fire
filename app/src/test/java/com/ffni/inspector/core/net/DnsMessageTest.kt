package com.ffni.inspector.core.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsMessageTest {

    @Test
    fun parsesQueryNameAndType() {
        val query = buildQuery()
        val parsed = DnsMessage.parseQuery(query)!!
        assertEquals(0x1234, parsed.id)
        assertEquals("example.com", parsed.name)
        assertEquals(1, parsed.type)
        assertEquals(1, DnsMessage.parse(query)!!.questions.size)
        assertTrue(DnsMessage.parse(query)!!.answers.isEmpty())
    }

    @Test
    fun parsesCompressedAnswer() {
        val response = buildResponse()
        val parsed = DnsMessage.parse(response)!!
        assertTrue(parsed.isResponse)
        assertEquals(0, parsed.responseCode)
        assertEquals("example.com", parsed.questions.first())
        assertEquals(1, parsed.answers.size)
        assertEquals("93.184.216.34", parsed.answers.first().address)
        assertEquals(60L, parsed.answers.first().ttl)
    }

    @Test
    fun buildsServfailResponseForFailedLookup() {
        val query = buildQuery()
        val response = DnsMessage.buildServfail(query)!!
        val parsed = DnsMessage.parse(response)!!
        assertTrue(parsed.isResponse)
        assertEquals(2, parsed.responseCode)
        assertEquals("example.com", parsed.questions.first())
    }

    @Test
    fun malformedPacketIsRejected() {
        assertNull(DnsMessage.parseQuery(ByteArray(5)))
        assertNull(DnsMessage.parse(ByteArray(11)))
    }

    private fun buildQuery(): ByteArray {
        val out = ByteArrayOutputStream()
        write16(out, 0x1234)
        write16(out, 0x0100)
        write16(out, 1)
        write16(out, 0)
        write16(out, 0)
        write16(out, 0)
        writeName(out, "example.com")
        write16(out, 1)
        write16(out, 1)
        return out.toByteArray()
    }

    private fun buildResponse(): ByteArray {
        val query = buildQuery()
        val out = ByteArrayOutputStream()
        out.write(query, 0, 2) // ID
        write16(out, 0x8180)
        write16(out, 1) // QDCOUNT
        write16(out, 1) // ANCOUNT
        write16(out, 0)
        write16(out, 0)
        out.write(query, 12, query.size - 12) // question
        out.write(0xC0) // compression pointer to offset 12
        out.write(0x0C)
        write16(out, 1) // A
        write16(out, 1) // IN
        write32(out, 60)
        write16(out, 4)
        out.write(93)
        out.write(184)
        out.write(216)
        out.write(34)
        return out.toByteArray()
    }

    private fun writeName(out: ByteArrayOutputStream, name: String) {
        name.split('.').forEach { label ->
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0)
    }

    private fun write16(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 8) and 0xFF)
        out.write(value and 0xFF)
    }

    private fun write32(out: ByteArrayOutputStream, value: Long) {
        out.write(((value ushr 24) and 0xFF).toInt())
        out.write(((value ushr 16) and 0xFF).toInt())
        out.write(((value ushr 8) and 0xFF).toInt())
        out.write((value and 0xFF).toInt())
    }
}
