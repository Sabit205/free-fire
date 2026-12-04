package com.ffni.inspector.core.net

import com.ffni.inspector.core.toHex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class PacketDecoderTest {

    @Test
    fun decodesIpv4TcpHeaderAndOptions() {
        val packet = PacketCodec.buildTcpIpv4(
            sourceIp = ipv4("10.0.0.2"),
            destinationIp = ipv4("1.2.3.4"),
            sourcePort = 40000,
            destinationPort = 443,
            sequence = 123,
            acknowledgement = 456,
            flags = PacketCodec.SYN or PacketCodec.ACK,
            window = 65535,
            payload = ByteArray(0),
            identification = 7,
            mss = 1400
        )

        val decoded = PacketDecoder.decode(packet)
        val tcp = decoded.layers.first { it.title == "TCP" }

        assertEquals("40000", tcp.field("Source port"))
        assertEquals("443", tcp.field("Destination port"))
        assertTrue(tcp.field("Flags").contains("SYN"))
        assertTrue(tcp.field("Flags").contains("ACK"))
        assertTrue(tcp.field("Options").contains("MSS 1400"))
        assertFalse(decoded.truncated)
    }

    @Test
    fun decodesUdpDnsQueryInsideIpv4() {
        val dns = dnsQuery("example.com")
        val packet = PacketCodec.buildUdpIpv4(
            sourceIp = ipv4("10.0.0.2"),
            destinationIp = ipv4("8.8.8.8"),
            sourcePort = 54321,
            destinationPort = 53,
            payload = dns,
            identification = 9
        )

        val decoded = PacketDecoder.decode(packet)
        val dnsLayer = decoded.layers.first { it.title == "DNS" }

        assertEquals("example.com", dnsLayer.field("Questions"))
        assertEquals("QUERY", dnsLayer.field("Type"))
        assertTrue(decoded.summary.contains("DNS"))
    }

    @Test
    fun decodesRawDnsMessage() {
        val decoded = PacketDecoder.decodeHex(dnsQuery("freefire.example").toHex()).getOrThrow()

        val dnsLayer = decoded.layers.first { it.title == "DNS" }
        assertEquals("freefire.example", dnsLayer.field("Questions"))
    }

    @Test
    fun decodesTlsClientHelloAndReportsSni() {
        val payload = clientHello("game.example.com")
        val packet = PacketCodec.buildTcpIpv4(
            sourceIp = ipv4("10.0.0.2"),
            destinationIp = ipv4("5.6.7.8"),
            sourcePort = 40100,
            destinationPort = 443,
            sequence = 1,
            acknowledgement = 1,
            flags = PacketCodec.PSH or PacketCodec.ACK,
            window = 65535,
            payload = payload,
            identification = 11
        )

        val decoded = PacketDecoder.decode(packet)
        val tls = decoded.layers.first { it.title == "TLS" }

        assertEquals("game.example.com", tls.field("SNI"))
        assertTrue(decoded.summary.contains("game.example.com"))
        assertTrue(tls.field("Payload").contains("encrypted"))
    }

    @Test
    fun marksTruncatedPrefixWithoutThrowing() {
        val full = PacketCodec.buildUdpIpv4(
            sourceIp = ipv4("10.0.0.2"),
            destinationIp = ipv4("9.9.9.9"),
            sourcePort = 5555,
            destinationPort = 9999,
            payload = ByteArray(200) { it.toByte() },
            identification = 12
        )
        val decoded = PacketDecoder.decode(full.copyOfRange(0, 24))

        assertTrue(decoded.truncated)
        assertTrue(decoded.notes.isNotEmpty())
        assertNotNull(decoded.layers.firstOrNull { it.title == "IPv4" })
    }

    @Test
    fun rejectsInvalidHex() {
        assertTrue(PacketDecoder.decodeHex("GG").isFailure)
        assertTrue(PacketDecoder.decodeHex("123").isFailure)
        assertTrue(PacketDecoder.decodeHex("").isFailure)
    }

    private fun ipv4(address: String): ByteArray =
        requireNotNull(PacketCodec.ipv4ToBytes(address))

    private fun DecodeLayer.field(name: String): String =
        fields.firstOrNull { it.name == name }?.value.orEmpty()

    private fun dnsQuery(name: String, id: Int = 0x1234): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((id ushr 8) and 0xFF)
        out.write(id and 0xFF)
        out.write(0x01) // RD
        out.write(0x00)
        out.write(0x00); out.write(0x01) // QDCOUNT
        repeat(6) { out.write(0) } // AN, NS, AR counts
        name.split('.').forEach { label ->
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        out.write(0x00); out.write(0x01) // A
        out.write(0x00); out.write(0x01) // IN
        return out.toByteArray()
    }

    private fun clientHello(sni: String): ByteArray {
        val nameBytes = sni.toByteArray(Charsets.US_ASCII)
        val nameList = ByteArrayOutputStream().apply {
            write(0)
            write((nameBytes.size ushr 8) and 0xFF)
            write(nameBytes.size and 0xFF)
            write(nameBytes)
        }.toByteArray()
        val extensionData = ByteArrayOutputStream().apply {
            write((nameList.size ushr 8) and 0xFF)
            write(nameList.size and 0xFF)
            write(nameList)
        }.toByteArray()
        val extensions = ByteArrayOutputStream().apply {
            write(0); write(0)
            write((extensionData.size ushr 8) and 0xFF)
            write(extensionData.size and 0xFF)
            write(extensionData)
        }.toByteArray()
        val hello = ByteArrayOutputStream().apply {
            write(3); write(3)
            write(ByteArray(32))
            write(0)
            write(0); write(2)
            write(0x13); write(0x01)
            write(1); write(0)
            write((extensions.size ushr 8) and 0xFF)
            write(extensions.size and 0xFF)
            write(extensions)
        }.toByteArray()
        val handshake = ByteArrayOutputStream().apply {
            write(1)
            write((hello.size ushr 16) and 0xFF)
            write((hello.size ushr 8) and 0xFF)
            write(hello.size and 0xFF)
            write(hello)
        }.toByteArray()
        return ByteArrayOutputStream().apply {
            write(0x16); write(3); write(1)
            write((handshake.size ushr 8) and 0xFF)
            write(handshake.size and 0xFF)
            write(handshake)
        }.toByteArray()
    }
}
