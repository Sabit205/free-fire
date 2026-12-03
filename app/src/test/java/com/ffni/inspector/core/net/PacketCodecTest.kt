package com.ffni.inspector.core.net

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PacketCodecTest {

    private val source = byteArrayOf(10, 0, 0, 2)
    private val destination = byteArrayOf(93, 184.toByte(), 216.toByte(), 34)

    @Test
    fun tcpPacketRoundTripsAndChecksumsAreValid() {
        val payload = "hello-free-fire".toByteArray(Charsets.US_ASCII)
        val packet = PacketCodec.buildTcpIpv4(
            sourceIp = source,
            destinationIp = destination,
            sourcePort = 41000,
            destinationPort = 443,
            sequence = 0x11223344L,
            acknowledgement = 0x55667788L,
            flags = PacketCodec.ACK or PacketCodec.PSH,
            window = 64240,
            payload = payload,
            identification = 7
        )

        val ip = PacketCodec.parseIpv4(packet)!!
        assertEquals("10.0.0.2", ip.sourceIp)
        assertEquals("93.184.216.34", ip.destinationIp)
        assertEquals(PacketCodec.PROTOCOL_TCP, ip.protocol)
        assertEquals(20 + 20 + payload.size, ip.totalLength)

        val tcp = PacketCodec.parseTcp(packet, ip.payloadOffset, ip.payloadOffset + ip.payloadLength)!!
        assertEquals(41000, tcp.sourcePort)
        assertEquals(443, tcp.destinationPort)
        assertEquals(0x11223344L, tcp.sequence)
        assertEquals(0x55667788L, tcp.acknowledgement)
        assertTrue(tcp.has(PacketCodec.ACK))
        assertTrue(tcp.has(PacketCodec.PSH))
        assertEquals(payload.size, tcp.payloadLength)
        assertArrayEquals(
            payload,
            packet.copyOfRange(tcp.payloadOffset, tcp.payloadOffset + tcp.payloadLength)
        )

        // IPv4 header checksum: zero the field, recompute, compare.
        val header = packet.copyOfRange(0, 20)
        val storedIpChecksum = PacketCodec.readU16(header, 10)
        header[10] = 0
        header[11] = 0
        assertEquals(storedIpChecksum, Checksums.checksum(header, 0, 20))

        // TCP checksum over the pseudo-header + segment.
        val segment = packet.copyOfRange(ip.payloadOffset, ip.payloadOffset + ip.payloadLength)
        val storedTcpChecksum = PacketCodec.readU16(segment, 16)
        segment[16] = 0
        segment[17] = 0
        assertEquals(
            storedTcpChecksum,
            Checksums.transportChecksum(
                source = source,
                destination = destination,
                protocol = PacketCodec.PROTOCOL_TCP,
                segment = segment,
                segmentOffset = 0,
                segmentLength = segment.size
            )
        )
    }

    @Test
    fun synPacketCarriesMssOption() {
        val packet = PacketCodec.buildTcpIpv4(
            sourceIp = source,
            destinationIp = destination,
            sourcePort = 50000,
            destinationPort = 80,
            sequence = 1L,
            acknowledgement = 0L,
            flags = PacketCodec.SYN,
            window = 65535,
            payload = ByteArray(0),
            identification = 1,
            mss = 1200
        )
        val ip = PacketCodec.parseIpv4(packet)!!
        val tcp = PacketCodec.parseTcp(packet, ip.payloadOffset, ip.payloadOffset + ip.payloadLength)!!
        assertEquals(24, tcp.headerLength)
        assertEquals(1200, tcp.mss)
    }

    @Test
    fun udpPacketRoundTripsAndChecksumIsValid() {
        val payload = "dns-meta".toByteArray(Charsets.US_ASCII)
        val packet = PacketCodec.buildUdpIpv4(
            sourceIp = source,
            destinationIp = destination,
            sourcePort = 53000,
            destinationPort = 53,
            payload = payload,
            identification = 9
        )
        val ip = PacketCodec.parseIpv4(packet)!!
        val udp = PacketCodec.parseUdp(packet, ip.payloadOffset, ip.payloadOffset + ip.payloadLength)!!
        assertEquals(53000, udp.sourcePort)
        assertEquals(53, udp.destinationPort)
        assertEquals(8 + payload.size, udp.length)
        assertArrayEquals(
            payload,
            packet.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)
        )

        val datagram = packet.copyOfRange(ip.payloadOffset, ip.payloadOffset + ip.payloadLength)
        val stored = PacketCodec.readU16(datagram, 6)
        datagram[6] = 0
        datagram[7] = 0
        val computed = Checksums.transportChecksum(
            source = source,
            destination = destination,
            protocol = PacketCodec.PROTOCOL_UDP,
            segment = datagram,
            segmentOffset = 0,
            segmentLength = datagram.size
        )
        assertEquals(if (computed == 0) 0xFFFF else computed, stored)
    }

    @Test
    fun rejectedPacketsReturnNullInsteadOfThrowing() {
        assertNull(PacketCodec.parseIpv4(ByteArray(10)))
        assertNull(PacketCodec.parseIpv4(ByteArray(20))) // version 0
        assertNull(PacketCodec.parseTcp(ByteArray(10), 0, 10))
    }
}
