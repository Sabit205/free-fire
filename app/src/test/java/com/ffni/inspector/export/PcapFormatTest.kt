package com.ffni.inspector.export

import org.junit.Assert.assertEquals
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class PcapFormatTest {

    @Test
    fun writesValidGlobalHeaderAndRecord() {
        val packetBytes = ByteArray(20) { 0x45 }
        val output = PcapFormat.toByteArray(
            listOf(
                PcapFormat.Record(
                    timestampMs = 1_700_000_000_123L,
                    bytes = packetBytes,
                    originalLength = 1500
                )
            )
        )

        assertEquals(24 + 16 + packetBytes.size, output.size)
        val buffer = ByteBuffer.wrap(output).order(ByteOrder.BIG_ENDIAN)
        assertEquals(0xA1B2C3D4.toInt(), buffer.getInt(0))
        assertEquals(2, buffer.getShort(4).toInt())
        assertEquals(4, buffer.getShort(6).toInt())
        assertEquals(PcapFormat.SNAPSHOT_LENGTH, buffer.getInt(16))
        assertEquals(PcapFormat.LINKTYPE_RAW, buffer.getInt(20))

        assertEquals(1_700_000_000, buffer.getInt(24))
        assertEquals(123_000, buffer.getInt(28))
        assertEquals(packetBytes.size, buffer.getInt(32))
        assertEquals(1500, buffer.getInt(36))
        assertEquals(0x45, output[40].toInt() and 0xFF)
    }

    @Test
    fun emptyRecordListStillWritesGlobalHeader() {
        val output = PcapFormat.toByteArray(emptyList())
        assertEquals(24, output.size)
    }
}
