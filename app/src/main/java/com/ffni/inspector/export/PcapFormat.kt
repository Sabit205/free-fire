package com.ffni.inspector.export

import com.ffni.inspector.core.Kind
import com.ffni.inspector.core.hexToBytesOrNull
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.OutputStream

/**
 * Minimal libpcap writer. The exported file uses LINKTYPE_RAW (101) and
 * contains the captured IP + transport headers only. Payloads are omitted on
 * purpose; the original IP length is preserved in the record header so the
 * truncation is explicit rather than fabricated.
 */
object PcapFormat {

    data class Record(
        val timestampMs: Long,
        val bytes: ByteArray,
        val originalLength: Int
    )

    const val LINKTYPE_RAW = 101
    const val SNAPSHOT_LENGTH = 65535

    fun write(output: OutputStream, records: List<Record>) {
        val data = DataOutputStream(BufferedOutputStream(output))
        // Global header (microsecond timestamps, little-endian file layout via BE ints)
        data.writeInt(MAGIC)
        data.writeShort(2) // major
        data.writeShort(4) // minor
        data.writeInt(0) // thiszone
        data.writeInt(0) // sigfigs
        data.writeInt(SNAPSHOT_LENGTH)
        data.writeInt(LINKTYPE_RAW)

        for (record in records) {
            val seconds = record.timestampMs / 1000L
            val micros = (record.timestampMs % 1000L) * 1000L
            data.writeInt(seconds.toInt())
            data.writeInt(micros.toInt())
            data.writeInt(record.bytes.size)
            data.writeInt(record.originalLength.coerceAtLeast(record.bytes.size))
            data.write(record.bytes)
        }
        data.flush()
    }

    fun recordsFromEvents(events: List<com.ffni.inspector.data.EventEntity>): List<Record> {
        val records = ArrayList<Record>()
        for (event in events) {
            if (event.kind != Kind.PACKET) continue
            val raw = event.headerHex?.let { hexToBytesOrNull(it) } ?: continue
            if (raw.size < 20) continue
            records += Record(
                timestampMs = event.timestamp,
                bytes = raw,
                originalLength = event.sizeBytes
            )
        }
        return records
    }

    // 0xa1b2c3d4, written big-endian, is the standard "microsecond" magic.
    private val MAGIC: Int = 0xa1b2c3d4.toInt()

    /** For unit tests: serialise to a byte array. */
    fun toByteArray(records: List<Record>): ByteArray {
        val out = ByteArrayOutputStream()
        write(out, records)
        return out.toByteArray()
    }
}
