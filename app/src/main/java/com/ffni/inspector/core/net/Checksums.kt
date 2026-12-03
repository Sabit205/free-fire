package com.ffni.inspector.core.net

/**
 * Internet checksum helpers (RFC 1071) plus the TCP/UDP pseudo-header variant.
 * Pure Kotlin so it can be exercised by JVM unit tests.
 */
object Checksums {

    fun sum16(data: ByteArray, offset: Int, length: Int, initial: Long = 0L): Long {
        var sum = initial
        var index = offset
        val end = offset + length
        while (index + 1 < end) {
            sum += ((data[index].toInt() and 0xFF) shl 8) or (data[index + 1].toInt() and 0xFF)
            index += 2
        }
        if (index < end) {
            sum += (data[index].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return sum
    }

    fun finish(sum: Long): Int = (sum.inv() and 0xFFFFL).toInt()

    fun checksum(data: ByteArray, offset: Int, length: Int): Int =
        finish(sum16(data, offset, length))

    /**
     * Checksum over the IPv4 pseudo-header plus the transport segment.
     * The checksum field inside [segment] must already be zero.
     */
    fun transportChecksum(
        source: ByteArray,
        destination: ByteArray,
        protocol: Int,
        segment: ByteArray,
        segmentOffset: Int,
        segmentLength: Int
    ): Int {
        require(source.size == 4 && destination.size == 4)
        var sum = sum16(source, 0, 4)
        sum = sum16(destination, 0, 4, sum)
        sum += protocol and 0xFF
        sum += segmentLength and 0xFFFF
        sum = sum16(segment, segmentOffset, segmentLength, sum)
        return finish(sum)
    }
}
