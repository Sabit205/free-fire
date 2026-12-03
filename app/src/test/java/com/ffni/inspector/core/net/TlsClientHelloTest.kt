package com.ffni.inspector.core.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class TlsClientHelloTest {

    @Test
    fun extractsSniFromClientHello() {
        val hello = buildClientHello("game.example.com")
        assertTrue(TlsClientHello.looksLikeTlsRecord(hello))
        assertEquals("game.example.com", TlsClientHello.extractServerName(hello))
        assertEquals("TLS1.0", TlsClientHello.recordVersion(hello))
    }

    @Test
    fun truncatedClientHelloReturnsNullWithoutThrowing() {
        val hello = buildClientHello("game.example.com")
        assertNull(TlsClientHello.extractServerName(hello.copyOfRange(0, 20)))
        assertNull(TlsClientHello.extractServerName(ByteArray(0)))
        assertFalse(TlsClientHello.looksLikeTlsRecord(byteArrayOf(0x47, 0x45, 0x54)))
    }

    private fun buildClientHello(sni: String): ByteArray {
        val nameBytes = sni.toByteArray(Charsets.US_ASCII)
        val nameList = ByteArrayOutputStream().apply {
            write(0) // host_name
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
            write(0)
            write(0) // server_name extension type
            write((extensionData.size ushr 8) and 0xFF)
            write(extensionData.size and 0xFF)
            write(extensionData)
        }.toByteArray()

        val hello = ByteArrayOutputStream().apply {
            write(3)
            write(3) // legacy TLS 1.2
            write(ByteArray(32)) // random
            write(0) // session id length
            write(0)
            write(2) // cipher suites length
            write(0x13)
            write(0x01)
            write(1)
            write(0) // compression methods
            write((extensions.size ushr 8) and 0xFF)
            write(extensions.size and 0xFF)
            write(extensions)
        }.toByteArray()

        val handshake = ByteArrayOutputStream().apply {
            write(1) // client_hello
            write((hello.size ushr 16) and 0xFF)
            write((hello.size ushr 8) and 0xFF)
            write(hello.size and 0xFF)
            write(hello)
        }.toByteArray()

        return ByteArrayOutputStream().apply {
            write(0x16)
            write(3)
            write(1)
            write((handshake.size ushr 8) and 0xFF)
            write(handshake.size and 0xFF)
            write(handshake)
        }.toByteArray()
    }
}
