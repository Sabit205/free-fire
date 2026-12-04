package com.ffni.inspector.analysis

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class JsonParserTest {

    @Test
    fun parsesObjectsNumbersEscapesAndBom() {
        val value = JsonParser.parse(
            "\uFEFF{\"a\":1700000000123,\"s\":\"line\\nquote\\\"slash\\\\\",\"u\":\"\\u0041\"," +
                "\"nested\":{\"ok\":true,\"none\":null},\"arr\":[1,2.5,-3e2]}"
        ).asObjectOrNull()
        assertNotNull(value)
        assertEquals(1700000000123L, value!!.long("a"))
        assertEquals("line\nquote\"slash\\", value.string("s"))
        assertEquals("A", value.string("u"))
        assertEquals(true, value.child("nested")?.bool("ok"))
        assertNull(value.child("nested")?.string("none"))
        assertEquals(3, value.array("arr")?.values?.size)
    }

    @Test
    fun readsNumericStringsTolerantly() {
        val value = JsonParser.parse("""{"timestamp":"1700000000456","port":443}""")
            .asObjectOrNull()!!
        assertEquals(1700000000456L, value.long("timestamp"))
        assertEquals(443, value.int("port"))
    }

    @Test
    fun rejectsTrailingContent() {
        try {
            JsonParser.parse("""{"a":1} garbage""")
            fail("Expected JsonParseException")
        } catch (expected: JsonParseException) {
            assertTrue(expected.message!!.contains("trailing", ignoreCase = true))
        }
    }

    @Test
    fun rejectsTrailingComma() {
        try {
            JsonParser.parse("""{"a":1,}""")
            fail("Expected JsonParseException")
        } catch (expected: JsonParseException) {
            // Expected.
        }
    }

    @Test
    fun rejectsInvalidEscape() {
        try {
            JsonParser.parse("""{"a":"\q"}""")
            fail("Expected JsonParseException")
        } catch (expected: JsonParseException) {
            // Expected.
        }
    }
}
