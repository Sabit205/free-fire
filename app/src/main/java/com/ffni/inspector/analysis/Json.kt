package com.ffni.inspector.analysis

/**
 * Small, dependency-free JSON reader used for session import.
 *
 * It is deliberately strict about syntax (no trailing commas, no comments,
 * no unquoted keys) but tolerant of unknown object fields, which is what the
 * `ffni.session.export.v1` contract requires. Numbers keep their original text
 * so millisecond timestamps do not lose precision.
 */
sealed interface JsonValue {
    data class Obj(val values: Map<String, JsonValue>) : JsonValue
    data class Arr(val values: List<JsonValue>) : JsonValue
    data class Str(val value: String) : JsonValue
    data class Num(val raw: String) : JsonValue {
        fun toDoubleOrNull(): Double? = raw.toDoubleOrNull()
        fun toLongOrNull(): Long? = raw.toDoubleOrNull()?.toLong()
    }
    data class Bool(val value: Boolean) : JsonValue
    data object Null : JsonValue

    fun asObjectOrNull(): Obj? = this as? Obj
    fun asArrayOrNull(): Arr? = this as? Arr
    fun asStringOrNull(): String? = (this as? Str)?.value
}

class JsonParseException(message: String) : Exception(message)

object JsonParser {
    private const val MAX_DEPTH = 256

    fun parse(text: String): JsonValue {
        val source = text.removePrefix("\uFEFF")
        val reader = Reader(source)
        val value = reader.readValue(0)
        reader.skipWhitespace()
        if (!reader.atEnd()) {
            throw JsonParseException("Unexpected trailing content at offset ${reader.position}")
        }
        return value
    }

    private class Reader(private val text: String) {
        var position: Int = 0
            private set

        fun atEnd(): Boolean = position >= text.length

        fun skipWhitespace() {
            while (position < text.length) {
                when (text[position]) {
                    ' ', '\t', '\n', '\r' -> position++
                    else -> return
                }
            }
        }

        fun readValue(depth: Int): JsonValue {
            if (depth > MAX_DEPTH) throw JsonParseException("JSON nesting is too deep")
            skipWhitespace()
            if (atEnd()) throw JsonParseException("Unexpected end of input")
            return when (val ch = text[position]) {
                '{' -> readObject(depth + 1)
                '[' -> readArray(depth + 1)
                '"' -> JsonValue.Str(readString())
                't' -> readLiteral("true", JsonValue.Bool(true))
                'f' -> readLiteral("false", JsonValue.Bool(false))
                'n' -> readLiteral("null", JsonValue.Null)
                '-', in '0'..'9' -> JsonValue.Num(readNumber())
                else -> throw JsonParseException(
                    "Unexpected character '$ch' at offset $position"
                )
            }
        }

        private fun readObject(depth: Int): JsonValue.Obj {
            expect('{')
            val values = LinkedHashMap<String, JsonValue>()
            skipWhitespace()
            if (peek() == '}') {
                position++
                return JsonValue.Obj(values)
            }
            while (true) {
                skipWhitespace()
                if (peek() != '"') {
                    throw JsonParseException("Expected object key at offset $position")
                }
                val key = readString()
                skipWhitespace()
                expect(':')
                values[key] = readValue(depth)
                skipWhitespace()
                when (peek()) {
                    ',' -> position++
                    '}' -> {
                        position++
                        return JsonValue.Obj(values)
                    }
                    else -> throw JsonParseException(
                        "Expected ',' or '}' at offset $position"
                    )
                }
            }
        }

        private fun readArray(depth: Int): JsonValue.Arr {
            expect('[')
            val values = ArrayList<JsonValue>()
            skipWhitespace()
            if (peek() == ']') {
                position++
                return JsonValue.Arr(values)
            }
            while (true) {
                values += readValue(depth)
                skipWhitespace()
                when (peek()) {
                    ',' -> position++
                    ']' -> {
                        position++
                        return JsonValue.Arr(values)
                    }
                    else -> throw JsonParseException(
                        "Expected ',' or ']' at offset $position"
                    )
                }
            }
        }

        private fun readString(): String {
            expect('"')
            val builder = StringBuilder()
            while (true) {
                if (atEnd()) throw JsonParseException("Unterminated string")
                val ch = text[position++]
                when (ch) {
                    '"' -> return builder.toString()
                    '\\' -> {
                        if (atEnd()) throw JsonParseException("Unterminated escape")
                        when (val escape = text[position++]) {
                            '"' -> builder.append('"')
                            '\\' -> builder.append('\\')
                            '/' -> builder.append('/')
                            'b' -> builder.append('\b')
                            'f' -> builder.append('\u000C')
                            'n' -> builder.append('\n')
                            'r' -> builder.append('\r')
                            't' -> builder.append('\t')
                            'u' -> {
                                if (position + 4 > text.length) {
                                    throw JsonParseException("Truncated unicode escape")
                                }
                                val hex = text.substring(position, position + 4)
                                val code = hex.toIntOrNull(16)
                                    ?: throw JsonParseException("Invalid unicode escape \\u$hex")
                                builder.append(code.toChar())
                                position += 4
                            }
                            else -> throw JsonParseException(
                                "Invalid escape '\\$escape' at offset ${position - 1}"
                            )
                        }
                    }
                    else -> {
                        if (ch.code < 0x20) {
                            throw JsonParseException(
                                "Unescaped control character at offset ${position - 1}"
                            )
                        }
                        builder.append(ch)
                    }
                }
            }
        }

        private fun readNumber(): String {
            val start = position
            if (peek() == '-') position++
            if (atEnd()) throw JsonParseException("Truncated number")
            if (peek() == '0') {
                position++
            } else {
                if (peek() !in '1'..'9') throw JsonParseException("Invalid number at offset $position")
                while (!atEnd() && text[position] in '0'..'9') position++
            }
            if (!atEnd() && text[position] == '.') {
                position++
                if (atEnd() || text[position] !in '0'..'9') {
                    throw JsonParseException("Invalid fraction at offset $position")
                }
                while (!atEnd() && text[position] in '0'..'9') position++
            }
            if (!atEnd() && (text[position] == 'e' || text[position] == 'E')) {
                position++
                if (!atEnd() && (text[position] == '+' || text[position] == '-')) position++
                if (atEnd() || text[position] !in '0'..'9') {
                    throw JsonParseException("Invalid exponent at offset $position")
                }
                while (!atEnd() && text[position] in '0'..'9') position++
            }
            return text.substring(start, position)
        }

        private fun readLiteral(literal: String, value: JsonValue): JsonValue {
            if (!text.startsWith(literal, position)) {
                throw JsonParseException("Invalid literal at offset $position")
            }
            position += literal.length
            return value
        }

        private fun peek(): Char {
            if (atEnd()) throw JsonParseException("Unexpected end of input")
            return text[position]
        }

        private fun expect(expected: Char) {
            if (atEnd() || text[position] != expected) {
                throw JsonParseException("Expected '$expected' at offset $position")
            }
            position++
        }
    }
}

// --- typed access helpers -------------------------------------------------

fun JsonValue?.objOrNull(): JsonValue.Obj? = this?.asObjectOrNull()

fun JsonValue.Obj.string(key: String): String? = (values[key] as? JsonValue.Str)?.value

fun JsonValue.Obj.number(key: String): Double? = (values[key] as? JsonValue.Num)?.toDoubleOrNull()

fun JsonValue.Obj.long(key: String): Long? = when (val value = values[key]) {
    is JsonValue.Num -> value.toLongOrNull()
    is JsonValue.Str -> value.value.trim().toLongOrNull()
    else -> null
}

fun JsonValue.Obj.int(key: String): Int? = long(key)?.coerceIn(Int.MIN_VALUE.toLong(), Int.MAX_VALUE.toLong())?.toInt()

fun JsonValue.Obj.bool(key: String): Boolean? = when (val value = values[key]) {
    is JsonValue.Bool -> value.value
    else -> null
}

fun JsonValue.Obj.array(key: String): JsonValue.Arr? = values[key] as? JsonValue.Arr

fun JsonValue.Obj.child(key: String): JsonValue.Obj? = values[key] as? JsonValue.Obj
