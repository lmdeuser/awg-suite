package dev.awg.suite.gateway.subscription

internal object SubscriptionJson {
    private const val MAX_BYTES = 4 * 1024 * 1024
    private const val MAX_DEPTH = 64

    @Suppress("UNCHECKED_CAST")
    fun parseObject(input: String): Map<String, Any?> {
        require(input.toByteArray().size <= MAX_BYTES) { "Gateway JSON exceeds 4 MiB" }
        val value = Parser(input).parse()
        return value as? Map<String, Any?> ?: throw IllegalArgumentException("Gateway JSON must be an object")
    }

    fun stringify(value: Any?): String = when (value) {
        null -> "null"
        is String -> value.jsonString()
        is Boolean, is Long, is Int -> value.toString()
        is Double -> {
            require(value.isFinite()) { "Unsupported JSON number" }
            value.toString()
        }
        is Float -> {
            require(value.isFinite()) { "Unsupported JSON number" }
            value.toString()
        }
        is Map<*, *> -> value.entries.joinToString(",", "{", "}") { (key, item) ->
            (key as String).jsonString() + ":" + stringify(item)
        }
        is List<*> -> value.joinToString(",", "[", "]") { stringify(it) }
        else -> throw IllegalArgumentException("Unsupported JSON value")
    }

    @Suppress("UNCHECKED_CAST")
    fun objectAt(map: Map<String, Any?>, key: String): Map<String, Any?> =
        map[key] as? Map<String, Any?> ?: throw IllegalArgumentException("$key must be an object")

    fun arrayAt(map: Map<String, Any?>, key: String): List<Any?> =
        map[key] as? List<*> ?: throw IllegalArgumentException("$key must be an array")

    fun string(map: Map<String, Any?>, key: String, default: String = ""): String {
        val value = map[key] ?: return default
        return value as? String ?: throw IllegalArgumentException("$key must be a string")
    }

    fun int(map: Map<String, Any?>, key: String, default: Int = 0): Int =
        intOrNull(map, key) ?: default

    fun intOrNull(map: Map<String, Any?>, key: String): Int? {
        val value = map[key] ?: return null
        return when (value) {
            is Long -> {
                require(value in Int.MIN_VALUE..Int.MAX_VALUE) { "$key is out of range" }
                value.toInt()
            }
            is Double -> {
                require(
                    value.isFinite() &&
                        value % 1.0 == 0.0 &&
                        value >= Int.MIN_VALUE.toDouble() &&
                        value <= Int.MAX_VALUE.toDouble()
                ) { "$key must be an integer" }
                value.toInt()
            }
            else -> throw IllegalArgumentException("$key must be an integer")
        }
    }

    fun double(map: Map<String, Any?>, key: String, default: Double = 0.0): Double {
        val value = map[key] ?: return default
        return when (value) {
            is Double -> {
                require(value.isFinite()) { "$key must be a finite number" }
                value
            }
            is Long -> value.toDouble()
            else -> throw IllegalArgumentException("$key must be a number")
        }
    }

    fun boolean(map: Map<String, Any?>, key: String, default: Boolean = false): Boolean {
        val value = map[key] ?: return default
        return value as? Boolean ?: throw IllegalArgumentException("$key must be boolean")
    }

    private fun String.jsonString(): String = buildString(length + 2) {
        append('"')
        this@jsonString.forEach { ch ->
            when (ch) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\b' -> append("\\b")
                '\u000c' -> append("\\f")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (ch.code < 0x20) append("\\u").append(ch.code.toString(16).padStart(4, '0')) else append(ch)
            }
        }
        append('"')
    }

    private class Parser(private val input: String) {
        private var pos = 0

        fun parse(): Any? {
            ws()
            val value = value(0)
            ws()
            require(pos == input.length) { "Trailing Gateway JSON" }
            return value
        }

        private fun value(depth: Int): Any? {
            require(depth < MAX_DEPTH) { "Gateway JSON depth exceeds 64" }
            return when {
                take('{') -> objectValue(depth + 1)
                take('[') -> arrayValue(depth + 1)
                take('"') -> { pos--; stringValue() }
                take('t') -> { literal("true"); true }
                take('f') -> { literal("false"); false }
                take('n') -> { literal("null"); null }
                else -> number()
            }
        }

        private fun objectValue(depth: Int): Map<String, Any?> {
            val out = linkedMapOf<String, Any?>()
            ws()
            if (take('}')) return out
            do {
                ws(); val key = stringValue(); ws(); expect(':'); ws()
                require(out.put(key, value(depth)) == null) { "Duplicate field: $key" }
                ws()
            } while (take(',').also { ws() })
            expect('}')
            return out
        }

        private fun arrayValue(depth: Int): List<Any?> {
            val out = mutableListOf<Any?>()
            ws()
            if (take(']')) return out
            do {
                out += value(depth); ws()
            } while (take(',').also { ws() })
            expect(']')
            return out
        }

        private fun stringValue(): String {
            expect('"')
            val out = StringBuilder()
            while (pos < input.length) {
                val ch = input[pos++]
                when {
                    ch == '"' -> return out.toString()
                    ch == '\\' -> escape(out)
                    ch.code < 0x20 || ch.isLowSurrogate() -> throw IllegalArgumentException("Invalid JSON string")
                    ch.isHighSurrogate() -> {
                        val low = input.getOrElse(pos) { throw IllegalArgumentException("Unpaired surrogate") }
                        require(low.isLowSurrogate()) { "Invalid low surrogate" }
                        out.append(ch).append(low)
                        pos++
                    }
                    else -> out.append(ch)
                }
            }
            throw IllegalArgumentException("Unterminated JSON string")
        }

        private fun escape(out: StringBuilder) {
            when (val ch = input.getOrElse(pos++) { throw IllegalArgumentException("Invalid escape") }) {
                '"', '\\', '/' -> out.append(ch)
                'b' -> out.append('\b')
                'f' -> out.append('\u000c')
                'n' -> out.append('\n')
                'r' -> out.append('\r')
                't' -> out.append('\t')
                'u' -> unicodeEscape(out)
                else -> throw IllegalArgumentException("Invalid JSON escape")
            }
        }

        private fun unicodeEscape(out: StringBuilder) {
            val high = hex4()
            if (high in 0xD800..0xDBFF) {
                require(input.startsWith("\\u", pos)) { "Unpaired high surrogate" }
                pos += 2
                val low = hex4()
                require(low in 0xDC00..0xDFFF) { "Invalid low surrogate" }
                out.appendCodePoint((high - 0xD800) * 0x400 + low - 0xDC00 + 0x10000)
            } else {
                require(high !in 0xDC00..0xDFFF) { "Unpaired low surrogate" }
                out.append(high.toChar())
            }
        }

        private fun hex4(): Int {
            require(pos + 4 <= input.length) { "Short Unicode escape" }
            val digits = input.substring(pos, pos + 4)
            require(digits.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) { "Invalid Unicode escape" }
            val value = digits.toInt(16)
            pos += 4
            return value
        }

        private fun number(): Number {
            val start = pos
            if (take('-')) require(pos < input.length) { "Invalid number" }
            if (take('0')) require(!input.getOrElse(pos) { ' ' }.isDigit()) { "Leading zero" }
            else require(input.getOrElse(pos++) { ' ' }.isDigit()) { "Expected JSON value" }
            while (input.getOrElse(pos) { ' ' }.isDigit()) pos++
            var isFloat = false
            if (take('.')) {
                isFloat = true
                require(input.getOrElse(pos) { ' ' }.isDigit()) { "Invalid fraction" }
                while (input.getOrElse(pos) { ' ' }.isDigit()) pos++
            }
            if (take('e') || take('E')) {
                isFloat = true
                if (!take('+')) take('-')
                require(input.getOrElse(pos) { ' ' }.isDigit()) { "Invalid exponent" }
                while (input.getOrElse(pos) { ' ' }.isDigit()) pos++
            }
            val raw = input.substring(start, pos)
            if (!isFloat) {
                raw.toLongOrNull()?.let { return it }
            }
            val value = raw.toDoubleOrNull() ?: throw IllegalArgumentException("Invalid number")
            require(value.isFinite()) { "Number overflow" }
            return value
        }

        private fun literal(text: String) {
            require(input.startsWith(text.substring(1), pos)) { "Invalid literal" }
            pos += text.length - 1
        }
        private fun ws() { while (pos < input.length && input[pos] in " \t\r\n") pos++ }
        private fun expect(ch: Char) { require(take(ch)) { "Expected '$ch' at $pos" } }
        private fun take(ch: Char): Boolean = if (input.getOrElse(pos) { ' ' } == ch) { pos++; true } else false
    }
}
