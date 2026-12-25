package dev.awg.suite.geo

import java.util.Locale

data class GeoPlace(
    val id: String, val label: String, val lat: Double, val lon: Double,
    val altitude: Double, val accuracy: Double, val country: String,
    val timezone: String = "", val locale: String = ""
)

object GeoPlaces {
    private const val MAX_BYTES = 4 * 1024 * 1024
    private const val MAX_DEPTH = 64

    private class CapExceededException(message: String) : IllegalArgumentException(message)

    fun parseJson(json: String): List<GeoPlace> {
        if (json.length > MAX_BYTES || (json.length > MAX_BYTES / 3 && json.toByteArray(Charsets.UTF_8).size > MAX_BYTES)) {
            throw IllegalArgumentException("GeoPlaces JSON exceeds $MAX_BYTES bytes")
        }
        val root = try {
            JsonReader(json).readRootArray()
        } catch (e: CapExceededException) {
            throw e
        } catch (_: IllegalArgumentException) {
            return emptyList()
        }
        return root.mapNotNull { (it as? Map<*, *>)?.let(::validateEntry) }
    }

    fun findByCountry(places: List<GeoPlace>, countryCode: String): GeoPlace? {
        val raw = countryCode.trim()
        if (raw.isEmpty()) return null
        val norm = raw.substringBefore('-').substringBefore('_')
        return places.firstOrNull { it.country.equals(raw, ignoreCase = true) }
            ?: places.firstOrNull { it.country.equals(norm, ignoreCase = true) }
    }

    private fun containsWord(haystack: String, needle: String): Boolean {
        if (needle.isEmpty()) return false
        var idx = haystack.indexOf(needle)
        while (idx >= 0) {
            val leftOk = idx == 0 || !haystack[idx - 1].isLetterOrDigit()
            val end = idx + needle.length
            val rightOk = end == haystack.length || !haystack[end].isLetterOrDigit()
            if (leftOk && rightOk) return true
            idx = haystack.indexOf(needle, idx + 1)
        }
        return false
    }

    fun findForProfile(places: List<GeoPlace>, idOrCode: String, hints: List<String> = emptyList()): GeoPlace? {
        val raw = idOrCode.trim()
        val isSyntheticId = raw.startsWith("imp-", ignoreCase = true) ||
            raw.startsWith("sh-", ignoreCase = true) ||
            raw.startsWith("peer-", ignoreCase = true)
        if (raw.isNotEmpty() && !isSyntheticId) {
            findByCountry(places, raw)?.let { return it }
            findById(places, raw)?.let { return it }
        }
        val values = (if (isSyntheticId) hints else listOf(raw) + hints).map { it.trim() }.filter { it.isNotEmpty() }
        for (value in values) {
            val lower = value.lowercase(Locale.ROOT)
            val city = lower.substringBefore(',')
            for (place in places) {
                val placeCity = place.label.substringBefore(',').trim().lowercase(Locale.ROOT)
                if (lower == place.id.lowercase(Locale.ROOT) ||
                    lower == place.label.lowercase(Locale.ROOT) ||
                    lower == place.country.lowercase(Locale.ROOT) ||
                    (city.isNotEmpty() && (city == placeCity || containsWord(lower, placeCity)))) {
                    return place
                }
            }
            val match = Regex("(?:^|[^A-Za-z])([A-Z]{2})(?![A-Za-z])").find(value)
            if (match != null) findByCountry(places, match.groupValues[1])?.let { return it }
        }
        return null
    }

    fun findById(places: List<GeoPlace>, id: String): GeoPlace? {
        val target = id.trim()
        return if (target.isEmpty()) null else places.firstOrNull { it.id == target }
    }

    private fun validateEntry(map: Map<*, *>): GeoPlace? {
        val id = (map["id"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val label = (map["label"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val lat = (map["lat"] as? Number)?.toDouble()?.takeIf { it.isFinite() && it in -90.0..90.0 } ?: return null
        val lon = (map["lon"] as? Number)?.toDouble()?.takeIf { it.isFinite() && it in -180.0..180.0 } ?: return null
        val alt = (map["altitude"] as? Number)?.toDouble()?.takeIf { it.isFinite() } ?: return null
        val acc = (map["accuracy"] as? Number)?.toDouble()?.takeIf { it.isFinite() && it in 1.0..2000.0 } ?: return null
        val country = (map["country"] as? String)?.trim()
            ?.takeIf { it.length == 2 && it[0] in 'A'..'Z' && it[1] in 'A'..'Z' } ?: return null
        val rawTz = map["timezone"]
        val rawLoc = map["locale"]
        if ((rawTz != null && rawTz !is String) || (rawLoc != null && rawLoc !is String)) return null
        return GeoPlace(
            id = id, label = label, lat = lat, lon = lon, altitude = alt, accuracy = acc,
            country = country, timezone = rawTz?.trim().orEmpty(), locale = rawLoc?.trim().orEmpty()
        )
    }

    private class JsonReader(private val s: String) {
        private var p = 0

        fun readRootArray(): List<Any?> {
            skipWs()
            if (p >= s.length || s[p] != '[') throw IllegalArgumentException("Expected array")
            return readArray(1)
        }

        private fun readValue(depth: Int): Any? {
            if (depth >= MAX_DEPTH) throw CapExceededException("GeoPlaces JSON depth exceeds $MAX_DEPTH")
            skipWs()
            if (p >= s.length) throw IllegalArgumentException("EOF")
            return when (val c = s[p]) {
                '{' -> readObject(depth + 1)
                '[' -> readArray(depth + 1)
                '"' -> readString()
                't' -> readLit("true", true)
                'f' -> readLit("false", false)
                'n' -> readLit("null", null)
                '-', in '0'..'9' -> readNumber()
                else -> throw IllegalArgumentException("Bad char: $c")
            }
        }

        private fun readObject(depth: Int): Map<String, Any?> {
            expect('{'); val out = LinkedHashMap<String, Any?>(); skipWs()
            if (peek('}')) { p++; return out }
            while (true) {
                skipWs(); val k = readString(); skipWs(); expect(':')
                out[k] = readValue(depth); skipWs()
                when { peek(',') -> p++; peek('}') -> { p++; return out }; else -> throw IllegalArgumentException("Bad obj") }
            }
        }

        private fun readArray(depth: Int): List<Any?> {
            expect('['); val out = ArrayList<Any?>(); skipWs()
            if (peek(']')) { p++; return out }
            while (true) {
                out.add(readValue(depth)); skipWs()
                when { peek(',') -> p++; peek(']') -> { p++; return out }; else -> throw IllegalArgumentException("Bad arr") }
            }
        }

        private fun readString(): String {
            expect('"')
            val sb = StringBuilder()
            while (p < s.length) {
                val c = s[p++]
                if (c == '"') return sb.toString()
                if (c == '\\') {
                    if (p >= s.length) throw IllegalArgumentException("EOF in escape")
                    when (val e = s[p++]) {
                        '"', '\\', '/' -> sb.append(e)
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (p + 4 > s.length) throw IllegalArgumentException("Bad \\u")
                            sb.append(s.substring(p, p + 4).toInt(16).toChar())
                            p += 4
                        }
                        else -> throw IllegalArgumentException("Bad escape: $e")
                    }
                } else {
                    sb.append(c)
                }
            }
            throw IllegalArgumentException("Unterminated string")
        }

        private fun readNumber(): Double {
            val start = p
            if (peek('-')) p++
            while (p < s.length && s[p] in '0'..'9') p++
            if (p < s.length && s[p] == '.') {
                p++
                if (p >= s.length || s[p] !in '0'..'9') throw IllegalArgumentException("Bad fraction")
                while (p < s.length && s[p] in '0'..'9') p++
            }
            if (p < s.length && (s[p] == 'e' || s[p] == 'E')) {
                p++
                if (p < s.length && (s[p] == '+' || s[p] == '-')) p++
                if (p >= s.length || s[p] !in '0'..'9') throw IllegalArgumentException("Bad exp")
                while (p < s.length && s[p] in '0'..'9') p++
            }
            return s.substring(start, p).toDoubleOrNull() ?: throw IllegalArgumentException("Bad num")
        }

        private fun readLit(lit: String, v: Any?): Any? {
            if (!s.startsWith(lit, p)) throw IllegalArgumentException("Expected $lit")
            p += lit.length
            return v
        }

        private fun skipWs() { while (p < s.length && s[p] in " \t\r\n") p++ }
        private fun peek(c: Char): Boolean = p < s.length && s[p] == c
        private fun expect(c: Char) { if (!peek(c)) throw IllegalArgumentException("Expected $c"); p++ }
    }
}
