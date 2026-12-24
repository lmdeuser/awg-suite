package dev.awg.suite.geo

import java.util.Locale
import java.util.TimeZone
import kotlin.math.abs

enum class ConsistencyMode { ENFORCE, WARN, OFF }

data class FakeGpsConfig(
    val mode: ConsistencyMode = ConsistencyMode.WARN,
    val jitterRadiusMeters: Double = 25.0,
    val updateHz: Double = 1.0,
    val homePlaceId: String = "",
    val allowMockVisible: Boolean = false
) {
    companion object {
        fun parse(text: String): FakeGpsConfig {
            var mode = ConsistencyMode.WARN
            var jitter = 25.0
            var hz = 1.0
            var homeId = ""
            var allowMock = false
            for (raw in text.lineSequence()) {
                val line = raw.trim()
                if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue
                val eq = line.indexOf('=')
                if (eq <= 0) continue
                val key = line.substring(0, eq).trim().lowercase(Locale.ROOT)
                val value = line.substring(eq + 1).trim().trim('"', '\'')
                when (key) {
                    "mode" -> mode = when (value.lowercase(Locale.ROOT)) {
                        "enforce" -> ConsistencyMode.ENFORCE
                        "warn" -> ConsistencyMode.WARN
                        "off" -> ConsistencyMode.OFF
                        else -> mode
                    }
                    "jitter_radius" -> value.toDoubleOrNull()?.takeIf { it.isFinite() && it >= 0.0 }?.let { jitter = it }
                    "update_hz" -> value.toDoubleOrNull()?.takeIf { it.isFinite() && it > 0.0 }?.let { hz = it }
                    "home_place_id" -> homeId = value
                    "allow_mock_visible" -> when (value.lowercase(Locale.ROOT)) {
                        "true", "1", "yes" -> allowMock = true
                        "false", "0", "no" -> allowMock = false
                    }
                }
            }
            return FakeGpsConfig(mode, jitter, hz, homeId, allowMock)
        }
    }
}

data class ConsistencyReport(
    val ok: Boolean, val allowed: Boolean, val mode: ConsistencyMode,
    val reasons: List<String>, val solarDeltaHours: Double
)

object FakeGpsConsistency {
    fun check(
        place: GeoPlace, exitCountry: String, tzOffsetHours: Double,
        localeTag: String, mode: ConsistencyMode
    ): ConsistencyReport {
        val delta = solarDeltaHours(place.lon, tzOffsetHours)
        if (mode == ConsistencyMode.OFF) {
            return ConsistencyReport(ok = true, allowed = true, mode = mode, reasons = emptyList(), solarDeltaHours = delta)
        }
        val reasons = ArrayList<String>(3)
        val trimmedExit = exitCountry.trim().substringBefore('-').substringBefore('_')
        if (!place.country.equals(trimmedExit, ignoreCase = true)) {
            reasons.add("country_mismatch:${place.country}!=${trimmedExit.uppercase(Locale.ROOT)}")
        }
        if (delta > 2.0) {
            reasons.add("timezone_solar_delta:${"%.2f".format(Locale.ROOT, delta)}h")
        }
        if (place.locale.isNotEmpty() && !localeMatches(place.locale, localeTag)) {
            reasons.add("locale_mismatch:${place.locale}!=${localeTag.trim()}")
        }
        val ok = reasons.isEmpty()
        return ConsistencyReport(ok, ok || mode == ConsistencyMode.WARN, mode, reasons, delta)
    }

    fun checkWithSystem(place: GeoPlace, exitCountry: String, mode: ConsistencyMode): ConsistencyReport {
        val tzHours = TimeZone.getDefault().getOffset(System.currentTimeMillis()) / 3_600_000.0
        val localeTag = Locale.getDefault().toLanguageTag()
        return check(place, exitCountry, tzHours, localeTag, mode)
    }

    internal fun solarDeltaHours(lon: Double, tzOffsetHours: Double): Double {
        var diff = abs(tzOffsetHours - lon / 15.0) % 24.0
        if (diff > 12.0) diff = 24.0 - diff
        return diff
    }

    private fun localeMatches(expectedTag: String, actualTag: String): Boolean {
        val (expLang, expRegion) = splitLocale(expectedTag)
        val (actLang, actRegion) = splitLocale(actualTag)
        if (actLang.isEmpty()) return false
        if (expRegion.isNotEmpty() && actRegion.isNotEmpty()) return expRegion == actRegion
        return expLang == actLang
    }

    private fun splitLocale(tag: String): Pair<String, String> {
        val parts = tag.trim().replace('_', '-').split('-').filter { it.isNotEmpty() }
        if (parts.isEmpty()) return "" to ""
        val lang = parts[0].lowercase(Locale.ROOT)
        val region = parts.drop(1)
            .firstOrNull { it.length == 2 && it[0].isLetter() && it[1].isLetter() }
            ?.uppercase(Locale.ROOT)
            .orEmpty()
        return lang to region
    }
}
