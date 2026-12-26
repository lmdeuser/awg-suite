package dev.awg.suite.geo

import java.util.Locale
import java.util.TimeZone

data class GeoBindResult(
    val applied: Boolean,
    val place: GeoPlace?,
    val report: ConsistencyReport,
    val reason: String
)

class FakeGpsBinder(private val overlay: MockLocationOverlay) {
    @Volatile private var lastResult: GeoBindResult? = null

    fun bindForPlace(
        place: GeoPlace,
        config: FakeGpsConfig,
        tzOffsetHours: Double? = null,
        localeTag: String? = null,
        exitCountry: String = place.country,
    ): GeoBindResult = applyPlace(place, exitCountry, config, tzOffsetHours, localeTag)

    fun bindForCountry(
        countryCode: String,
        config: FakeGpsConfig,
        places: List<GeoPlace>,
        tzOffsetHours: Double? = null,
        localeTag: String? = null
    ): GeoBindResult {
        val code = countryCode.trim()
        val place = GeoPlaces.findByCountry(places, code)
            ?: return failBind(null, config.mode, "place_not_found:$code")
        return applyPlace(place, code, config, tzOffsetHours, localeTag)
    }

    fun bindForHomeStandby(config: FakeGpsConfig, places: List<GeoPlace>): GeoBindResult {
        val homeId = config.homePlaceId.trim()
        if (homeId.isEmpty()) {
            overlay.stop()
            val report = ConsistencyReport(ok = true, allowed = true, mode = config.mode, reasons = emptyList(), solarDeltaHours = 0.0)
            return GeoBindResult(applied = false, place = null, report = report, reason = "home_standby_disabled")
                .also { lastResult = it }
        }
        val place = GeoPlaces.findById(places, homeId)
            ?: return failBind(null, config.mode, "home_place_not_found:$homeId")
        return applyPlace(place, place.country, config, tzOffsetHours = null, localeTag = null)
    }

    fun unbind() {
        overlay.stop()
        lastResult = null
    }

    fun startRoute(waypoints: List<RouteWaypoint>, speedMps: Double, loop: Boolean, config: FakeGpsConfig): Boolean {
        if (!overlay.startRoute(waypoints, speedMps, loop, config)) return false
        val first = waypoints.firstOrNull()
        if (first != null) {
            val place = GeoPlace("route-active", "Route", first.lat, first.lon, 15.0, 10.0, "")
            val report = ConsistencyReport(ok = true, allowed = true, mode = config.mode, reasons = emptyList(), solarDeltaHours = 0.0)
            lastResult = GeoBindResult(applied = true, place = place, report = report, reason = "route")
        }
        return true
    }

    fun isRouteActive(): Boolean = overlay.isRouteActive()
    fun lastSample(): MockLocationSample? = overlay.lastSample()

    fun activeStatus(): GeoBindResult? {
        val current = lastResult ?: return null
        if (current.applied && !overlay.isActive()) {
            return current.copy(applied = false, reason = "overlay_inactive")
        }
        return current
    }

    private fun applyPlace(
        place: GeoPlace,
        exitCountry: String,
        config: FakeGpsConfig,
        tzOffsetHours: Double?,
        localeTag: String?
    ): GeoBindResult {
        val report = if (tzOffsetHours == null && localeTag == null) {
            FakeGpsConsistency.checkWithSystem(place, exitCountry, config.mode)
        } else {
            val tz = tzOffsetHours ?: (TimeZone.getDefault().getOffset(System.currentTimeMillis()) / 3_600_000.0)
            val loc = localeTag ?: Locale.getDefault().toLanguageTag()
            FakeGpsConsistency.check(place, exitCountry, tz, loc, config.mode)
        }
        if (!report.allowed) {
            overlay.stop()
            val reason = report.reasons.joinToString("; ").ifEmpty { "consistency_blocked" }
            return GeoBindResult(applied = false, place = place, report = report, reason = reason)
                .also { lastResult = it }
        }
        if (!overlay.start(place, config)) {
            return GeoBindResult(applied = false, place = place, report = report, reason = "mock_location_denied")
                .also { lastResult = it }
        }
        val reason = if (report.reasons.isEmpty()) "ok" else "warn:${report.reasons.joinToString("; ")}"
        return GeoBindResult(applied = true, place = place, report = report, reason = reason)
            .also { lastResult = it }
    }

    private fun failBind(place: GeoPlace?, mode: ConsistencyMode, reason: String): GeoBindResult {
        overlay.stop()
        val report = ConsistencyReport(ok = false, allowed = false, mode = mode, reasons = listOf(reason), solarDeltaHours = 0.0)
        return GeoBindResult(applied = false, place = place, report = report, reason = reason)
            .also { lastResult = it }
    }
}
