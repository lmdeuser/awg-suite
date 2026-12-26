package dev.awg.suite.geo

import kotlin.math.*
import kotlin.random.Random

data class RouteWaypoint(
    val lat: Double,
    val lon: Double,
    val altitude: Double = 20.0,
)

data class RouteStepSample(
    val lat: Double,
    val lon: Double,
    val altitude: Double,
    val speedMps: Float,
    val bearingDeg: Float,
    val finished: Boolean,
)

object GpxKmlRouteParser {
    private const val MAX_BYTES = 4 * 1024 * 1024
    private const val MAX_POINTS = 20_000
    private val GPX_PT_RE = Regex("<(trkpt|rtept|wpt)\\b([^>]*?)(?:/>|>(.*?)</\\1>)", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
    private val LAT_ATTR_RE = Regex("\\blat\\s*=\\s*[\"']([^\"']+)[\"']", RegexOption.IGNORE_CASE)
    private val LON_ATTR_RE = Regex("\\blon\\s*=\\s*[\"']([^\"']+)[\"']", RegexOption.IGNORE_CASE)
    private val ELE_TAG_RE = Regex("<ele>\\s*([^<\\s]+)\\s*</ele>", RegexOption.IGNORE_CASE)
    private val KML_COORDS_RE = Regex("<coordinates\\b[^>]*>(.*?)</coordinates>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))

    fun parse(raw: String): List<RouteWaypoint> {
        if (raw.isBlank() || raw.length > MAX_BYTES) return emptyList()
        if (raw.contains("<!ENTITY", ignoreCase = true) || raw.contains("<!DOCTYPE", ignoreCase = true)) {
            return emptyList()
        }
        val gpx = parseGpx(raw)
        if (gpx.isNotEmpty()) return gpx
        return parseKml(raw)
    }

    private fun parseGpx(raw: String): List<RouteWaypoint> {
        val out = ArrayList<RouteWaypoint>()
        for (m in GPX_PT_RE.findAll(raw)) {
            if (out.size >= MAX_POINTS) break
            val attrs = m.groupValues[2]
            val body = m.groupValues[3]
            val lat = LAT_ATTR_RE.find(attrs)?.groupValues?.get(1)?.toDoubleOrNull() ?: continue
            val lon = LON_ATTR_RE.find(attrs)?.groupValues?.get(1)?.toDoubleOrNull() ?: continue
            val ele = if (body.isNotEmpty()) {
                ELE_TAG_RE.find(body)?.groupValues?.get(1)?.toDoubleOrNull()?.takeIf { it.isFinite() } ?: 20.0
            } else {
                20.0
            }
            if (lat.isFinite() && lon.isFinite() && lat in -90.0..90.0 && lon in -180.0..180.0) {
                out.add(RouteWaypoint(lat, lon, ele))
            }
        }
        return out
    }

    private fun parseKml(raw: String): List<RouteWaypoint> {
        val out = ArrayList<RouteWaypoint>()
        for (m in KML_COORDS_RE.findAll(raw)) {
            val tokens = m.groupValues[1].trim().split(Regex("\\s+"))
            for (tok in tokens) {
                if (out.size >= MAX_POINTS) break
                val parts = tok.split(',')
                if (parts.size < 2) continue
                val lon = parts[0].toDoubleOrNull() ?: continue
                val lat = parts[1].toDoubleOrNull() ?: continue
                val alt = parts.getOrNull(2)?.toDoubleOrNull()?.takeIf { it.isFinite() } ?: 20.0
                if (lat.isFinite() && lon.isFinite() && lat in -90.0..90.0 && lon in -180.0..180.0) {
                    out.add(RouteWaypoint(lat, lon, alt))
                }
            }
        }
        return out
    }
}

class RoutePlayer(
    private val waypoints: List<RouteWaypoint>,
    speedMps: Double = 5.0,
    private val loop: Boolean = false,
    private val orthoJitterMeters: Double = 2.0,
    seed: Long = 0x524F5554L,
) {
    private val speed = if (speedMps.isFinite()) speedMps.coerceIn(0.5, 50.0) else 5.0
    private val rng = Random(seed)
    private val segmentLengths: DoubleArray = DoubleArray((waypoints.size - 1).coerceAtLeast(0)) { i ->
        haversineMeters(waypoints[i], waypoints[i + 1])
    }
    private val totalLength: Double = segmentLengths.sum()
    private var distanceMeters: Double = 0.0
    private var done: Boolean = waypoints.size < 2

    fun totalDistanceMeters(): Double = totalLength
    fun isFinished(): Boolean = done

    fun advance(dtSec: Double): RouteStepSample {
        require(waypoints.isNotEmpty()) { "empty_route" }
        if (waypoints.size == 1 || totalLength <= 1e-6) {
            done = !loop
            return RouteStepSample(waypoints[0].lat, waypoints[0].lon, waypoints[0].altitude, 0f, 0f, done)
        }
        val safeDt = if (dtSec.isFinite() && dtSec > 0.0) dtSec else 0.0
        val step = speed * safeDt
        if (!done && step.isFinite()) {
            distanceMeters += step
            if (!distanceMeters.isFinite()) {
                distanceMeters = if (loop) 0.0 else totalLength
            }
            if (distanceMeters >= totalLength) {
                if (loop) {
                    distanceMeters %= totalLength
                } else {
                    distanceMeters = totalLength
                    done = true
                }
            }
        }
        var rem = distanceMeters
        var idx = 0
        while (idx < segmentLengths.lastIndex && rem > segmentLengths[idx]) {
            rem -= segmentLengths[idx]
            idx++
        }
        val a = waypoints[idx]
        val b = waypoints[idx + 1]
        val segLen = segmentLengths[idx].coerceAtLeast(1e-6)
        val frac = (rem / segLen).coerceIn(0.0, 1.0)
        val baseLat = a.lat + (b.lat - a.lat) * frac
        val baseLon = a.lon + (b.lon - a.lon) * frac
        val alt = a.altitude + (b.altitude - a.altitude) * frac
        val bearing = initialBearingDeg(a, b)
        val orthoRad = Math.toRadians((bearing + 90.0) % 360.0)
        val jitter = if (orthoJitterMeters > 0.0) (rng.nextDouble() * 2.0 - 1.0) * orthoJitterMeters else 0.0
        val dNorth = jitter * cos(orthoRad)
        val dEast = jitter * sin(orthoRad)
        val lat = (baseLat + dNorth / 111320.0).coerceIn(-90.0, 90.0)
        val cosLat = cos(Math.toRadians(baseLat)).coerceAtLeast(1e-6)
        val lon = (baseLon + dEast / (111320.0 * cosLat)).coerceIn(-180.0, 180.0)
        return RouteStepSample(lat, lon, alt, if (done) 0f else speed.toFloat(), bearing.toFloat(), done)
    }

    companion object {
        fun haversineMeters(a: RouteWaypoint, b: RouteWaypoint): Double {
            val r = 6371000.0
            val dLat = Math.toRadians(b.lat - a.lat)
            val dLon = Math.toRadians(b.lon - a.lon)
            val lat1 = Math.toRadians(a.lat)
            val lat2 = Math.toRadians(b.lat)
            val h = sin(dLat / 2).pow(2) + cos(lat1) * cos(lat2) * sin(dLon / 2).pow(2)
            return 2.0 * r * asin(sqrt(h.coerceIn(0.0, 1.0)))
        }

        fun initialBearingDeg(a: RouteWaypoint, b: RouteWaypoint): Double {
            val lat1 = Math.toRadians(a.lat)
            val lat2 = Math.toRadians(b.lat)
            val dLon = Math.toRadians(b.lon - a.lon)
            val y = sin(dLon) * cos(lat2)
            val x = cos(lat1) * sin(lat2) - sin(lat1) * cos(lat2) * cos(dLon)
            return (Math.toDegrees(atan2(y, x)) + 360.0) % 360.0
        }
    }
}
