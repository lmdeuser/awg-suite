package dev.awg.suite.geo

import dev.awg.suite.gateway.subscription.SubscriptionJson
import java.io.File
import java.io.FileOutputStream
import java.util.Locale

object FavoritePlacesStore {
    private const val FILE_NAME = "favorite-places.json"
    private const val MAX_BYTES = 1024 * 1024
    private const val MAX_PLACES = 256

    fun parseCoordinateInput(raw: String): Pair<Double, Double>? {
        val parts = raw.trim().replace(';', ',').split(Regex("[,\\s]+")).filter { it.isNotEmpty() }
        if (parts.size != 2) return null
        val lat = parts[0].toDoubleOrNull()?.takeIf { it.isFinite() && it in -90.0..90.0 } ?: return null
        val lon = parts[1].toDoubleOrNull()?.takeIf { it.isFinite() && it in -180.0..180.0 } ?: return null
        return lat to lon
    }

    fun validatePlace(place: GeoPlace): GeoPlace? {
        val id = place.id.trim()
        val label = place.label.trim()
        val cc = place.country.trim().uppercase(Locale.ROOT)
        if (id.isEmpty() || id.length > 64 || label.isEmpty() || label.length > 128) return null
        if (!place.lat.isFinite() || place.lat !in -90.0..90.0) return null
        if (!place.lon.isFinite() || place.lon !in -180.0..180.0) return null
        if (!place.altitude.isFinite() || !place.accuracy.isFinite() || place.accuracy !in 1.0..2000.0) return null
        if (cc.length != 2 || cc[0] !in 'A'..'Z' || cc[1] !in 'A'..'Z') return null
        return place.copy(
            id = id, label = label, country = cc,
            timezone = place.timezone.trim(), locale = place.locale.trim(),
        )
    }

    fun load(filesDir: File): List<GeoPlace> {
        val f = File(filesDir, FILE_NAME)
        if (!f.isFile || f.length() <= 0L || f.length() > MAX_BYTES.toLong()) return emptyList()
        val canonDir = runCatching { filesDir.canonicalPath }.getOrNull() ?: return emptyList()
        val canonFile = runCatching { f.canonicalPath }.getOrNull() ?: return emptyList()
        if (!canonFile.startsWith(canonDir + File.separator)) return emptyList()
        val raw = runCatching { f.readText(Charsets.UTF_8) }.getOrNull() ?: return emptyList()
        return GeoPlaces.parseJson(raw).take(MAX_PLACES)
    }

    fun saveAll(filesDir: File, places: List<GeoPlace>): List<GeoPlace> {
        val clean = places.mapNotNull(::validatePlace).distinctBy { it.id }.take(MAX_PLACES)
        val payload = clean.map { p ->
            linkedMapOf<String, Any?>(
                "id" to p.id, "label" to p.label, "lat" to p.lat, "lon" to p.lon,
                "altitude" to p.altitude, "accuracy" to p.accuracy, "country" to p.country,
                "timezone" to p.timezone, "locale" to p.locale,
            )
        }
        val bytes = SubscriptionJson.stringify(payload).toByteArray(Charsets.UTF_8)
        if (bytes.size > MAX_BYTES) throw IllegalArgumentException("favorite_places_too_large")
        filesDir.mkdirs()
        val dest = File(filesDir, FILE_NAME)
        val tmp = File.createTempFile("favorite-places.", ".tmp", filesDir)
        try {
            FileOutputStream(tmp).use { fos -> fos.write(bytes); fos.fd.sync() }
            check(tmp.renameTo(dest)) { "favorite_places_rename_failed" }
        } catch (t: Throwable) {
            runCatching { tmp.delete() }
            throw t
        }
        return clean
    }

    fun upsert(filesDir: File, place: GeoPlace): List<GeoPlace> {
        val valid = validatePlace(place) ?: throw IllegalArgumentException("invalid_geo_place")
        val cur = load(filesDir).filterNot { it.id == valid.id } + valid
        return saveAll(filesDir, cur)
    }

    fun delete(filesDir: File, id: String): List<GeoPlace> {
        val target = id.trim()
        val cur = load(filesDir).filterNot { it.id == target }
        return saveAll(filesDir, cur)
    }
}
