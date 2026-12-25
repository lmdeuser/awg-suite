package dev.awg.suite.geo

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class GeoConsistencyTest {

    private val amsterdam = GeoPlace(
        id = "nl-ams",
        label = "Amsterdam, NL",
        lat = 52.3676,
        lon = 4.9041,
        altitude = 2.0,
        accuracy = 12.0,
        country = "NL",
        timezone = "Europe/Amsterdam",
        locale = "nl-NL"
    )

    @Test
    fun parseJsonSkipsInvalidEntriesAndPreservesValid() {
        val json = """
            [
              {"id":"nl-ams","label":"Amsterdam, NL","lat":52.3676,"lon":4.9041,"altitude":2.0,"accuracy":12.0,"country":"NL","timezone":"Europe/Amsterdam","locale":"nl-NL"},
              {"id":"bad-lat","label":"Bad Lat","lat":90.5,"lon":4.9,"altitude":1.0,"accuracy":10.0,"country":"NL"},
              {"id":"bad-lon","label":"Bad Lon","lat":10.0,"lon":-180.5,"altitude":1.0,"accuracy":10.0,"country":"US"},
              {"id":"bad-acc-low","label":"Low Acc","lat":10.0,"lon":10.0,"altitude":1.0,"accuracy":0.5,"country":"DE"},
              {"id":"bad-acc-high","label":"High Acc","lat":10.0,"lon":10.0,"altitude":1.0,"accuracy":2000.5,"country":"DE"},
              {"id":"bad-country","label":"Lower Country","lat":10.0,"lon":10.0,"altitude":1.0,"accuracy":10.0,"country":"nl"},
              {"id":"bad-missing","label":"No Alt","lat":10.0,"lon":10.0,"accuracy":10.0,"country":"FR"},
              {"id":"us-nyc","label":"New York, US","lat":40.7128,"lon":-74.0060,"altitude":10,"accuracy":15,"country":"US"}
            ]
        """.trimIndent()

        val places = GeoPlaces.parseJson(json)
        assertEquals(2, places.size)
        assertEquals("nl-ams", places[0].id)
        assertEquals("Europe/Amsterdam", places[0].timezone)
        assertEquals("nl-NL", places[0].locale)
        assertEquals("us-nyc", GeoPlaces.findById(places, "us-nyc")?.id)
        assertEquals("", places[1].timezone)
        assertEquals("", places[1].locale)
    }

    @Test
    fun bundledGeoPlacesAssetLoadsAndCoversCoreCountries() {
        val candidates = listOf(
            File("src/main/assets/geo-places.json"),
            File("app/src/main/assets/geo-places.json"),
            File("app/app/src/main/assets/geo-places.json")
        )
        val asset = candidates.firstOrNull { it.isFile }
        assertNotNull("Bundled geo-places.json asset not found", asset)

        val places = GeoPlaces.parseJson(asset!!.readText())
        assertTrue("Expected at least 50 places, got ${places.size}", places.size >= 50)
        assertEquals("nl-ams", GeoPlaces.findByCountry(places, "NL")?.id)
        assertEquals("nl-ams", GeoPlaces.findByCountry(places, "nl")?.id)

        for (code in listOf("DE", "FI", "SE", "PL", "FR", "CH", "US")) {
            assertNotNull("Missing country $code", GeoPlaces.findByCountry(places, code))
        }
    }

    @Test
    fun fakeGpsConfigParseHandlesDefaultsAndValues() {
        val defaults = FakeGpsConfig.parse("")
        assertEquals(ConsistencyMode.WARN, defaults.mode)
        assertEquals(25.0, defaults.jitterRadiusMeters, 0.001)
        assertEquals(1.0, defaults.updateHz, 0.001)
        assertEquals("", defaults.homePlaceId)
        assertFalse(defaults.allowMockVisible)

        val conf = """
            # Sample fake-gps.conf
            mode = enforce
            jitter_radius = 40.5
            update_hz = 0.2
            home_place_id = nl-ams
            allow_mock_visible = true
        """.trimIndent()
        val parsed = FakeGpsConfig.parse(conf)
        assertEquals(ConsistencyMode.ENFORCE, parsed.mode)
        assertEquals(40.5, parsed.jitterRadiusMeters, 0.001)
        assertEquals(0.2, parsed.updateHz, 0.001)
        assertEquals("nl-ams", parsed.homePlaceId)
        assertTrue(parsed.allowMockVisible)

        assertEquals(ConsistencyMode.OFF, FakeGpsConfig.parse("mode=off").mode)
    }

    @Test
    fun consistencyCheckMatchesAndEnforcesMatrix() {
        val okReport = FakeGpsConsistency.check(
            place = amsterdam,
            exitCountry = "NL",
            tzOffsetHours = 1.0,
            localeTag = "nl-NL",
            mode = ConsistencyMode.ENFORCE
        )
        assertTrue(okReport.ok)
        assertTrue(okReport.allowed)
        assertTrue(okReport.reasons.isEmpty())
        assertTrue(okReport.solarDeltaHours <= 2.0)

        val mismatches = listOf(
            Triple("DE", 1.0, "nl-NL"),
            Triple("NL", 9.0, "nl-NL"),
            Triple("NL", 1.0, "ja-JP")
        )
        for ((exitCountry, tzHours, locale) in mismatches) {
            val enforced = FakeGpsConsistency.check(amsterdam, exitCountry, tzHours, locale, ConsistencyMode.ENFORCE)
            assertFalse("Expected enforce fail for $exitCountry/$tzHours/$locale", enforced.ok)
            assertFalse("Expected enforce block for $exitCountry/$tzHours/$locale", enforced.allowed)
            assertTrue("Expected reasons for $exitCountry/$tzHours/$locale", enforced.reasons.isNotEmpty())

            val warned = FakeGpsConsistency.check(amsterdam, exitCountry, tzHours, locale, ConsistencyMode.WARN)
            assertFalse("Expected warn ok=false for $exitCountry/$tzHours/$locale", warned.ok)
            assertTrue("Expected warn allowed=true for $exitCountry/$tzHours/$locale", warned.allowed)
            assertTrue("Expected warn reasons for $exitCountry/$tzHours/$locale", warned.reasons.isNotEmpty())

            val off = FakeGpsConsistency.check(amsterdam, exitCountry, tzHours, locale, ConsistencyMode.OFF)
            assertTrue("Expected off ok=true for $exitCountry/$tzHours/$locale", off.ok)
            assertTrue("Expected off allowed=true for $exitCountry/$tzHours/$locale", off.allowed)
            assertTrue("Expected off reasons empty for $exitCountry/$tzHours/$locale", off.reasons.isEmpty())
        }
    }

    @Test
    fun parseJsonRejectsOversizePayloadAndDeepNesting() {
        var depthRejected = false
        try {
            GeoPlaces.parseJson("[".repeat(70) + "]".repeat(70))
        } catch (_: IllegalArgumentException) {
            depthRejected = true
        }
        assertTrue("Expected IllegalArgumentException for nesting depth > 64", depthRejected)

        var sizeRejected = false
        try {
            GeoPlaces.parseJson("[" + " ".repeat(4 * 1024 * 1024 + 16) + "]")
        } catch (_: IllegalArgumentException) {
            sizeRejected = true
        }
        assertTrue("Expected IllegalArgumentException for payload > 4 MiB", sizeRejected)
    }

    @Test
    fun normalizesCompositeCountryCodesForLookupAndConsistency() {
        val found = GeoPlaces.findByCountry(listOf(amsterdam), "NL-ALLOWLIST")
        assertEquals("nl-ams", found?.id)
        val report = FakeGpsConsistency.check(amsterdam, "nl_ams", 1.0, "nl-NL", ConsistencyMode.ENFORCE)
        assertTrue(report.ok)
        assertTrue(report.allowed)
    }

    @Test
    fun resolvesCustomProfileLabelsToGeoPlace() {
        val stHelena = GeoPlace("sh-jam", "Jamestown, SH", -15.9, -5.7, 10.0, 12.0, "SH")
        val rome = GeoPlace("it-rom", "Rome, IT", 41.9, 12.5, 20.0, 12.0, "IT")
        val places = listOf(amsterdam, stHelena, rome)
        assertEquals("nl-ams", GeoPlaces.findForProfile(places, "imp-deadbeef", listOf("Amsterdam, NL"))?.id)
        assertEquals("nl-ams", GeoPlaces.findForProfile(places, "sh-1", listOf("Description = Amsterdam"))?.id)
        assertEquals(null, GeoPlaces.findForProfile(places, "sh-2", listOf("My VPS")))
        assertEquals(null, GeoPlaces.findForProfile(places, "imp-99", listOf("Chrome Server")))
        assertEquals("it-rom", GeoPlaces.findForProfile(places, "imp-100", listOf("VPS Rome 1"))?.id)
    }
}
