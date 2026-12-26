package dev.awg.suite.geo

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files

class FavoriteAndRouteTest {
    @Test
    fun favoritePlacesStoreCrudAndCoordinatePicker() {
        val dir = Files.createTempDirectory("awg-fav-geo-").toFile()
        try {
            val coords = FavoritePlacesStore.parseCoordinateInput("52.3676, 4.9041")
            assertNotNull(coords)
            assertEquals(52.3676, coords!!.first, 1e-6)
            assertEquals(4.9041, coords.second, 1e-6)
            assertNull(FavoritePlacesStore.parseCoordinateInput("95.0, 4.0"))
            assertNull(FavoritePlacesStore.parseCoordinateInput("not-a-coord"))

            val place = GeoPlace("fav-ams", "Amsterdam Center", 52.3676, 4.9041, 10.0, 12.0, "NL", "Europe/Amsterdam", "nl-NL")
            val added = FavoritePlacesStore.upsert(dir, place)
            assertEquals(1, added.size)
            assertEquals("fav-ams", FavoritePlacesStore.load(dir).first().id)

            val afterDel = FavoritePlacesStore.delete(dir, "fav-ams")
            assertTrue(afterDel.isEmpty())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun parsesGpxAndKmlAndRejectsXxeAndInterpolatesRoute() {
        val gpx = """
            <?xml version="1.0"?>
            <gpx version="1.1"><trk><trkseg>
              <trkpt lat="52.3676" lon="4.9041"><ele>12.5</ele></trkpt>
              <trkpt lat="52.3686" lon="4.9041"><ele>14.0</ele></trkpt>
            </trkseg></trk></gpx>
        """.trimIndent()
        val pts = GpxKmlRouteParser.parse(gpx)
        assertEquals(2, pts.size)
        assertEquals(12.5, pts[0].altitude, 1e-6)

        val kml = "<kml><Placemark><LineString><coordinates>4.9041,52.3676,10 4.9051,52.3676,11</coordinates></LineString></Placemark></kml>"
        val kpts = GpxKmlRouteParser.parse(kml)
        assertEquals(2, kpts.size)
        assertEquals(52.3676, kpts[0].lat, 1e-6)
        assertEquals(4.9051, kpts[1].lon, 1e-6)

        val xxe = "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><gpx><wpt lat=\"1\" lon=\"1\"/></gpx>"
        assertTrue(GpxKmlRouteParser.parse(xxe).isEmpty())

        val player = RoutePlayer(pts, speedMps = 10.0, loop = false, orthoJitterMeters = 0.0)
        assertTrue(player.totalDistanceMeters() > 100.0)
        val s1 = player.advance(5.0)
        assertFalse(s1.finished)
        assertEquals(10.0f, s1.speedMps, 1e-3f)
        assertTrue(s1.bearingDeg < 5.0f || s1.bearingDeg > 355.0f)
        val s2 = player.advance(30.0)
        assertTrue(s2.finished)
        assertEquals(52.3686, s2.lat, 1e-4)

        // P1-6 & P2-13: mixed self-closing + body GPX tags and NaN/Infinity safety.
        val mixedGpx = "<gpx><trk><trkseg><trkpt lat=\"52.0\" lon=\"4.0\"/><trkpt lat=\"52.1\" lon=\"4.1\"><ele>15</ele></trkpt><wpt lat=\"52.2\" lon=\"4.2\" /></trkseg></trk></gpx>"
        val mpts = GpxKmlRouteParser.parse(mixedGpx)
        assertEquals(3, mpts.size)
        assertEquals(15.0, mpts[1].altitude, 1e-6)

        val loopPlayer = RoutePlayer(mpts, speedMps = Double.NaN, loop = true, orthoJitterMeters = 0.0)
        val nanStep = loopPlayer.advance(Double.NaN)
        assertTrue(nanStep.lat.isFinite() && nanStep.lon.isFinite())
        val infStep = loopPlayer.advance(Double.POSITIVE_INFINITY)
        assertTrue(infStep.lat.isFinite() && infStep.lon.isFinite())
    }
}
