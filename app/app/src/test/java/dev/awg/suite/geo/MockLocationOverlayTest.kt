package dev.awg.suite.geo

import kotlin.math.asin
import kotlin.math.cos
import kotlin.math.pow
import kotlin.math.sin
import kotlin.math.sqrt
import org.junit.Assert.*
import org.junit.Test

class MockLocationOverlayTest {

    private class FakeMockProviderPort : MockProviderPort {
        val activeProviders = linkedSetOf<String>()
        val pushed = mutableListOf<Pair<String, MockLocationSample>>()
        var unregisterCalls = 0
        var allowRegister = true
        var allowPush = true

        override fun registerAll(): Boolean {
            if (!allowRegister) return false
            activeProviders.clear()
            activeProviders.addAll(MockLocationOverlay.PROVIDERS)
            return true
        }

        override fun push(provider: String, sample: MockLocationSample): Boolean {
            if (!allowPush) return false
            pushed.add(provider to sample)
            return true
        }

        override fun unregisterAll() {
            activeProviders.clear()
            unregisterCalls++
        }
    }

    private val amsterdam = GeoPlace(
        id = "nl-ams", label = "Amsterdam, NL", lat = 52.3676, lon = 4.9041,
        altitude = 2.0, accuracy = 12.0, country = "NL",
        timezone = "Europe/Amsterdam", locale = "nl-NL"
    )
    private val places = listOf(amsterdam)
    private val enforceCfg = FakeGpsConfig(mode = ConsistencyMode.ENFORCE, jitterRadiusMeters = 25.0, updateHz = 1.0)
    private val warnCfg = FakeGpsConfig(mode = ConsistencyMode.WARN, jitterRadiusMeters = 25.0, updateHz = 1.0)

    private fun haversineMeters(lat1: Double, lon1: Double, lat2: Double, lon2: Double): Double {
        val dLat = Math.toRadians(lat2 - lat1)
        val dLon = Math.toRadians(lon2 - lon1)
        val a = sin(dLat / 2).pow(2) + cos(Math.toRadians(lat1)) * cos(Math.toRadians(lat2)) * sin(dLon / 2).pow(2)
        return 2.0 * 6371000.0 * asin(sqrt(a.coerceIn(0.0, 1.0)))
    }

    @Test
    fun startRegistersAllThreeProvidersAndPushesInitialSample() {
        val port = FakeMockProviderPort()
        val overlay = MockLocationOverlay(port, seed = 0x5EED42L)
        overlay.start(amsterdam, enforceCfg)

        assertTrue(overlay.isActive())
        assertEquals(setOf("gps", "network", "fused"), port.activeProviders)
        assertEquals(listOf("gps", "network", "fused"), port.pushed.map { it.first })
        for ((_, sample) in port.pushed) {
            assertTrue("satellites ${sample.satellites}", sample.satellites in 6..9)
            assertTrue("meanCn0 ${sample.meanCn0}", sample.meanCn0 > 0f)
            assertTrue("maxCn0 ${sample.maxCn0}", sample.maxCn0 >= sample.meanCn0)
            assertTrue("accuracy ${sample.accuracy}", sample.accuracy in 5f..15f)
            assertEquals(amsterdam.altitude, sample.altitude, 0.001)
        }
    }

    @Test
    fun driftStaysWithinJitterRadiusAndIsDeterministicForSeed() {
        val portA = FakeMockProviderPort()
        val portB = FakeMockProviderPort()
        val overlayA = MockLocationOverlay(portA, seed = 123456L)
        val overlayB = MockLocationOverlay(portB, seed = 123456L)
        overlayA.start(amsterdam, enforceCfg)
        overlayB.start(amsterdam, enforceCfg)

        repeat(40) {
            overlayA.tickOnce()
            overlayB.tickOnce()
            val sample = overlayA.lastSample()!!
            val dist = haversineMeters(amsterdam.lat, amsterdam.lon, sample.lat, sample.lon)
            assertTrue("Drift exceeded 25.0 m: $dist", dist <= 25.0)
            assertTrue(sample.satellites in 6..9)
            assertTrue(sample.accuracy in 5f..15f)
        }
        assertEquals(portA.pushed, portB.pushed)
    }

    @Test
    fun stopRemovesAllThreeProviders() {
        val port = FakeMockProviderPort()
        val overlay = MockLocationOverlay(port)
        overlay.start(amsterdam, enforceCfg)
        overlay.stop()

        assertFalse(overlay.isActive())
        assertNull(overlay.currentPlace())
        assertTrue(port.activeProviders.isEmpty())
        assertEquals(1, port.unregisterCalls)
    }

    @Test
    fun startSchedulesPeriodicDriftAndStopCancelsPending() {
        val port = FakeMockProviderPort()
        var capturedDelay = -1L
        var pending: Runnable? = null
        var cancelled = false
        val overlay = MockLocationOverlay(
            port,
            seed = 42L,
            schedulePush = { delayMs, r ->
                capturedDelay = delayMs
                pending = r
            },
            cancelPending = { cancelled = true }
        )

        overlay.start(amsterdam, FakeGpsConfig(updateHz = 1.0))
        assertEquals(1000L, capturedDelay)
        assertNotNull(pending)
        assertEquals(3, port.pushed.size)
        val firstSample = overlay.lastSample()
        assertNotNull(firstSample)

        val firstTick = pending!!
        pending = null
        firstTick.run()

        assertEquals(6, port.pushed.size)
        assertNotNull(pending)
        assertNotEquals(firstSample, overlay.lastSample())

        val stalePending = pending!!
        overlay.stop()
        assertTrue(cancelled)
        stalePending.run()
        assertEquals(6, port.pushed.size)
    }

    @Test
    fun binderEnforceAllowsMatchingAndBlocksMismatch() {
        val port = FakeMockProviderPort()
        val binder = FakeGpsBinder(MockLocationOverlay(port))

        val ok = binder.bindForCountry("NL", enforceCfg, places, tzOffsetHours = 1.0, localeTag = "nl-NL")
        assertTrue(ok.applied)
        assertEquals("nl-ams", ok.place?.id)
        assertEquals(setOf("gps", "network", "fused"), port.activeProviders)
        assertNotNull(binder.activeStatus())

        binder.unbind()
        assertTrue(port.activeProviders.isEmpty())
        assertNull(binder.activeStatus())

        val blocked = binder.bindForCountry("NL", enforceCfg, places, tzOffsetHours = 9.0, localeTag = "ja-JP")
        assertFalse(blocked.applied)
        assertTrue(blocked.report.reasons.isNotEmpty())
        assertTrue(port.activeProviders.isEmpty())
    }

    @Test
    fun binderWarnAppliesOverlayWithReasonsAndUnbindStopsIt() {
        val port = FakeMockProviderPort()
        val overlay = MockLocationOverlay(port)
        val binder = FakeGpsBinder(overlay)

        val warned = binder.bindForCountry("NL", warnCfg, places, tzOffsetHours = 9.0, localeTag = "ja-JP")
        assertTrue(warned.applied)
        assertTrue(warned.report.reasons.isNotEmpty())
        assertEquals(setOf("gps", "network", "fused"), port.activeProviders)
        assertTrue(overlay.isActive())

        binder.unbind()
        assertFalse(overlay.isActive())
        assertTrue(port.activeProviders.isEmpty())
    }

    @Test
    fun bindForCountryReportsDeniedWhenMockPermissionMissing() {
        val port = FakeMockProviderPort().apply { allowRegister = false }
        val overlay = MockLocationOverlay(port)
        val binder = FakeGpsBinder(overlay)

        val res = binder.bindForCountry("NL", FakeGpsConfig(mode = ConsistencyMode.WARN), places)
        assertFalse(res.applied)
        assertEquals("mock_location_denied", res.reason)
        assertFalse(overlay.isActive())
        assertTrue(port.activeProviders.isEmpty())
    }

    @Test
    fun startFailsAndUnregistersWhenProviderPushFails() {
        val port = FakeMockProviderPort().apply { allowPush = false }
        val overlay = MockLocationOverlay(port)

        val ok = overlay.start(amsterdam, FakeGpsConfig(mode = ConsistencyMode.ENFORCE))

        assertFalse(ok)
        assertFalse(overlay.isActive())
        assertTrue(port.activeProviders.isEmpty())
        assertEquals(1, port.unregisterCalls)
    }
}
