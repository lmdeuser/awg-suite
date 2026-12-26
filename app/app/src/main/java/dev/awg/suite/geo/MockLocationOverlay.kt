package dev.awg.suite.geo

import android.content.Context
import android.location.Location
import android.location.LocationManager
import android.location.provider.ProviderProperties
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import kotlin.math.*
import kotlin.random.Random

data class MockLocationSample(
    val lat: Double, val lon: Double, val altitude: Double,
    val accuracy: Float, val speed: Float, val bearing: Float,
    val satellites: Int, val meanCn0: Float, val maxCn0: Float
)

interface MockProviderPort {
    fun registerAll(): Boolean
    fun push(provider: String, sample: MockLocationSample): Boolean
    fun unregisterAll()
    fun activeProviders(): List<String> = MockLocationOverlay.PROVIDERS
}

class AndroidMockProviderPort(private val context: Context) : MockProviderPort {
    private val requiredProviders = if (Build.VERSION.SDK_INT >= 31) {
        listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER, LocationManager.FUSED_PROVIDER)
    } else {
        listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER)
    }
    private val optionalProviders = if (Build.VERSION.SDK_INT >= 31) emptyList() else listOf("fused")
    @Volatile private var registeredProviders: List<String> = requiredProviders

    override fun activeProviders(): List<String> = registeredProviders

    private fun lm(): LocationManager? = context.getSystemService(LocationManager::class.java)

    private fun registerOne(mgr: LocationManager, provider: String) {
        try { mgr.removeTestProvider(provider) } catch (_: RuntimeException) {}
        val isGps = provider == LocationManager.GPS_PROVIDER
        val isNet = provider == LocationManager.NETWORK_PROVIDER
        if (Build.VERSION.SDK_INT >= 31) {
            val props = ProviderProperties.Builder()
                .setHasNetworkRequirement(isNet).setHasSatelliteRequirement(isGps)
                .setHasCellRequirement(isNet).setHasMonetaryCost(false)
                .setHasAltitudeSupport(true).setHasSpeedSupport(true).setHasBearingSupport(true)
                .setPowerUsage(if (isGps) ProviderProperties.POWER_USAGE_HIGH else ProviderProperties.POWER_USAGE_LOW)
                .setAccuracy(if (isNet) ProviderProperties.ACCURACY_COARSE else ProviderProperties.ACCURACY_FINE)
                .build()
            mgr.addTestProvider(provider, props)
        } else {
            @Suppress("DEPRECATION")
            mgr.addTestProvider(
                provider, isNet, isGps, isNet, false, true, true, true,
                if (isGps) ProviderProperties.POWER_USAGE_HIGH else ProviderProperties.POWER_USAGE_LOW,
                if (isNet) ProviderProperties.ACCURACY_COARSE else ProviderProperties.ACCURACY_FINE,
            )
        }
        mgr.setTestProviderEnabled(provider, true)
    }

    override fun registerAll(): Boolean {
        val mgr = lm() ?: return false
        val active = ArrayList<String>(requiredProviders.size + optionalProviders.size)
        for (provider in requiredProviders) {
            try {
                registerOne(mgr, provider)
                active.add(provider)
            } catch (_: RuntimeException) {
                registeredProviders = active.toList()
                unregisterAll()
                return false
            }
        }
        for (provider in optionalProviders) {
            try {
                registerOne(mgr, provider)
                active.add(provider)
            } catch (_: RuntimeException) {
                try { mgr.removeTestProvider(provider) } catch (_: RuntimeException) {}
            }
        }
        registeredProviders = active.toList()
        return true
    }

    override fun push(provider: String, sample: MockLocationSample): Boolean {
        val mgr = lm() ?: return false
        val loc = Location(provider).apply {
            latitude = sample.lat; longitude = sample.lon; altitude = sample.altitude
            accuracy = sample.accuracy; speed = sample.speed; bearing = sample.bearing
            verticalAccuracyMeters = sample.accuracy
            speedAccuracyMetersPerSecond = 0.5f
            bearingAccuracyDegrees = 5f
            time = System.currentTimeMillis(); elapsedRealtimeNanos = SystemClock.elapsedRealtimeNanos()
            extras = Bundle().apply {
                putInt("satellites", sample.satellites)
                putFloat("meanCn0", sample.meanCn0); putFloat("maxCn0", sample.maxCn0)
            }
        }
        return try { mgr.setTestProviderLocation(provider, loc); true } catch (_: RuntimeException) { false }
    }

    override fun unregisterAll() {
        val mgr = lm() ?: return
        val targets = (registeredProviders + requiredProviders + optionalProviders).distinct()
        for (provider in targets) {
            try { mgr.setTestProviderEnabled(provider, false) } catch (_: RuntimeException) {}
            try { mgr.removeTestProvider(provider) } catch (_: RuntimeException) {}
        }
        registeredProviders = requiredProviders
    }
}

class MockLocationOverlay(
    private val port: MockProviderPort,
    private val seed: Long = 0x5EED42L,
    private val schedulePush: ((Long, Runnable) -> Unit)? = null,
    private val cancelPending: (() -> Unit)? = null
) {
    companion object {
        val PROVIDERS = listOf("gps", "network", "fused")

        fun createAndroid(context: Context): MockLocationOverlay {
            val handler = Handler(Looper.getMainLooper())
            val token = Any()
            return MockLocationOverlay(
                port = AndroidMockProviderPort(context),
                schedulePush = { delayMs, r -> handler.postDelayed(r, token, delayMs) },
                cancelPending = { handler.removeCallbacksAndMessages(token) }
            )
        }
    }

    private val lock = Any()
    @Volatile private var active = false
    @Volatile private var place: GeoPlace? = null
    @Volatile private var config = FakeGpsConfig()
    @Volatile private var latest: MockLocationSample? = null
    private var rng = Random(seed)
    private var offsetX = 0.0; private var offsetY = 0.0; private var generation = 0L
    @Volatile private var routePlayer: RoutePlayer? = null

    fun start(place: GeoPlace, config: FakeGpsConfig): Boolean = synchronized(lock) {
        if (active) stop()
        generation++
        offsetX = 0.0; offsetY = 0.0; rng = Random(seed); routePlayer = null
        if (!port.registerAll()) {
            active = false; this.place = null; this.latest = null
            return false
        }
        this.place = place; this.config = config; active = true
        val initial = buildSample(place, 0.0, 0.0, 0f, 0f)
        latest = initial
        if (!pushAll(initial)) {
            stop()
            return false
        }
        scheduleNext(generation)
        true
    }

    fun startRoute(
        waypoints: List<RouteWaypoint>,
        speedMps: Double,
        loop: Boolean,
        config: FakeGpsConfig,
    ): Boolean = synchronized(lock) {
        if (waypoints.isEmpty()) return false
        if (active) stop()
        generation++
        offsetX = 0.0; offsetY = 0.0; rng = Random(seed)
        if (!port.registerAll()) {
            active = false; this.place = null; this.latest = null; routePlayer = null
            return false
        }
        val first = waypoints[0]
        val anchor = GeoPlace("route", "Route", first.lat, first.lon, first.altitude, 8.0, "XX")
        val player = RoutePlayer(waypoints, speedMps, loop, orthoJitterMeters = minOf(3.0, config.jitterRadiusMeters), seed = seed)
        this.place = anchor; this.config = config; this.routePlayer = player; active = true
        val step = player.advance(0.0)
        val initial = buildRouteSample(step, anchor.accuracy)
        latest = initial
        if (!pushAll(initial)) {
            stop()
            return false
        }
        scheduleNext(generation)
        true
    }

    fun tickOnce() {
        synchronized(lock) {
            val p = place
            if (!active || p == null) return
            val dtSec = (1.0 / config.updateHz.coerceAtLeast(0.05)).coerceAtLeast(0.1)
            val rp = routePlayer
            val sample = if (rp != null) {
                buildRouteSample(rp.advance(dtSec), p.accuracy)
            } else {
                val radius = config.jitterRadiusMeters.coerceAtLeast(0.0)
                var nextX = 0.0; var nextY = 0.0; var moved = 0.0
                if (radius > 0.0) {
                    val step = rng.nextDouble() * minOf(1.4, radius)
                    val theta = rng.nextDouble() * 2.0 * PI
                    nextX = offsetX + step * cos(theta); nextY = offsetY + step * sin(theta)
                    val dist = hypot(nextX, nextY)
                    if (dist > radius * 0.99) {
                        val scale = (radius * 0.99) / dist
                        nextX *= scale; nextY *= scale
                    }
                    moved = hypot(nextX - offsetX, nextY - offsetY)
                }
                val speed = if (radius > 0.0) (moved / dtSec).toFloat().coerceIn(0f, 1.4f) else 0f
                val bearing = if (moved > 1e-6) {
                    ((Math.toDegrees(atan2(nextX - offsetX, nextY - offsetY)) + 360.0) % 360.0).toFloat()
                } else latest?.bearing ?: 0f
                offsetX = nextX; offsetY = nextY
                buildSample(p, nextX, nextY, speed, bearing)
            }
            latest = sample
            if (!pushAll(sample)) {
                stop()
                return
            }
            scheduleNext(generation)
        }
    }

    fun stop() {
        synchronized(lock) {
            generation++
            cancelPending?.invoke()
            val wasActive = active
            active = false; place = null; latest = null; routePlayer = null; offsetX = 0.0; offsetY = 0.0
            if (wasActive) port.unregisterAll()
        }
    }

    fun isActive(): Boolean = active
    fun isRouteActive(): Boolean = active && routePlayer != null
    fun currentPlace(): GeoPlace? = place
    fun lastSample(): MockLocationSample? = latest

    private fun buildRouteSample(step: RouteStepSample, baseAcc: Double): MockLocationSample {
        val sats = 6 + rng.nextInt(4)
        val meanCn0 = 28f + rng.nextFloat() * 8f
        val maxCn0 = meanCn0 + 4f + rng.nextFloat() * 6f
        val acc = (baseAcc.toFloat() + (rng.nextFloat() - 0.5f) * 2f).coerceIn(5f, 15f)
        return MockLocationSample(step.lat, step.lon, step.altitude, acc, step.speedMps, step.bearingDeg, sats, meanCn0, maxCn0)
    }

    private fun buildSample(p: GeoPlace, dx: Double, dy: Double, speed: Float, bearing: Float): MockLocationSample {
        val lat = (p.lat + dy / 111320.0).coerceIn(-90.0, 90.0)
        val cosLat = cos(Math.toRadians(p.lat)).coerceAtLeast(1e-6)
        val lon = (p.lon + dx / (111320.0 * cosLat)).coerceIn(-180.0, 180.0)
        val sats = 6 + rng.nextInt(4)
        val meanCn0 = 28f + rng.nextFloat() * 8f
        val maxCn0 = meanCn0 + 4f + rng.nextFloat() * 6f
        val acc = (p.accuracy.toFloat() + (rng.nextFloat() - 0.5f) * 2f).coerceIn(5f, 15f)
        return MockLocationSample(lat, lon, p.altitude, acc, speed, bearing, sats, meanCn0, maxCn0)
    }

    private fun pushAll(sample: MockLocationSample): Boolean {
        var ok = true
        for (provider in port.activeProviders()) if (!port.push(provider, sample)) ok = false
        return ok
    }

    private fun scheduleNext(gen: Long) {
        val scheduler = schedulePush ?: return
        if (!active) return
        val delayMs = (1000.0 / config.updateHz.coerceAtLeast(0.05)).toLong().coerceAtLeast(100L)
        scheduler(delayMs, Runnable { synchronized(lock) { if (active && generation == gen) tickOnce() } })
    }
}
