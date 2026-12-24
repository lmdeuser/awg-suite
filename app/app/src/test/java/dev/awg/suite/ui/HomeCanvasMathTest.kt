package dev.awg.suite.ui

import dev.awg.suite.VpnConnectionState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.hypot

class HomeCanvasMathTest {
    @Test
    fun ringRadiiAndAlphaAreMonotonicAndBounded() {
        assertTrue(PowerContourMath.ringCount >= 8)
        assertEquals(10, PowerContourMath.ringCount)
        val innerR = 60f
        val outerR = 160f
        var prevR = -1f
        var prevAlpha = 2f
        for (i in 0 until PowerContourMath.ringCount) {
            val r = PowerContourMath.ringRadius(innerR, outerR, i)
            val a = PowerContourMath.ringAlpha(i)
            assertTrue("Radius must increase at $i", r > prevR)
            assertTrue("Alpha must decrease at $i", a < prevAlpha)
            assertTrue("Alpha must stay non-negative", a >= 0f)
            prevR = r
            prevAlpha = a
        }
        assertEquals(innerR, PowerContourMath.ringRadius(innerR, outerR, 0), 0.01f)
        assertEquals(outerR, PowerContourMath.ringRadius(innerR, outerR, PowerContourMath.ringCount - 1), 0.01f)
        assertTrue("Outer ring alpha should decay near 0", prevAlpha <= 0.1f)
    }

    @Test
    fun wavePointProducesBoundedHarmonicPerturbations() {
        val cx = 180f
        val cy = 180f
        val baseR = 95f
        val maxOffset = baseR * 0.12f
        val radii = mutableSetOf<Int>()
        for (step in 0 until 24) {
            val theta = (step * 2.0 * Math.PI / 24.0).toFloat()
            val (px, py) = PowerContourMath.wavePoint(cx, cy, baseR, theta, phase = 0.7f, ringIndex = 2)
            assertFalse(px.isNaN() || py.isNaN())
            val dist = hypot((px - cx).toDouble(), (py - cy).toDouble()).toFloat()
            assertTrue("Point distance $dist out of bound around $baseR", dist in (baseR - maxOffset)..(baseR + maxOffset))
            radii.add((dist * 10f).toInt())
        }
        assertTrue("Contour wave should vary across angles", radii.size > 3)
    }

    @Test
    fun shouldAnimateHonorsAnimatorScaleFreezeFlagAndState() {
        assertFalse(PowerContourMath.shouldAnimate(0f, false, VpnConnectionState.CONNECTED))
        assertFalse(PowerContourMath.shouldAnimate(1f, true, VpnConnectionState.CONNECTED))
        assertFalse(PowerContourMath.shouldAnimate(1f, false, VpnConnectionState.DISCONNECTED))
        assertFalse(PowerContourMath.shouldAnimate(1f, false, VpnConnectionState.ERROR))
        assertTrue(PowerContourMath.shouldAnimate(1f, false, VpnConnectionState.CONNECTED))
        assertTrue(PowerContourMath.shouldAnimate(1f, false, VpnConnectionState.CONNECTING))
        assertTrue(PowerContourMath.shouldAnimate(1f, false, VpnConnectionState.RECONNECTING))
    }

    @Test
    fun effectiveAnimationScaleHonorsAccessibilityOffAndSurvivesSingleZeroScale() {
        assertEquals(0f, PowerContourMath.effectiveAnimationScale(0f, 0f, 0f), 0.001f)
        assertEquals(1f, PowerContourMath.effectiveAnimationScale(0f, 1f, 1f), 0.001f)
        assertEquals(0.5f, PowerContourMath.effectiveAnimationScale(0f, 0.5f, 0f), 0.001f)
        assertEquals(0f, PowerContourMath.effectiveAnimationScale(-1f, -1f, -1f), 0.001f)
    }

    @Test
    fun animatedRingAlphaAndWaveAdvanceContinuouslyWithoutWrapJump() {
        assertTrue(PowerContourMath.phaseSpeedRadPerSec(VpnConnectionState.CONNECTING) > PowerContourMath.phaseSpeedRadPerSec(VpnConnectionState.CONNECTED))
        assertEquals(0f, PowerContourMath.phaseSpeedRadPerSec(VpnConnectionState.DISCONNECTED), 0.001f)

        val ring0T0 = PowerContourMath.ringAlphaAnimated(0, 0f, VpnConnectionState.CONNECTED)
        val ring0T1 = PowerContourMath.ringAlphaAnimated(0, 1.5f, VpnConnectionState.CONNECTED)
        assertTrue("Animated ring alpha should vary over phase", kotlin.math.abs(ring0T1 - ring0T0) > 0.05f)
        for (idx in 0 until PowerContourMath.ringCount) {
            for (p in listOf(0f, 1.2f, 3.1f, 6.28f)) {
                val a = PowerContourMath.ringAlphaAnimated(idx, p, VpnConnectionState.CONNECTED)
                assertTrue("ringAlphaAnimated out of [0,1]: $a", a in 0f..1f)
            }
        }
        val baseR = 100f
        val maxOffset = baseR * 0.12f
        val preWrap = 6.275f
        val postWrap = PowerContourMath.advancePhase(preWrap, 0.02f, VpnConnectionState.CONNECTED)
        assertTrue("Expected phase to wrap across 2*PI, got $postWrap", postWrap < 0.1f)
        for (ringIdx in 0 until PowerContourMath.ringCount) {
            val aPre = PowerContourMath.ringAlphaAnimated(ringIdx, preWrap, VpnConnectionState.CONNECTED)
            val aPost = PowerContourMath.ringAlphaAnimated(ringIdx, postWrap, VpnConnectionState.CONNECTED)
            assertTrue("Alpha jump across wrap at ring=$ringIdx", kotlin.math.abs(aPost - aPre) < 0.05f)
            for (step in 0 until 16) {
                val theta = (step * 2.0 * Math.PI / 16.0).toFloat()
                val pA = PowerContourMath.wavePoint(0f, 0f, baseR, theta, preWrap, ringIdx)
                val pB = PowerContourMath.wavePoint(0f, 0f, baseR, theta, postWrap, ringIdx)
                val dist = hypot(pA.first.toDouble(), pA.second.toDouble()).toFloat()
                assertTrue("Wave offset out of bound at ring=$ringIdx dist=$dist", dist in (baseR - maxOffset)..(baseR + maxOffset))
                val jump = hypot((pB.first - pA.first).toDouble(), (pB.second - pA.second).toDouble())
                assertTrue("Discontinuous wave jump $jump at ring=$ringIdx", jump < 2.0)
            }
        }
    }

    @Test
    fun throughputChartMathMapsEmptyZeroAndPeakSeriesWithoutClipping() {
        val width = 340f
        val height = 80f
        val padTop = ThroughputChartMath.DEFAULT_PAD_TOP
        val padBottom = ThroughputChartMath.DEFAULT_PAD_BOTTOM
        val expectedBottom = height - padBottom

        val emptyMapped = ThroughputChartMath.mapSeries(emptyList(), width, height)
        assertTrue(emptyMapped.size >= 2)
        emptyMapped.forEach { (x, y) ->
            assertFalse(x.isNaN() || y.isNaN())
            assertEquals(expectedBottom, y, 0.01f)
        }

        val zeros = listOf(0f, 0f, 0f, 0f)
        val zeroMapped = ThroughputChartMath.mapSeries(zeros, width, height)
        assertEquals(zeros.size, zeroMapped.size)
        zeroMapped.forEach { (_, y) -> assertEquals(expectedBottom, y, 0.01f) }

        val peakSamples = listOf(2f, 10f, 40f, 15f, 0f, 25f)
        val mapped = ThroughputChartMath.mapSeries(peakSamples, width, height)
        assertEquals(peakSamples.size, mapped.size)
        mapped.forEach { (x, y) ->
            assertFalse(x.isNaN() || y.isNaN())
            assertTrue("x=$x out of [0, $width]", x in 0f..width)
            assertTrue("y=$y out of [$padTop, $expectedBottom]", y in padTop..expectedBottom)
        }
        assertEquals(padTop, mapped[2].second, 0.01f)
        assertEquals(expectedBottom, mapped[4].second, 0.01f)
    }

    @Test
    fun throughputChartPreviewSeriesProvideSmoothDualWaveShape() {
        val dl = ThroughputChartMath.previewDlSeries()
        val ul = ThroughputChartMath.previewUlSeries()
        assertTrue(dl.size >= 12)
        assertTrue(ul.size >= 12)
        assertTrue(dl.all { it.isFinite() && it >= 0f })
        assertTrue(ul.all { it.isFinite() && it >= 0f })
        assertTrue(dl.max() > ul.max())
        assertTrue(dl.toSet().size >= 6)
        assertTrue(ul.toSet().size >= 6)
    }
}
