package dev.awg.suite.tether

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TetherRuntimeTest {
    @Test
    fun normalizeModeAcceptsOnlySpecModes() {
        assertEquals("off", TetherRuntime.normalizeMode("OFF"))
        assertEquals("dns", TetherRuntime.normalizeMode(" dns "))
        assertEquals("full", TetherRuntime.normalizeMode("Full"))
        assertNull(TetherRuntime.normalizeMode("bridge"))
        assertNull(TetherRuntime.normalizeMode(""))
    }

    @Test
    fun defaultDumpsysHintReflectsOffloadSetting() {
        assertTrue(TetherRuntime.defaultDumpsysHint(0).contains("enableBpfOffload: true"))
        assertTrue(TetherRuntime.defaultDumpsysHint(1).contains("enableBpfOffload: false"))
    }
}
