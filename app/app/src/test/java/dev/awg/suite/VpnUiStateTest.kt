package dev.awg.suite

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class VpnUiStateTest {
    private val received = mutableListOf<VpnStateSnapshot>()
    private val listener: (VpnStateSnapshot) -> Unit = { snap -> received.add(snap) }

    @Before
    fun setUp() {
        VpnUiState.reset()
        received.clear()
        VpnUiState.addListener(listener)
    }

    @After
    fun tearDown() {
        VpnUiState.removeListener(listener)
        VpnUiState.reset()
    }

    @Test
    fun formatDurationFormatsHoursMinutesSecondsAndClampsNegative() {
        assertEquals("01:24:36", VpnUiState.formatDuration(5076L))
        assertEquals("00:00:00", VpnUiState.formatDuration(0L))
        assertEquals("00:00:00", VpnUiState.formatDuration(-42L))
    }

    @Test
    fun computeMbpsAndFormatThroughputProduceExpectedValues() {
        val mbps = VpnUiState.computeMbps(deltaBytes = 10_500_000L, elapsedMs = 1000L)
        assertEquals(84.0, mbps, 0.0001)
        assertEquals(0.0, VpnUiState.computeMbps(deltaBytes = 1000L, elapsedMs = 0L), 0.0001)
        assertEquals(0.0, VpnUiState.computeMbps(deltaBytes = -5L, elapsedMs = 1000L), 0.0001)

        assertEquals("84", VpnUiState.formatThroughput(84.0))
        assertEquals("0", VpnUiState.formatThroughput(0.0))
        assertEquals("1.5", VpnUiState.formatThroughput(1.5))
    }

    @Test
    fun parseNetstackBytesHandlesByteFieldsPacketFallbackAndMalformedJson() {
        val withBytes = """{"vpn_rx_bytes":12345,"vpn_tx_bytes":67890,"vpn_rx_packets":2}"""
        assertEquals(12345L to 67890L, VpnUiState.parseNetstackBytes(withBytes))

        val withPacketsOnly = """{"vpn_rx_packets":10,"vpn_tx_packets":4}"""
        assertEquals(12800L to 5120L, VpnUiState.parseNetstackBytes(withPacketsOnly))

        assertEquals(0L to 0L, VpnUiState.parseNetstackBytes(""))
        assertEquals(0L to 0L, VpnUiState.parseNetstackBytes("{bad json"))
        assertEquals(0L to 0L, VpnUiState.parseNetstackBytes("""{"vpn_rx_bytes":"nan"}"""))
    }

    @Test
    fun stateTransitionsRecordConnectedSinceBoundedHistoryAndNotifyListeners() {
        assertEquals(VpnConnectionState.DISCONNECTED, VpnUiState.snapshot().state)

        VpnUiState.setState(VpnConnectionState.CONNECTING, activeCountryCode = "NL", nowMs = 1000L)
        assertEquals(VpnConnectionState.CONNECTING, VpnUiState.snapshot().state)
        assertEquals(0L, VpnUiState.snapshot().connectedSinceMs)

        VpnUiState.setState(VpnConnectionState.CONNECTED, activeCountryCode = "NL", nowMs = 2000L)
        assertEquals(VpnConnectionState.CONNECTED, VpnUiState.snapshot().state)
        assertEquals(2000L, VpnUiState.snapshot().connectedSinceMs)
        assertEquals("NL", VpnUiState.snapshot().activeCountryCode)

        for (i in 1..30) {
            VpnUiState.recordSample(
                rxBytes = i * 1_000_000L,
                txBytes = i * 500_000L,
                nowMs = 2000L + i * 1000L,
            )
        }
        val afterSamples = VpnUiState.snapshot()
        assertEquals(24, afterSamples.rxHistory.size)
        assertEquals(24, afterSamples.txHistory.size)
        assertEquals(8.0f, afterSamples.rxHistory.last(), 0.01f)
        assertEquals(4.0f, afterSamples.txHistory.last(), 0.01f)

        VpnUiState.setState(VpnConnectionState.RECONNECTING, nowMs = 33_000L)
        assertEquals(VpnConnectionState.RECONNECTING, VpnUiState.snapshot().state)

        VpnUiState.setState(VpnConnectionState.ERROR, errorReason = "handshake_timeout", nowMs = 34_000L)
        assertEquals(VpnConnectionState.ERROR, VpnUiState.snapshot().state)
        assertEquals("handshake_timeout", VpnUiState.snapshot().errorReason)
        assertEquals(0L, VpnUiState.snapshot().connectedSinceMs)

        VpnUiState.setState(VpnConnectionState.DISCONNECTED, nowMs = 35_000L)
        val finalSnap = VpnUiState.snapshot()
        assertEquals(VpnConnectionState.DISCONNECTED, finalSnap.state)
        assertTrue(finalSnap.rxHistory.isEmpty())
        assertTrue(received.size >= 35)
    }

    @Test
    fun applyConfigSwitchReportsSuccessOnlyWhenTunnelCallbackConfirmsTrue() {
        VpnUiState.setState(VpnConnectionState.CONNECTED, activeCountryCode = "FI", nowMs = 5000L)

        val failed = VpnUiState.applyConfigSwitch("DE", "uapi=bad") { _, _ -> false }
        assertFalse(failed)
        assertEquals(VpnConnectionState.ERROR, VpnUiState.snapshot().state)
        assertEquals("FI", VpnUiState.snapshot().activeCountryCode)

        val succeeded = VpnUiState.applyConfigSwitch("DE", "uapi=good") { country, cfg ->
            country == "DE" && cfg == "uapi=good"
        }
        assertTrue(succeeded)
        assertEquals(VpnConnectionState.CONNECTED, VpnUiState.snapshot().state)
        assertEquals("DE", VpnUiState.snapshot().activeCountryCode)
    }

    @Test
    fun resolveUiUapiRejectsMissingConfigAndConvertsIni() {
        assertNull(VpnUiState.resolveUiUapi("", converter = { _, _ -> null }))
        assertNull(VpnUiState.resolveUiUapi("   \n\t ", converter = { _, _ -> "private_key=00\n" }))
        assertEquals(
            "private_key=00\n",
            VpnUiState.resolveUiUapi("[Interface]\nPrivateKey=abc\n", converter = { _, _ -> "private_key=00\n" }),
        )
        assertEquals(
            "private_key=00\nreplace_peers=true\n",
            VpnUiState.resolveUiUapi("private_key=00\nreplace_peers=true\n", converter = { _, _ -> null }),
        )
    }
}
