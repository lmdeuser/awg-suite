package dev.awg.suite

import dev.awg.suite.gateway.subscription.ConfigErrorKind
import dev.awg.suite.gateway.subscription.ServerItem
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TunnelRecoveryLogicTest {
    @Test
    fun parseWatchdogJsonExtractsCountersAndHandshake() {
        val sample = TunnelRecoveryLogic.parseWatchdogJson("""{"ok":true,"active":true,"tx_bytes":4096,"rx_bytes":8192,"last_handshake_epoch_s":1700000123,"vpn_path_state":"in_path"}""")
        assertTrue(sample.active)
        assertEquals(4096L, sample.txBytes)
        assertEquals(8192L, sample.rxBytes)
        assertEquals(1700000123L, sample.lastHandshakeEpochS)
        assertFalse(TunnelRecoveryLogic.parseWatchdogJson("bad").active)
    }

    @Test
    fun connectingStallEscalatesRebindRefreshFailover() {
        var st = RecoveryState()
        val dead = WatchdogSample(true, 148L, 0L, 0L)
        var r = TunnelRecoveryLogic.evaluateTick(st, dead, VpnConnectionState.CONNECTING, 1_000L, 1_000L, 100L, true, true, true, false)
        st = r.first; assertEquals(RecoveryAction.NONE, r.second)
        r = TunnelRecoveryLogic.evaluateTick(st, dead, VpnConnectionState.CONNECTING, 13_500L, 13_500L, 113L, true, true, true, false)
        st = r.first; assertEquals(RecoveryAction.REBIND, r.second)
        r = TunnelRecoveryLogic.evaluateTick(st, dead, VpnConnectionState.CONNECTING, 25_500L, 25_500L, 125L, true, true, true, false)
        st = r.first; assertEquals(RecoveryAction.REFRESH_CONFIG, r.second)
        r = TunnelRecoveryLogic.evaluateTick(st, dead, VpnConnectionState.CONNECTING, 40_000L, 40_000L, 140L, true, true, true, false)
        assertEquals(RecoveryAction.FAILOVER_COUNTRY, r.second)
    }

    @Test
    fun dozeSleepResetsStallAndLongSleepTriggersProactiveRebind() {
        var st = RecoveryState()
        st = TunnelRecoveryLogic.evaluateTick(st, WatchdogSample(true, 1000L, 2000L, 500L), VpnConnectionState.CONNECTED, 1_000L, 1_000L, 510L, true, true, true, false).first
        st = TunnelRecoveryLogic.evaluateTick(st, WatchdogSample(true, 1500L, 2000L, 500L), VpnConnectionState.CONNECTED, 2_000L, 2_000L, 511L, true, true, true, false).first
        st = TunnelRecoveryLogic.evaluateTick(st, WatchdogSample(true, 2000L, 2000L, 500L), VpnConnectionState.CONNECTED, 3_000L, 3_000L, 512L, true, true, true, false).first
        val shortWake = TunnelRecoveryLogic.evaluateTick(st, WatchdogSample(true, 2500L, 2000L, 500L), VpnConnectionState.CONNECTED, 4_000L, 24_000L, 532L, true, true, true, false)
        assertEquals(RecoveryAction.NONE, shortWake.second)
        assertEquals(0L, shortWake.first.stallStartedMs)
        val longWake = TunnelRecoveryLogic.evaluateTick(shortWake.first, WatchdogSample(true, 2500L, 2000L, 500L), VpnConnectionState.CONNECTED, 5_000L, 250_000L, 758L, true, true, true, false)
        assertEquals(RecoveryAction.PROACTIVE_REBIND, longWake.second)
    }

    @Test
    fun connectedRevokedSlotEscalatesAndRecoversOnRxAndRotatesKey() {
        var st = TunnelRecoveryLogic.evaluateTick(RecoveryState(), WatchdogSample(true, 1000L, 5000L, 1000L), VpnConnectionState.CONNECTED, 1_000L, 1_000L, 1005L, true, true, true, false).first
        st = TunnelRecoveryLogic.evaluateTick(st, WatchdogSample(true, 1400L, 5000L, 1000L), VpnConnectionState.CONNECTED, 2_000L, 2_000L, 1006L, true, true, true, false).first
        assertEquals(0L, st.stallStartedMs)
        st = TunnelRecoveryLogic.evaluateTick(st, WatchdogSample(true, 1800L, 5000L, 1000L), VpnConnectionState.CONNECTED, 3_000L, 3_000L, 1007L, true, true, true, false).first
        assertEquals(3_000L, st.stallStartedMs)
        var r = TunnelRecoveryLogic.evaluateTick(st, WatchdogSample(true, 2200L, 5000L, 1000L), VpnConnectionState.CONNECTED, 18_000L, 18_000L, 1022L, true, true, true, false)
        st = r.first; assertEquals(RecoveryAction.REBIND, r.second)
        r = TunnelRecoveryLogic.evaluateTick(st, WatchdogSample(true, 2600L, 5000L, 1000L), VpnConnectionState.CONNECTED, 31_000L, 31_000L, 1035L, true, true, true, false)
        st = r.first; assertEquals(RecoveryAction.REFRESH_CONFIG, r.second)
        r = TunnelRecoveryLogic.evaluateTick(st, WatchdogSample(true, 3000L, 6200L, 1036L), VpnConnectionState.CONNECTED, 32_000L, 32_000L, 1036L, true, true, true, true)
        assertEquals(RecoveryAction.ROTATE_KEY, r.second)
        assertEquals(0L, r.first.stallStartedMs)
        val cooled = TunnelRecoveryLogic.evaluateTick(r.first, WatchdogSample(true, 3000L, 6200L, 1036L), VpnConnectionState.CONNECTED, 60_000L, 60_000L, 1064L, true, true, true, true)
        assertEquals(RecoveryAction.NONE, cooled.second)
    }

    @Test
    fun pickBestCountryAndMaintenanceSchedulesAndRetryClassifier() {
        val awg = listOf("awg")
        val servers = listOf(
            ServerItem("US", "USA", "New York", 140, awg),
            ServerItem("NL", "Netherlands", "Amsterdam", 45, awg),
            ServerItem("DE", "Germany", "Frankfurt", 35, awg),
            ServerItem("JP", "Japan", "Tokyo", 220, awg),
            ServerItem("TR", "Turkey", "Istanbul", 15, listOf("xray")),
        )
        assertEquals("NL", TunnelRecoveryLogic.pickBestCountry(servers, setOf("NL", "JP")))
        assertEquals("DE", TunnelRecoveryLogic.pickBestCountry(servers, emptySet()))
        assertEquals("US", TunnelRecoveryLogic.pickBestCountry(servers, emptySet(), setOf("DE"), mapOf("NL" to 500_000L), 100_000L))
        assertEquals("DE", TunnelRecoveryLogic.pickBestCountry(listOf(ServerItem("JP", "Japan", "Tokyo", null, awg), ServerItem("DE", "Germany", "Frankfurt", null, awg)), emptySet()))
        assertNull(TunnelRecoveryLogic.pickBestCountry(emptyList(), emptySet()))

        assertFalse(TunnelRecoveryLogic.isAutoRetryableError("private_dns_required"))
        assertFalse(TunnelRecoveryLogic.isAutoRetryableError("captcha_required"))
        assertFalse(TunnelRecoveryLogic.isAutoRetryableError("geo_bind_failed:tz_mismatch"))
        assertFalse(TunnelRecoveryLogic.isConfigFailureRetryable(ConfigErrorKind.SUBSCRIPTION_EXPIRED, "Is it activated?"))
        assertFalse(TunnelRecoveryLogic.isConfigFailureRetryable(ConfigErrorKind.UPDATE_REQUIRED, "Client version update is required"))
        assertFalse(TunnelRecoveryLogic.isConfigFailureRetryable(ConfigErrorKind.VALIDATION, "bad key"))
        assertTrue(TunnelRecoveryLogic.isConfigFailureRetryable(ConfigErrorKind.TRANSPORT, "Gateway transport error 6"))
        assertTrue(TunnelRecoveryLogic.isAutoRetryableError("Gateway transport error 6"))

        // Preserving recovery state across REFRESH_CONFIG allows escalation to FAILOVER_COUNTRY and preserves key cooldown.
        val dead = WatchdogSample(true, 148L, 0L, 0L)
        var s = TunnelRecoveryLogic.evaluateTick(RecoveryState(), dead, VpnConnectionState.CONNECTING, 1_000L, 1_000L, 100L, true, true, true, false).first
        val ref = TunnelRecoveryLogic.evaluateTick(s, dead, VpnConnectionState.CONNECTING, 26_000L, 26_000L, 125L, true, true, true, false)
        assertEquals(RecoveryAction.REFRESH_CONFIG, ref.second)
        s = TunnelRecoveryLogic.onTunnelSessionStarted(ref.first.copy(lastKeyCheckMs = 26_000L), preserveRecovery = true)
        assertEquals(26_000L, s.lastKeyCheckMs)
        val fail = TunnelRecoveryLogic.evaluateTick(s, dead, VpnConnectionState.CONNECTING, 40_000L, 40_000L, 139L, true, true, true, false)
        assertEquals(RecoveryAction.FAILOVER_COUNTRY, fail.second)

        // Cumulative counters do NOT falsely flip RECONNECTING -> CONNECTED.
        val prev = RecoveryState(prevRxBytes = 5000L, lastHandshakeEpochS = 1000L)
        assertFalse(TunnelRecoveryLogic.hasFreshTrafficOrHandshake(prev, WatchdogSample(true, 2000L, 5000L, 1000L), isInitialConnect = false))
        assertTrue(TunnelRecoveryLogic.hasFreshTrafficOrHandshake(prev, WatchdogSample(true, 2000L, 5128L, 1000L), isInitialConnect = false))
        assertTrue(TunnelRecoveryLogic.hasFreshTrafficOrHandshake(prev, WatchdogSample(true, 2000L, 5000L, 1045L), isInitialConnect = false))

        // Wall-clock rollback does not wedge background maintenance.
        assertTrue(TunnelRecoveryLogic.shouldAutoUpdateFeeds(nowMs = 50_000L, connectedSinceMs = 1_000L, lastSuccessMs = 999_999L, lastAttemptMs = 999_999L))
        assertTrue(TunnelRecoveryLogic.shouldAutoRefreshSubscription(nowMs = 50_000L, lastSuccessMs = 999_999L, lastAttemptMs = 999_999L))

        val h = 60 * 60_000L
        assertFalse(TunnelRecoveryLogic.shouldAutoUpdateFeeds(10_000L, 1_000L, 0L, 0L))
        assertTrue(TunnelRecoveryLogic.shouldAutoUpdateFeeds(30_000L, 1_000L, 0L, 0L))
        assertFalse(TunnelRecoveryLogic.shouldAutoUpdateFeeds(30_000L + 12 * h, 1_000L, 30_000L, 30_000L))
        assertTrue(TunnelRecoveryLogic.shouldAutoUpdateFeeds(30_000L + 25 * h, 1_000L, 30_000L, 30_000L))
        assertTrue(TunnelRecoveryLogic.shouldAutoRefreshSubscription(10_000L, 0L, 0L))
        assertFalse(TunnelRecoveryLogic.shouldAutoRefreshSubscription(6 * h, 1_000L, 1_000L))
        assertEquals(2_000L, TunnelRecoveryLogic.reconnectBackoffMs(0))
        assertEquals(30_000L, TunnelRecoveryLogic.reconnectBackoffMs(9))
    }
}
