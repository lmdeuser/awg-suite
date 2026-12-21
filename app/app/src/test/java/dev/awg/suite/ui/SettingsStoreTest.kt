package dev.awg.suite.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SettingsStoreTest {
    @Test
    fun resolvesAllPremiumStatusStates() {
        assertEquals(PremiumStatus.NONE, SettingsStore.resolvePremiumStatus(false, false))
        assertEquals(PremiumStatus.ACTIVE, SettingsStore.resolvePremiumStatus(true, false))
        assertEquals(PremiumStatus.EXPIRING, SettingsStore.resolvePremiumStatus(true, true))
        assertEquals(PremiumStatus.EXPIRING, SettingsStore.resolvePremiumStatus(true, false, "expiring"))
        assertEquals(PremiumStatus.EXPIRED, SettingsStore.resolvePremiumStatus(true, true, "expired"))
        assertEquals(PremiumStatus.NONE, SettingsStore.resolvePremiumStatus(false, false, expiredByServer = true))
        assertEquals(PremiumStatus.NONE, SettingsStore.resolvePremiumStatus(false, false, "expired"))
    }

    @Test
    fun parsesPremiumSummaryAndDeviceSlotsFromGatewayStatus() {
        val subStatusJson = """
            {"ok":true,"cmd":"sub-status","country":"NL","protocol":"awg","active_devices":2,"max_devices":7,"key_expires_at":"2027-03-01T00:00:00Z","expiring_soon":false}
        """.trim()
        val devicesJson = """
            [
              {"installation_uuid":"uuid-phone-1","name":"Pixel 9","platform":"android"},
              {"uuid":"uuid-laptop-2","device_name":"ThinkPad","os":"linux"}
            ]
        """.trim()

        val summary = SettingsStore.parsePremiumSummary(
            subStatusJson = subStatusJson,
            subscriptionStatus = "active",
            endDate = "2027-04-01",
            gatewayConfigured = true,
            gatewayUrl = "https://gw.amnezia.org",
            hasKey = true,
            installationUuid = "uuid-phone-1",
            devicesJson = devicesJson,
        )

        assertEquals(PremiumStatus.ACTIVE, summary.status)
        assertEquals(2, summary.activeDevices)
        assertEquals(7, summary.maxDevices)
        assertEquals("NL", summary.activeCountry)
        assertEquals("awg", summary.activeProtocol)
        assertEquals("2027-03-01T00:00:00Z", summary.expiresAt)
        assertEquals("2027-04-01", summary.endDate)
        assertTrue(summary.gatewayConfigured)
        assertEquals("https://gw.amnezia.org", summary.gatewayUrl)
        assertTrue(summary.hasKey)
        assertEquals("uuid-phone-1", summary.installationUuid)
        assertEquals(2, summary.devices.size)
        assertEquals("uuid-phone-1", summary.devices[0].uuid); assertEquals("Pixel 9", summary.devices[0].name)
        assertEquals("android", summary.devices[0].platform); assertTrue(summary.devices[0].isCurrent)
        assertEquals("uuid-laptop-2", summary.devices[1].uuid); assertEquals("ThinkPad", summary.devices[1].name)
        assertEquals("linux", summary.devices[1].platform); assertFalse(summary.devices[1].isCurrent)
    }

    @Test
    fun parsesMalformedSummarySafely() {
        val summary = SettingsStore.parsePremiumSummary("{broken", "", "", false, "", false, "", "not-json")
        assertEquals(PremiumStatus.NONE, summary.status)
        assertEquals(0, summary.activeDevices); assertEquals(0, summary.maxDevices)
        assertEquals("", summary.activeCountry); assertEquals("", summary.activeProtocol)
        assertTrue(summary.devices.isEmpty())
    }

    @Test
    fun settingsPrefsDefaultsAndLanguageNormalization() {
        val defaults = SettingsPrefs()
        assertFalse(defaults.autostartEnabled)
        assertEquals("system", defaults.languageCode)
        assertEquals("AWG 3.1", defaults.protocol)
        assertEquals("AMOLED", defaults.theme)

        assertEquals("system", SettingsStore.normalizeLanguage(null))
        assertEquals("system", SettingsStore.normalizeLanguage("DE"))
        assertEquals("ru", SettingsStore.normalizeLanguage(" RU "))
        assertEquals("en", SettingsStore.normalizeLanguage("en"))

        val custom = defaults.copy(autostartEnabled = true, languageCode = "ru")
        assertTrue(custom.autostartEnabled)
        assertEquals("ru", custom.languageCode)
        assertEquals("AWG 3.1", custom.protocol)
        assertEquals("AMOLED", custom.theme)
    }

    @Test
    fun formatsDiagnosticsReportFromEngineSnapshots() {
        val explain = """
            {"target":"example.com","is_ip":false,"direction":"vpn","rule":"default_mode_vpn","tunnel_active":true,"kill_switch":false,"trusted_horizon":false,"filter_action":"allow","filter_rule":"","dst_port":443,"uid":10234}
        """.trim()
        val resolver = """
            {"initialized":true,"pinning":"spki","dnssec":"enforcing","compact_cache":true}
        """.trim()
        val netstack = """
            {"active":true,"mtu":1280,"mss_clamp":1240,"protected_fds":14,"path_changes":2,"vpn_rx_bytes":8192,"vpn_tx_bytes":4096,"rx_pool_drops":0}
        """.trim()
        val filter = """
            {"total_queries":120,"blocked_today":18,"allowed_today":102,"loaded_rules":35000,"dns_filter_enabled":true,"adblock_enabled":true}
        """.trim()

        val report = SettingsStore.formatDiagnosticsReport(explain, resolver, netstack, filter)
        assertTrue(report.contains("example.com"))
        assertTrue(report.contains("vpn"))
        assertTrue(report.contains("default_mode_vpn"))
        assertTrue(report.contains("spki"))
        assertTrue(report.contains("enforcing"))
        assertTrue(report.contains("1280"))
        assertTrue(report.contains("protected_fds=14"))
        assertTrue(report.contains("blocked=18"))
        assertTrue(report.contains("rules=35000"))

        val emptyReport = SettingsStore.formatDiagnosticsReport("", "{bad", "", "{}")
        assertTrue(emptyReport.contains("Resolver"))
        assertTrue(emptyReport.contains("Netstack"))
        assertTrue(emptyReport.contains("DNS Filter"))
    }
}
