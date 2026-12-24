package dev.awg.suite.ui

import dev.awg.suite.R
import dev.awg.suite.VpnConnectionState
import dev.awg.suite.VpnStateSnapshot
import dev.awg.suite.gateway.subscription.ServerFilterTab
import dev.awg.suite.gateway.subscription.ServerItem
import dev.awg.suite.gateway.subscription.SubscriptionUiStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HomeServersBindingTest {
    @Test
    fun fromLiveDisconnectedNeverSubstitutesFixtureData() {
        val state = HomeBindingLogic.fromLive(
            VpnStateSnapshot(state = VpnConnectionState.DISCONNECTED),
            server = null,
        )
        assertEquals(VpnConnectionState.DISCONNECTED, state.state)
        assertEquals("00:00:00", state.elapsedText)
        assertEquals("0", state.dlText)
        assertEquals("0", state.ulText)
        assertEquals("", state.countryCode)
        assertNull(state.latencyMs)
        assertFalse(state.freezeMotion)
    }

    @Test
    fun fromLiveConnectedComputesElapsedThroughputAndServerMeta() {
        val snapshot = VpnStateSnapshot(
            state = VpnConnectionState.CONNECTED,
            connectedSinceMs = 1000L,
            activeCountryCode = "DE",
            rxMbps = 25.0,
            txMbps = 4.0,
            rxHistory = listOf(10f, 25f),
            txHistory = listOf(2f, 4f),
        )
        val server = ServerItem("DE", "Germany", "Frankfurt", 42, listOf("awg"))
        val state = HomeBindingLogic.fromLive(snapshot, server = server, nowMs = 66_000L)
        assertEquals(VpnConnectionState.CONNECTED, state.state)
        assertEquals("00:01:05", state.elapsedText)
        assertEquals("25", state.dlText)
        assertEquals("4", state.ulText)
        assertEquals("DE", state.countryCode)
        assertEquals(42, state.latencyMs)
        assertEquals(listOf(10f, 25f), state.dlSeries)
        assertEquals(listOf(2f, 4f), state.ulSeries)
    }

    @Test
    fun previewFixtureMatchesSpecReferenceBoardAndFreezesMotion() {
        val preview = HomeBindingLogic.previewFixture()
        assertEquals(VpnConnectionState.CONNECTED, preview.state)
        assertEquals("01:24:36", preview.elapsedText)
        assertEquals("84", preview.dlText)
        assertEquals("12", preview.ulText)
        assertEquals("NL", preview.countryCode)
        assertEquals(34, preview.latencyMs)
        assertTrue(preview.freezeMotion)
        assertTrue(preview.dlSeries.isNotEmpty())
        assertTrue(preview.ulSeries.isNotEmpty())
    }

    @Test
    fun serversBindingLogicMapsKnownCountriesAndCities() {
        assertEquals(R.string.country_nl, ServersBindingLogic.countryStringRes("NL"))
        assertEquals(R.string.city_nl, ServersBindingLogic.cityStringRes("NL"))
        assertEquals(R.string.country_us, ServersBindingLogic.countryStringRes("us"))
        assertEquals(R.string.city_us, ServersBindingLogic.cityStringRes("us"))
        assertEquals(0, ServersBindingLogic.countryStringRes("JP"))
        assertEquals(R.string.city_jp, ServersBindingLogic.cityStringRes("JP"))
        assertEquals(R.string.city_az, ServersBindingLogic.cityStringRes("AZ"))
        assertEquals(0, ServersBindingLogic.cityStringRes("ZZ"))
    }

    @Test
    fun filterAndSortPreservesFixtureOrderFiltersByFieldsAndKeepsFavoritesIndependent() {
        val fixture = SubscriptionUiStore.previewFixtureServers()
        val favorites = setOf("DE", "US")

        val all = ServersBindingLogic.filterAndSort(fixture, "", ServerFilterTab.ALL, favorites)
        assertEquals(listOf("NL", "DE", "FI", "SE", "PL", "FR", "CH", "US"), all.map { it.code })

        val byCode = ServersBindingLogic.filterAndSort(fixture, "ch", ServerFilterTab.ALL, favorites)
        assertEquals(listOf("CH"), byCode.map { it.code })

        val byCity = ServersBindingLogic.filterAndSort(fixture, "helsinki", ServerFilterTab.ALL, favorites)
        assertEquals(listOf("FI"), byCity.map { it.code })

        val byRaw = ServersBindingLogic.filterAndSort(fixture, "Poland", ServerFilterTab.ALL, favorites)
        assertEquals(listOf("PL"), byRaw.map { it.code })

        val byLocalized = ServersBindingLogic.filterAndSort(
            fixture,
            "Holland",
            ServerFilterTab.ALL,
            favorites,
        ) { item -> if (item.code == "NL") "Holland" to "AmsterdamLoc" else "" to "" }
        assertEquals(listOf("NL"), byLocalized.map { it.code })

        val favOnly = ServersBindingLogic.filterAndSort(fixture, "", ServerFilterTab.FAVORITES, favorites)
        assertEquals(listOf("DE", "US"), favOnly.map { it.code })
    }
}
