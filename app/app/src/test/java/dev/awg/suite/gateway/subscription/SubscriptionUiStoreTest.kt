package dev.awg.suite.gateway.subscription

import dev.awg.suite.geo.*
import org.junit.Assert.*
import org.junit.Test

class SubscriptionUiStoreTest {
    private class InMemoryKv : UiKeyValuePort {
        private val data = linkedMapOf<String, String>()
        override fun getString(key: String): String? = data[key]
        override fun putString(key: String, value: String?) {
            if (value == null) data.remove(key) else data[key] = value
        }
    }

    private class FakeProviderPort : MockProviderPort {
        val active = linkedSetOf<String>()
        override fun registerAll(): Boolean { active.addAll(MockLocationOverlay.PROVIDERS); return true }
        override fun push(provider: String, sample: MockLocationSample) = true
        override fun unregisterAll() { active.clear() }
    }

    private fun env(body: String): String =
        SubscriptionJson.stringify(mapOf("code" to 0L, "body" to body))

    private fun client(onPost: (String) -> String): SubscriptionClient = SubscriptionClient(
        post = { endpoint, _, _ -> env(onPost(endpoint)) },
        keyFactory = { X25519KeyPair("priv".encodeToByteArray(), "pub") },
    )

    private val dePlace = GeoPlace(
        "de-fra", "Frankfurt, DE", 50.1109, 8.6821, 112.0, 12.0, "DE", "Europe/Berlin", "de-DE"
    )

    @Test
    fun favoritesPersistIndependentlyOfActiveCountry() {
        val kv = InMemoryKv()
        val store = SubscriptionUiStore(kv)
        assertTrue(store.toggleFavorite("DE"))
        assertTrue(store.isFavorite("DE"))
        store.setActiveCountryCode("FI")
        assertEquals("FI", store.activeCountryCode())
        assertTrue(store.isFavorite("DE"))
        store.setActiveCountryCode("NL")
        assertFalse(store.isFavorite("NL"))
        assertTrue(SubscriptionUiStore(kv).isFavorite("DE"))
    }

    @Test
    fun servicesCacheFiftyPlusCountriesWithoutFixtureFallback() {
        val kv = InMemoryKv()
        assertTrue(SubscriptionUiStore(kv).loadServices().isEmpty())
        val countries = (1..52).map { i -> SubscriptionCountry("C$i", "Country $i", listOf("awg", "wg")) }
        SubscriptionUiStore(kv).saveServices(countries) { code -> "City $code" }
        val loaded = SubscriptionUiStore(kv).loadServices()
        assertEquals(52, loaded.size)
        assertEquals("C1", loaded.first().code)
        assertEquals("City C1", loaded.first().cityName)
    }

    @Test
    fun filterServersSupportsTabsAndCaseInsensitiveQuery() {
        val items = SubscriptionUiStore.previewFixtureServers() + ServerItem(
            "JP", "Japan", "Tokyo", 180, listOf("awg"), isMyProfile = true
        )
        val favs = setOf("DE", "FR")
        assertEquals(9, SubscriptionUiStore.filterServers(items, "", ServerFilterTab.ALL, favs).size)
        assertEquals(listOf("DE", "FR"), SubscriptionUiStore.filterServers(items, "", ServerFilterTab.FAVORITES, favs).map { it.code })
        assertEquals(listOf("JP"), SubscriptionUiStore.filterServers(items, "", ServerFilterTab.MINE, favs).map { it.code })
        assertEquals(listOf("DE"), SubscriptionUiStore.filterServers(items, "frank", ServerFilterTab.ALL, favs).map { it.code })
        assertEquals(listOf("NL"), SubscriptionUiStore.filterServers(items, "nether", ServerFilterTab.ALL, favs).map { it.code })
        assertEquals(listOf("DE", "FR"), SubscriptionUiStore.filterServers(items, "fr", ServerFilterTab.FAVORITES, favs).map { it.code })
        assertEquals(listOf("FR"), SubscriptionUiStore.filterServers(items, "pari", ServerFilterTab.FAVORITES, favs).map { it.code })
    }

    @Test
    fun previewFixtureServersMatchesDeterministicOrderAndLatency() {
        val preview = SubscriptionUiStore.previewFixtureServers()
        assertEquals(8, preview.size)
        assertEquals(
            listOf("NL" to 34, "DE" to 42, "FI" to 46, "SE" to 51, "PL" to 54, "FR" to 63, "CH" to 68, "US" to 124),
            preview.map { it.code to it.latencyMs }
        )
    }

    @Test
    fun switchUpdatesActiveCountryOnlyWhenTunnelApplySucceeds() {
        val store = SubscriptionUiStore(InMemoryKv())
        store.setActiveCountryCode("NL")
        val c = client {
            "{\"config\":\"[Interface]\\nPrivateKey = \${WIREGUARD_CLIENT_PRIVATE_KEY}\"," +
                "\"public_key\":{\"expires_at\":\"2027-01-01T00:00:00Z\"}}"
        }
        assertTrue(SubscriptionSwitchController(c, store) { _, _ -> false }.switchCountry("DE") is SwitchResult.Failed)
        assertEquals("NL", store.activeCountryCode())
        assertTrue(SubscriptionSwitchController(c, store) { _, _ -> true }.switchCountry("DE") is SwitchResult.Switched)
        assertEquals("DE", store.activeCountryCode())
    }

    @Test
    fun switchReturnsCaptchaRequiredWithoutChangingActiveCountry() {
        val store = SubscriptionUiStore(InMemoryKv())
        store.setActiveCountryCode("NL")
        val c = client { "{\"http_status\":402,\"captcha_id\":\"cap-1\",\"captcha_image\":\"<svg/>\"}" }
        val res = SubscriptionSwitchController(c, store).switchCountry("DE")
        assertTrue(res is SwitchResult.CaptchaRequired)
        assertEquals("cap-1", (res as SwitchResult.CaptchaRequired).challenge.id)
        assertEquals("NL", store.activeCountryCode())
    }

    @Test
    fun switchSkipsFetchConfigWhenEnforceGeoRefuses() {
        val store = SubscriptionUiStore(InMemoryKv())
        store.setActiveCountryCode("NL")
        var fetchCalls = 0
        val c = client { fetchCalls++; "{}" }
        val binder = FakeGpsBinder(MockLocationOverlay(FakeProviderPort()))
        val res = SubscriptionSwitchController(c, store, binder).switchCountry(
            "DE", geoEnabled = true, geoConfig = FakeGpsConfig(mode = ConsistencyMode.ENFORCE),
            geoPlaces = listOf(dePlace), tzOffsetHours = 9.0, localeTag = "ja-JP"
        )
        assertTrue(res is SwitchResult.Failed)
        assertEquals(0, fetchCalls)
        assertEquals("NL", store.activeCountryCode())
    }

    @Test
    fun revokeClearsActiveCountryAndUnbindsFakeGps() {
        val store = SubscriptionUiStore(InMemoryKv())
        store.setActiveCountryCode("NL")
        val port = FakeProviderPort()
        val binder = FakeGpsBinder(MockLocationOverlay(port))
        binder.bindForCountry("DE", FakeGpsConfig(mode = ConsistencyMode.WARN), listOf(dePlace), 1.0, "de-DE")
        assertTrue(port.active.isNotEmpty())
        assertTrue(SubscriptionSwitchController(client { "{\"revoked\":true}" }, store, binder).revoke("NL"))
        assertNull(store.activeCountryCode())
        assertTrue(port.active.isEmpty())
        assertNull(binder.activeStatus())
    }

    @Test
    fun fakeGpsEnabledDefaultsFalseAndPersists() {
        val kv = InMemoryKv()
        val store = SubscriptionUiStore(kv)
        assertFalse(store.isFakeGpsEnabled())
        store.setFakeGpsEnabled(true)
        assertTrue(SubscriptionUiStore(kv).isFakeGpsEnabled())
        store.setFakeGpsEnabled(false)
        assertFalse(SubscriptionUiStore(kv).isFakeGpsEnabled())
    }

    @Test
    fun switchUnbindsGeoOnCaptchaNotNeededAndException() {
        val store = SubscriptionUiStore(InMemoryKv())
        val port = FakeProviderPort()
        val binder = FakeGpsBinder(MockLocationOverlay(port))
        val capClient = client { "{\"http_status\":402,\"captcha_id\":\"c1\",\"captcha_image\":\"<svg/>\"}" }
        val r1 = SubscriptionSwitchController(capClient, store, binder).switchCountry(
            "DE", geoEnabled = true, geoConfig = FakeGpsConfig(mode = ConsistencyMode.WARN), geoPlaces = listOf(dePlace),
        )
        assertTrue(r1 is SwitchResult.CaptchaRequired)
        assertNull(binder.activeStatus())
        assertTrue(port.active.isEmpty())

        val noCfgClient = client { "{\"config_not_needed\":true}" }
        val r2 = SubscriptionSwitchController(noCfgClient, store, binder).switchCountry(
            "DE", geoEnabled = true, geoConfig = FakeGpsConfig(mode = ConsistencyMode.WARN), geoPlaces = listOf(dePlace),
        )
        assertTrue(r2 is SwitchResult.Failed)
        assertNull(binder.activeStatus())

        val throwClient = client { throw IllegalStateException("net_drop") }
        val r3 = runCatching {
            SubscriptionSwitchController(throwClient, store, binder).switchCountry(
                "DE", geoEnabled = true, geoConfig = FakeGpsConfig(mode = ConsistencyMode.WARN), geoPlaces = listOf(dePlace),
            )
        }.getOrNull()
        assertTrue(r3 == null || r3 is SwitchResult.Failed)
        assertNull(binder.activeStatus())
        assertTrue(port.active.isEmpty())
    }

    @Test
    fun clearSubscriptionStateRemovesStaleSubscriptionButPreservesMyProfileActive() {
        val kv = InMemoryKv()
        val store = SubscriptionUiStore(kv)
        store.saveServices(listOf(SubscriptionCountry("NL", "Netherlands", listOf("awg"))))
        store.saveAccountInfo(SubscriptionAccountInfo(3, 7, "2027-01-01T00:00:00Z"))
        store.setSubscriptionVpnKey("vpn://sub")
        store.setSubscriptionEndDate("2027-01-01")
        store.setSubscriptionExpiredByServer(true)
        store.setUserCountryCode("RU")
        store.setActiveCountryCode("NL")
        store.setActiveProtocol("awg")
        store.saveMyProfiles(listOf(ServerItem("sh-1", "My VPS", "awg", null, listOf("awg"), true)))

        store.clearSubscriptionState(setOf("sh-1"))
        assertTrue(store.loadServices().isEmpty())
        assertNull(store.loadAccountInfo())
        assertNull(store.subscriptionVpnKey())
        assertEquals("", store.subscriptionEndDate())
        assertFalse(store.subscriptionExpiredByServer())
        assertEquals("", store.userCountryCode())
        assertNull(store.activeCountryCode())
        assertNull(store.activeProtocol())
        assertEquals(1, store.loadMyProfiles().size)

        store.saveServices(listOf(SubscriptionCountry("DE", "Germany", listOf("awg"))))
        store.setActiveCountryCode("sh-1")
        store.setActiveProtocol("awg")
        store.clearSubscriptionState(setOf("sh-1"))
        assertTrue(store.loadServices().isEmpty())
        assertEquals("sh-1", store.activeCountryCode())
        assertEquals("awg", store.activeProtocol())
    }

    @Test
    fun subscriptionMetadataPersistsAcrossStoreInstances() {
        val kv = InMemoryKv()
        val store = SubscriptionUiStore(kv)
        val firstUuid = store.installationUuid()
        assertTrue(firstUuid.isNotBlank())
        assertEquals(firstUuid, store.installationUuid())
        assertEquals(firstUuid, SubscriptionUiStore(kv).installationUuid())

        assertEquals("amnezia-premium", store.serviceType())
        store.setServiceType("amnezia-awg")
        assertEquals("amnezia-awg", SubscriptionUiStore(kv).serviceType())
        store.setServiceType("  ")
        assertEquals("amnezia-premium", SubscriptionUiStore(kv).serviceType())

        assertEquals("", store.userCountryCode())
        store.setUserCountryCode("DE")
        assertEquals("DE", SubscriptionUiStore(kv).userCountryCode())

        assertNull(store.subscriptionVpnKey())
        store.setSubscriptionVpnKey("vpn://abc123")
        assertEquals("vpn://abc123", SubscriptionUiStore(kv).subscriptionVpnKey())
        store.setSubscriptionVpnKey(null)
        assertNull(SubscriptionUiStore(kv).subscriptionVpnKey())

        assertEquals("", store.subscriptionEndDate())
        assertFalse(store.subscriptionExpiredByServer())
        store.setSubscriptionEndDate("2027-06-01T00:00:00Z")
        store.setSubscriptionExpiredByServer(true)
        assertEquals("2027-06-01T00:00:00Z", SubscriptionUiStore(kv).subscriptionEndDate())
        assertTrue(SubscriptionUiStore(kv).subscriptionExpiredByServer())

        val account = SubscriptionAccountInfo(
            activeDevices = 2,
            maxDevices = 5,
            publicKeyExpiresAt = "2027-01-01T00:00:00Z",
            subscriptionEndDate = "2027-02-01T00:00:00Z",
            subscriptionExpiredByServer = true,
            isInAppPurchase = true,
        )
        store.saveAccountInfo(account)
        assertEquals(account, SubscriptionUiStore(kv).loadAccountInfo())
    }

    @Test
    fun migratesLegacyPlaintextSubscriptionVpnKeyToEncryptedPortAndErasesPrefs() {
        val kv = InMemoryKv()
        kv.putString("subscription_vpn_key", "vpn://legacy-plain")
        var encrypted: String? = null
        val store = SubscriptionUiStore(
            kv,
            secureVpnKeyRead = { encrypted },
            secureVpnKeyWrite = { encrypted = it },
        )
        assertEquals("vpn://legacy-plain", store.subscriptionVpnKey())
        assertEquals("vpn://legacy-plain", encrypted)
        assertNull(kv.getString("subscription_vpn_key"))

        store.setSubscriptionVpnKey("vpn://new-secret")
        assertEquals("vpn://new-secret", encrypted)
        assertNull(kv.getString("subscription_vpn_key"))

        store.clearSubscriptionState()
        assertNull(encrypted)
        assertNull(kv.getString("subscription_vpn_key"))
    }

    @Test
    fun retainsLegacyPlaintextSubscriptionVpnKeyWhenSecureWriteFails() {
        val kv = InMemoryKv()
        kv.putString("subscription_vpn_key", "vpn://legacy-keep")
        val store = SubscriptionUiStore(
            kv,
            secureVpnKeyRead = { null },
            secureVpnKeyWrite = { error("keystore_unavailable") },
        )
        assertNull(store.subscriptionVpnKey())
        assertEquals("vpn://legacy-keep", kv.getString("subscription_vpn_key"))
    }
}
