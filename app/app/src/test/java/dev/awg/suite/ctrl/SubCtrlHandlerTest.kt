package dev.awg.suite.ctrl

import dev.awg.suite.gateway.subscription.*
import dev.awg.suite.geo.*
import java.io.File
import org.junit.Assert.*
import org.junit.Test

class SubCtrlHandlerTest {
    private class InMemoryKv : UiKeyValuePort {
        private val map = linkedMapOf<String, String>()
        override fun getString(key: String): String? = map[key]
        override fun putString(key: String, value: String?) {
            if (value == null) map.remove(key) else map[key] = value
        }
    }

    private class FakeProviderPort : MockProviderPort {
        val active = linkedSetOf<String>()
        override fun registerAll(): Boolean { active.addAll(MockLocationOverlay.PROVIDERS); return true }
        override fun push(provider: String, sample: MockLocationSample): Boolean = true
        override fun unregisterAll() { active.clear() }
    }

    private fun loadPlaces(): List<GeoPlace> {
        val asset = listOf(
            File("src/main/assets/geo-places.json"),
            File("app/src/main/assets/geo-places.json"),
            File("app/app/src/main/assets/geo-places.json"),
        ).firstOrNull { it.isFile } ?: error("Bundled geo-places.json not found")
        return GeoPlaces.parseJson(asset.readText())
    }

    private fun createState(
        kv: InMemoryKv,
        port: FakeProviderPort,
        debuggable: Boolean = true,
        postedEndpoints: MutableList<Pair<String, String>> = mutableListOf(),
    ): SubCtrlState {
        return SubCtrlState(
            store = SubscriptionUiStore(kv),
            geoBinder = FakeGpsBinder(MockLocationOverlay(port)),
            geoPlaces = loadPlaces(),
            baseGeoConfig = FakeGpsConfig(),
            debuggable = debuggable,
            clientOpener = { useStub ->
                if (!useStub) null
                else SubscriptionClient(
                    post = { ep, payload, opts ->
                        postedEndpoints += ep to payload
                        SubCtrlHandler.offlineStubPost(ep, payload, opts)
                    },
                    keyFactory = { X25519KeyPair("stub-private-key".encodeToByteArray(), "stubPubKey") },
                    auth = SubscriptionAuth(apiKey = "secret-api-value-001", userCountryCode = "DE", serviceType = "amnezia-premium"),
                    decodeVpnUri = { uri ->
                        if (uri == "vpn://v2test") {
                            "{\"config_version\":2,\"name\":\"Test\",\"description\":\"Sub\",\"api_config\":{\"service_type\":\"amnezia-premium\",\"service_protocol\":\"wg\",\"user_country_code\":\"DE\"},\"auth_data\":{\"api_key\":\"secret-api-value-001\"}}"
                        } else null
                    },
                    buildPremiumV2VpnKey = { n, d, st, sp, cc, ak -> "vpn://built:$n:$d:$st:$sp:$cc:$ak" },
                )
            },
        )
    }

    private fun assertSingleLine(line: String) {
        assertFalse("Unexpected LF in: $line", line.contains('\n'))
        assertFalse("Unexpected CR in: $line", line.contains('\r'))
        assertTrue(line.startsWith("{") && line.endsWith("}"))
    }

    @Test
    fun subRefreshRequiresGatewayUnlessOfflineStubEnabledInDebug() {
        val state = createState(InMemoryKv(), FakeProviderPort(), debuggable = true)
        val unconfigured = SubCtrlHandler.handle("sub-refresh", SubCtrlParams(offlineStub = false), state)
        assertSingleLine(unconfigured)
        assertTrue(unconfigured, unconfigured.contains("\"ok\":false"))
        assertTrue(unconfigured, unconfigured.contains("\"cmd\":\"sub-refresh\""))
        assertTrue(unconfigured, unconfigured.contains("\"error\":\"gateway_not_configured\""))

        val nonDebug = createState(InMemoryKv(), FakeProviderPort(), debuggable = false)
        val blocked = SubCtrlHandler.handle("sub-refresh", SubCtrlParams(offlineStub = true), nonDebug)
        assertSingleLine(blocked)
        assertTrue(blocked, blocked.contains("\"ok\":false"))

        val res = SubCtrlHandler.handle("sub-refresh", SubCtrlParams(offlineStub = true), state)
        assertSingleLine(res)
        assertTrue(res, res.contains("\"ok\":true"))
        assertTrue(res, res.contains("\"cmd\":\"sub-refresh\""))
        assertTrue(res, res.contains("\"countries\":52"))
        assertTrue(res, res.contains("\"active_devices\":3"))
        assertTrue(res, res.contains("\"max_devices\":7"))
    }

    @Test
    fun subSwitchEnforceConsistencyStatusAndRevokeLifecycle() {
        val port = FakeProviderPort()
        val state = createState(InMemoryKv(), port)

        val nl = SubCtrlHandler.handle(
            "sub-switch",
            SubCtrlParams(country = "NL", geoEnable = true, mode = ConsistencyMode.WARN, offlineStub = true),
            state,
        )
        assertSingleLine(nl)
        assertTrue(nl, nl.contains("\"ok\":true") && nl.contains("\"cmd\":\"sub-switch\""))
        assertTrue(nl, nl.contains("\"country\":\"NL\"") && nl.contains("\"geo_place_id\":\"nl-ams\""))
        assertTrue(nl, nl.contains("\"geo_applied\":true"))
        assertEquals(setOf("gps", "network", "fused"), port.active)

        val deBlocked = SubCtrlHandler.handle(
            "sub-switch",
            SubCtrlParams(
                country = "DE", geoEnable = true, mode = ConsistencyMode.ENFORCE,
                tzOffsetHours = 9.0, localeTag = "ja-JP", offlineStub = true,
            ),
            state,
        )
        assertSingleLine(deBlocked)
        assertTrue(deBlocked, deBlocked.contains("\"ok\":false"))
        assertTrue(deBlocked, deBlocked.contains("\"consistency_ok\":false"))
        assertTrue(deBlocked, deBlocked.contains("\"geo_applied\":false"))
        assertEquals("NL", state.store.activeCountryCode())

        val deOk = SubCtrlHandler.handle(
            "sub-switch",
            SubCtrlParams(
                country = "DE", geoEnable = true, mode = ConsistencyMode.ENFORCE,
                tzOffsetHours = 1.0, localeTag = "de-DE", offlineStub = true,
            ),
            state,
        )
        assertSingleLine(deOk)
        assertTrue(deOk, deOk.contains("\"ok\":true") && deOk.contains("\"country\":\"DE\""))
        assertTrue(deOk, deOk.contains("\"geo_place_id\":\"de-fra\"") && deOk.contains("\"consistency_ok\":true"))

        val status = SubCtrlHandler.handle("sub-status", SubCtrlParams(), state)
        assertSingleLine(status)
        assertTrue(status, status.contains("\"ok\":true") && status.contains("\"cmd\":\"sub-status\""))
        assertTrue(status, status.contains("\"country\":\"DE\"") && status.contains("\"geo_place_id\":\"de-fra\""))
        assertTrue(status, status.contains("\"geo_active\":true") && status.contains("\"consistency_ok\":true"))
        assertFalse(status.contains("private_key"))
        assertFalse(status.contains("api_key"))

        val revoke = SubCtrlHandler.handle("sub-revoke", SubCtrlParams(offlineStub = true), state)
        assertSingleLine(revoke)
        assertTrue(revoke, revoke.contains("\"ok\":true") && revoke.contains("\"cmd\":\"sub-revoke\""))
        assertTrue(revoke, revoke.contains("\"revoked\":true") && revoke.contains("\"geo_active\":false"))
        assertTrue(port.active.isEmpty())
        assertNull(state.store.activeCountryCode())
    }

    @Test
    fun subImportExportNativeConfigAndRevokeDeviceDispatchWithoutLeakingSecrets() {
        val posted = mutableListOf<Pair<String, String>>()
        val state = createState(InMemoryKv(), FakeProviderPort(), debuggable = true, postedEndpoints = posted)

        val imported = SubCtrlHandler.handle(
            "sub-import-key",
            SubCtrlParams(key = "vpn://v2test", offlineStub = true),
            state,
        )
        assertSingleLine(imported)
        assertTrue(imported, imported.contains("\"ok\":true") && imported.contains("\"cmd\":\"sub-import-key\""))
        assertTrue(imported, imported.contains("\"service_type\":\"amnezia-premium\""))
        assertTrue(imported, imported.contains("\"user_country_code\":\"DE\""))
        assertTrue(imported, imported.contains("\"vpn_key_saved\":true"))
        assertFalse(imported, imported.contains("api_key"))
        assertFalse(imported, imported.contains("secret-api-value-001"))
        assertFalse(imported, imported.contains("vpn://v2test"))
        assertEquals("amnezia-premium", state.store.serviceType())
        assertEquals("DE", state.store.userCountryCode())
        assertEquals("vpn://v2test", state.store.subscriptionVpnKey())

        val exported = SubCtrlHandler.handle(
            "sub-export-key",
            SubCtrlParams(key = "secret-api-value-001", protocol = "wg", offlineStub = true),
            state,
        )
        assertSingleLine(exported)
        assertTrue(exported, exported.contains("\"ok\":true") && exported.contains("\"cmd\":\"sub-export-key\""))
        assertTrue(exported, exported.contains("\"exported\":true"))
        assertFalse(exported, exported.contains("api_key"))
        assertFalse(exported, exported.contains("secret-api-value-001"))
        assertFalse(exported, exported.contains("vpn://built"))

        val nativeCfg = SubCtrlHandler.handle(
            "sub-native-config",
            SubCtrlParams(country = "NL", protocol = "awg", offlineStub = true),
            state,
        )
        assertSingleLine(nativeCfg)
        assertTrue(nativeCfg, nativeCfg.contains("\"ok\":true") && nativeCfg.contains("\"cmd\":\"sub-native-config\""))
        assertTrue(nativeCfg, nativeCfg.contains("\"country\":\"NL\""))
        assertFalse(nativeCfg, nativeCfg.contains("private_key"))
        assertFalse(nativeCfg, nativeCfg.contains("PrivateKey"))
        assertFalse(nativeCfg, nativeCfg.contains("stub-private-key"))
        assertTrue(posted.any { it.first == "v1/native_config" })

        val revokeDev = SubCtrlHandler.handle(
            "sub-revoke-device",
            SubCtrlParams(uuid = "ext-device-uuid-99", country = "NL", offlineStub = true),
            state,
        )
        assertSingleLine(revokeDev)
        assertTrue(revokeDev, revokeDev.contains("\"ok\":true") && revokeDev.contains("\"cmd\":\"sub-revoke-device\""))
        assertTrue(revokeDev, revokeDev.contains("\"revoked\":true"))
        assertTrue(posted.any { it.first == "v1/revoke_config" && it.second.contains("ext-device-uuid-99") })

        val missingUuid = SubCtrlHandler.handle(
            "sub-revoke-device",
            SubCtrlParams(uuid = "", country = "NL", offlineStub = true),
            state,
        )
        assertSingleLine(missingUuid)
        assertTrue(missingUuid, missingUuid.contains("\"ok\":false"))

        assertTrue(SubCtrlHandler.isValidCountryCode("NL-ALLOWLIST"))
        assertTrue(SubCtrlHandler.isValidCountryCode("DE-1"))
        assertFalse(SubCtrlHandler.isValidCountryCode("A"))
        assertFalse(SubCtrlHandler.isValidCountryCode("../etc"))
        val stubInfo = SubCtrlHandler.offlineStubPost("v1/account_info", "{}", "{}")
        assertTrue(stubInfo, stubInfo.contains("available_countries") && stubInfo.contains("issued_configs"))
    }
}
