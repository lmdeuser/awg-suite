package dev.awg.suite.ctrl

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.ResultReceiver
import dev.awg.suite.AwgVpnService
import dev.awg.suite.gateway.GatewayConfigStore
import dev.awg.suite.gateway.subscription.*
import dev.awg.suite.geo.*
import java.io.File
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

data class SubCtrlParams(
    val country: String = "",
    val protocol: String = "awg",
    val geoEnable: Boolean = false,
    val mode: ConsistencyMode? = null,
    val tzOffsetHours: Double? = null,
    val localeTag: String? = null,
    val op: String = "",
    val offlineStub: Boolean = false,
    val captchaId: String = "",
    val captchaAnswer: String = "",
    val key: String = "",
    val uuid: String = "",
    val name: String = "",
    val description: String = "",
    val placeId: String = "",
    val coords: String = "",
    val routeFile: String = "",
    val speedMps: Double = 5.0,
    val loopRoute: Boolean = false,
)

data class GatewayOpOutcome(
    val ok: Boolean,
    val json: String,
    val captchaChallenge: CaptchaChallenge? = null,
    val errorReason: String = "",
)

class SubCtrlState(
    val store: SubscriptionUiStore,
    val geoBinder: FakeGpsBinder,
    val geoPlaces: List<GeoPlace>,
    val baseGeoConfig: FakeGpsConfig = FakeGpsConfig(),
    val debuggable: Boolean = false,
    val clientOpener: ((offlineStub: Boolean) -> SubscriptionClient?)? = null,
    val applyTunnelConfig: (country: String, rawConfig: String) -> Boolean = { _, _ -> true },
)

object SubCtrlHandler {
    @Volatile private var appState: SubCtrlState? = null
    @Volatile private var stubAppState: SubCtrlState? = null
    private val COUNTRY_CODE_RE = Regex("^[A-Z0-9][A-Z0-9_-]{1,31}$")

    fun isValidCountryCode(raw: String): Boolean = COUNTRY_CODE_RE.matches(raw.trim().uppercase(Locale.ROOT))

    private val stubCountries = listOf(
        "NL" to "Netherlands", "DE" to "Germany", "FI" to "Finland", "SE" to "Sweden",
        "PL" to "Poland", "FR" to "France", "CH" to "Switzerland", "US" to "United States",
        "GB" to "United Kingdom", "CA" to "Canada", "JP" to "Japan", "SG" to "Singapore",
        "AU" to "Australia", "AT" to "Austria", "BE" to "Belgium", "BG" to "Bulgaria",
        "BR" to "Brazil", "CZ" to "Czechia", "DK" to "Denmark", "EE" to "Estonia",
        "ES" to "Spain", "GR" to "Greece", "HK" to "Hong Kong", "HR" to "Croatia",
        "HU" to "Hungary", "IE" to "Ireland", "IL" to "Israel", "IN" to "India",
        "IS" to "Iceland", "IT" to "Italy", "KR" to "South Korea", "LT" to "Lithuania",
        "LU" to "Luxembourg", "LV" to "Latvia", "MD" to "Moldova", "MX" to "Mexico",
        "MY" to "Malaysia", "NO" to "Norway", "NZ" to "New Zealand", "PT" to "Portugal",
        "RO" to "Romania", "RS" to "Serbia", "RU" to "Russia", "SK" to "Slovakia",
        "TH" to "Thailand", "TR" to "Turkey", "TW" to "Taiwan", "UA" to "Ukraine",
        "AE" to "United Arab Emirates", "AR" to "Argentina", "CL" to "Chile", "CO" to "Colombia",
    )

    fun offlineStubPost(endpoint: String, @Suppress("UNUSED_PARAMETER") payload: String, @Suppress("UNUSED_PARAMETER") options: String): String {
        val body = when (endpoint) {
            "v1/services" -> {
                val items = stubCountries.joinToString(",") { (code, name) ->
                    "{\"server_country_code\":\"$code\",\"server_country_name\":\"$name\",\"available_protocols\":[\"awg\",\"wg\"]}"
                }
                "{\"available_countries\":[$items]}"
            }
            "v1/account_info" -> {
                val items = stubCountries.joinToString(",") { (code, name) ->
                    "{\"server_country_code\":\"$code\",\"server_country_name\":\"$name\",\"server_country_code_l10n\":\"$code\",\"available_protocols\":[\"awg\",\"wg\"]}"
                }
                "{\"active_device_count\":3,\"max_device_count\":7,\"public_key\":{\"expires_at\":\"2027-01-01T00:00:00Z\"},\"available_countries\":[$items],\"issued_configs\":[]}"
            }
            "v1/config", "v1/native_config" -> {
                val tpl = "[Interface]\nPrivateKey = \${WIREGUARD_CLIENT_PRIVATE_KEY}\nDNS = \${PRIMARY_DNS}, \${SECONDARY_DNS}\n" +
                    "[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = 198.51.100.1:51820\nAllowedIPs = 0.0.0.0/0\n"
                jsonObj("dns1" to "1.1.1.1", "dns2" to "9.9.9.9", "config" to tpl, "public_key" to rawJson("{\"expires_at\":\"2027-01-01T00:00:00Z\"}"))
            }
            "v1/revoke_config" -> "{\"revoked\":true}"
            else -> "{\"http_status\":404,\"error\":\"unknown_endpoint\"}"
        }
        return jsonObj("code" to 0, "body" to body)
    }

    fun paramsFromIntent(intent: Intent): SubCtrlParams {
        val mode = when (intent.getStringExtra("mode")?.trim()?.lowercase(Locale.ROOT)) {
            "enforce" -> ConsistencyMode.ENFORCE
            "warn" -> ConsistencyMode.WARN
            "off" -> ConsistencyMode.OFF
            else -> null
        }
        return SubCtrlParams(
            country = intent.getStringExtra("country").orEmpty(),
            protocol = intent.getStringExtra("protocol")?.takeIf { it.isNotBlank() } ?: "awg",
            geoEnable = boolExtra(intent, "geo_enable", boolExtra(intent, "geo", false)),
            mode = mode,
            tzOffsetHours = doubleExtra(intent, "tz_offset_hours") ?: doubleExtra(intent, "tz_offset"),
            localeTag = intent.getStringExtra("locale_tag") ?: intent.getStringExtra("locale"),
            op = intent.getStringExtra("op").orEmpty(),
            offlineStub = boolExtra(intent, "offline_stub", false),
            captchaId = intent.getStringExtra("captcha_id").orEmpty(),
            captchaAnswer = intent.getStringExtra("captcha_answer").orEmpty(),
            key = intent.getStringExtra("key").orEmpty(),
            uuid = intent.getStringExtra("uuid").orEmpty(),
            name = intent.getStringExtra("name").orEmpty(),
            description = intent.getStringExtra("description").orEmpty(),
            placeId = intent.getStringExtra("place_id").orEmpty(),
            coords = intent.getStringExtra("coords").orEmpty(),
            routeFile = intent.getStringExtra("route_file").orEmpty(),
            speedMps = doubleExtra(intent, "speed_mps") ?: 5.0,
            loopRoute = boolExtra(intent, "loop", false),
        )
    }

    fun handle(context: Context, cmd: String, params: SubCtrlParams = SubCtrlParams()): String {
        val appCtx = context.applicationContext ?: context
        val debuggable = isDebuggable(appCtx)
        if (params.offlineStub && debuggable) {
            val stubBase = getOrInitStubState(appCtx)
            val diskCfg = loadGeoConfig(appCtx, stubBase.baseGeoConfig)
            val stubState = SubCtrlState(stubBase.store, stubBase.geoBinder, stubBase.geoPlaces, diskCfg, true, stubBase.clientOpener, stubBase.applyTunnelConfig)
            if (cmd == "sub-status") return handle(cmd, params, stubState)
            if (cmd == "geo") return handleGeo(params, stubState, effectiveGeoCfg(params, stubState), appCtx.filesDir)
            return stubClient().use { c -> runWithClient(cmd, params, stubState, effectiveGeoCfg(params, stubState), c) }
        }
        val base = getOrInitAppState(appCtx, debuggable)
        val diskCfg = loadGeoConfig(appCtx, base.baseGeoConfig)
        val state = SubCtrlState(base.store, base.geoBinder, base.geoPlaces, diskCfg, debuggable, base.clientOpener, base.applyTunnelConfig)
        if (cmd == "sub-status") return handle(cmd, params, state)
        if (cmd == "geo") return handleGeo(params, state, effectiveGeoCfg(params, state), appCtx.filesDir)
        if (params.offlineStub) return notConfiguredJson(cmd, params, effectiveGeoCfg(params, state))
        return delegateToVpnService(appCtx, cmd, params)
    }

    private fun delegateToVpnService(appCtx: Context, cmd: String, params: SubCtrlParams): String {
        val latch = CountDownLatch(1)
        var outJson: String? = null
        val rr = object : ResultReceiver(Handler(Looper.getMainLooper())) {
            override fun onReceiveResult(resultCode: Int, resultData: Bundle?) {
                outJson = resultData?.getString("json")
                latch.countDown()
            }
        }
        val svcIntent = Intent(appCtx, AwgVpnService::class.java).apply {
            action = "dev.awg.suite.ACTION_SUB_OP"
            putExtra(AwgVpnService.EXTRA_RESULT_RECEIVER, rr)
            putExtra("sub_cmd", cmd)
            putExtra("country", params.country)
            putExtra("protocol", params.protocol)
            putExtra("geo_enable", params.geoEnable)
            params.mode?.let { putExtra("mode", it.name.lowercase(Locale.ROOT)) }
            params.tzOffsetHours?.let { putExtra("tz_offset", it) }
            params.localeTag?.let { putExtra("locale", it) }
            if (params.captchaId.isNotBlank()) putExtra("captcha_id", params.captchaId)
            if (params.captchaAnswer.isNotBlank()) putExtra("captcha_answer", params.captchaAnswer)
            if (params.key.isNotBlank()) putExtra("key", params.key)
            if (params.uuid.isNotBlank()) putExtra("uuid", params.uuid)
            if (params.name.isNotBlank()) putExtra("name", params.name)
            if (params.description.isNotBlank()) putExtra("description", params.description)
        }
        return try {
            appCtx.startForegroundService(svcIntent)
            if (!latch.await(15L, TimeUnit.SECONDS)) {
                jsonObj("ok" to false, "cmd" to cmd, "error" to "service_timeout")
            } else {
                outJson ?: jsonObj("ok" to false, "cmd" to cmd, "error" to "empty_service_result")
            }
        } catch (t: RuntimeException) {
            jsonObj("ok" to false, "cmd" to cmd, "error" to t.javaClass.simpleName)
        }
    }

    fun executeGatewayOp(
        context: Context,
        cmd: String,
        params: SubCtrlParams,
        client: SubscriptionClient,
        applyTunnelConfig: (String, String) -> Boolean,
    ): GatewayOpOutcome {
        val appCtx = context.applicationContext ?: context
        val store = sharedUiStore(appCtx)
        val geoBinder = sharedGeoBinder(appCtx)
        val geoPlaces = loadGeoPlaces(appCtx)
        val baseCfg = loadGeoConfig(appCtx, FakeGpsConfig())
        val geoCfg = if (params.mode != null) baseCfg.copy(mode = params.mode) else baseCfg
        return try {
            runWithClientOutcome(cmd, params, store, geoBinder, geoPlaces, geoCfg, client, applyTunnelConfig)
        } catch (t: RuntimeException) {
            GatewayOpOutcome(
                ok = false,
                json = jsonObj("ok" to false, "cmd" to cmd, "error" to t.javaClass.simpleName),
                errorReason = t.message ?: t.javaClass.simpleName,
            )
        }
    }

    fun handle(cmd: String, params: SubCtrlParams = SubCtrlParams(), state: SubCtrlState): String {
        val geoCfg = effectiveGeoCfg(params, state)
        if (cmd == "sub-status") return handleStatus(state, geoCfg)
        if (cmd == "geo") return handleGeo(params, state, geoCfg)
        val useStub = params.offlineStub && state.debuggable
        val client = if (state.clientOpener != null) state.clientOpener.invoke(useStub) else if (useStub) stubClient() else null
        if (client == null) return notConfiguredJson(cmd, params, geoCfg)
        return try {
            client.use { c -> runWithClient(cmd, params, state, geoCfg, c) }
        } catch (t: RuntimeException) {
            jsonObj("ok" to false, "cmd" to cmd, "error" to t.javaClass.simpleName)
        }
    }

    private fun runWithClient(cmd: String, params: SubCtrlParams, state: SubCtrlState, geoCfg: FakeGpsConfig, client: SubscriptionClient): String =
        runWithClientOutcome(cmd, params, state.store, state.geoBinder, state.geoPlaces, geoCfg, client, state.applyTunnelConfig).json

    private fun runWithClientOutcome(
        cmd: String,
        params: SubCtrlParams,
        store: SubscriptionUiStore,
        geoBinder: FakeGpsBinder,
        geoPlaces: List<GeoPlace>,
        geoCfg: FakeGpsConfig,
        client: SubscriptionClient,
        applyTunnelConfig: (String, String) -> Boolean,
    ): GatewayOpOutcome {
        val ctrl = SubscriptionSwitchController(client, store, geoBinder, applyTunnelConfig)
        return when (cmd) {
            "sub-refresh" -> {
                val (services, info) = ctrl.refresh { code ->
                    GeoPlaces.findByCountry(geoPlaces, code)?.label?.substringBefore(',') ?: ""
                }
                GatewayOpOutcome(
                    ok = true,
                    json = jsonObj("ok" to true, "cmd" to "sub-refresh", "countries" to services.size, "active_devices" to info.activeDevices, "max_devices" to info.maxDevices, "key_expires_at" to info.publicKeyExpiresAt),
                )
            }
            "sub-switch" -> {
                val code = params.country.trim().uppercase(Locale.ROOT)
                if (!isValidCountryCode(code)) {
                    return GatewayOpOutcome(
                        ok = false,
                        json = jsonObj("ok" to false, "cmd" to "sub-switch", "country" to code, "geo_place_id" to "", "geo_applied" to false, "consistency_mode" to geoCfg.mode.name.lowercase(Locale.ROOT), "consistency_ok" to false, "reason" to "invalid_country_code"),
                        errorReason = "invalid_country_code",
                    )
                }
                val captcha = if (params.captchaId.isNotBlank() && params.captchaAnswer.isNotBlank()) CaptchaSolution(params.captchaId, params.captchaAnswer) else null
                when (val res = ctrl.switchCountry(code, params.protocol.ifBlank { "awg" }, captcha = captcha, geoEnabled = params.geoEnable, geoConfig = geoCfg, geoPlaces = geoPlaces, tzOffsetHours = params.tzOffsetHours, localeTag = params.localeTag)) {
                    is SwitchResult.Switched -> GatewayOpOutcome(
                        ok = true,
                        json = jsonObj("ok" to true, "cmd" to "sub-switch", "country" to res.countryCode, "geo_place_id" to res.geoResult?.place?.id.orEmpty(), "geo_applied" to (res.geoResult?.applied == true), "consistency_mode" to (res.geoResult?.report?.mode ?: geoCfg.mode).name.lowercase(Locale.ROOT), "consistency_ok" to (res.geoResult?.report?.ok ?: true), "reason" to (res.geoResult?.reason ?: "ok")),
                    )
                    is SwitchResult.CaptchaRequired -> GatewayOpOutcome(
                        ok = false,
                        json = jsonObj("ok" to false, "cmd" to "sub-switch", "country" to code, "geo_place_id" to "", "geo_applied" to false, "consistency_mode" to geoCfg.mode.name.lowercase(Locale.ROOT), "consistency_ok" to true, "reason" to "captcha_required", "captcha_id" to res.challenge.id),
                        captchaChallenge = res.challenge,
                        errorReason = "captcha_required",
                    )
                    is SwitchResult.Failed -> GatewayOpOutcome(
                        ok = false,
                        json = jsonObj("ok" to false, "cmd" to "sub-switch", "country" to code, "geo_place_id" to res.geoResult?.place?.id.orEmpty(), "geo_applied" to (res.geoResult?.applied == true), "consistency_mode" to (res.geoResult?.report?.mode ?: geoCfg.mode).name.lowercase(Locale.ROOT), "consistency_ok" to (res.geoResult?.report?.ok ?: false), "reason" to res.reason),
                        errorReason = res.reason,
                    )
                }
            }
            "sub-revoke" -> {
                val target = params.country.trim().uppercase(Locale.ROOT).ifEmpty { store.activeCountryCode().orEmpty() }
                val revoked = if (target.isEmpty()) { geoBinder.unbind(); store.setActiveCountryCode(null); false } else ctrl.revoke(target)
                if (revoked) store.setActiveProtocol(null)
                val ok = revoked || target.isEmpty()
                val reason = if (revoked) "ok" else "no_active_country"
                GatewayOpOutcome(
                    ok = ok,
                    json = jsonObj("ok" to ok, "cmd" to "sub-revoke", "country" to target, "revoked" to revoked, "geo_active" to (geoBinder.activeStatus()?.applied == true), "reason" to reason),
                    errorReason = if (ok) "" else reason,
                )
            }
            "sub-import-key" -> {
                if (params.key.isBlank()) {
                    GatewayOpOutcome(false, errorJson(cmd, "missing_key"), errorReason = "missing_key")
                } else {
                    val info = ctrl.importKey(params.key)
                    GatewayOpOutcome(
                        ok = true,
                        json = jsonObj(
                            "ok" to true,
                            "cmd" to "sub-import-key",
                            "service_type" to info.serviceType,
                            "service_protocol" to info.serviceProtocol,
                            "user_country_code" to info.userCountryCode,
                            "vpn_key_saved" to info.vpnKey.isNotEmpty(),
                        ),
                    )
                }
            }
            "sub-export-key" -> {
                val exported = if (params.key.isNotBlank()) {
                    ctrl.exportV2Key(params.key, params.name, params.description, params.protocol)
                } else {
                    client.exportPremiumV2Key(
                        name = params.name,
                        description = params.description,
                        serviceType = store.serviceType(),
                        serviceProtocol = params.protocol.ifBlank { store.activeProtocol() ?: "awg" },
                        userCountryCode = store.userCountryCode(),
                    )
                }
                GatewayOpOutcome(
                    ok = true,
                    json = jsonObj(
                        "ok" to true,
                        "cmd" to "sub-export-key",
                        "exported" to true,
                        "scheme" to "vpn://",
                        "length" to exported.length,
                        "service_type" to store.serviceType(),
                        "user_country_code" to store.userCountryCode(),
                    ),
                )
            }
            "sub-native-config" -> {
                val code = params.country.trim().uppercase(Locale.ROOT)
                if (!isValidCountryCode(code)) {
                    GatewayOpOutcome(
                        ok = false,
                        json = jsonObj("ok" to false, "cmd" to "sub-native-config", "country" to code, "reason" to "invalid_country_code"),
                        errorReason = "invalid_country_code",
                    )
                } else {
                    val proto = params.protocol.ifBlank { "awg" }
                    val nativeConf = ctrl.fetchNativeConfig(code, proto)
                    GatewayOpOutcome(
                        ok = true,
                        json = jsonObj(
                            "ok" to true,
                            "cmd" to "sub-native-config",
                            "country" to code,
                            "protocol" to proto,
                            "config_bytes" to nativeConf.toByteArray(Charsets.UTF_8).size,
                        ),
                    )
                }
            }
            "sub-revoke-device" -> {
                val uuid = params.uuid.trim()
                if (uuid.isEmpty()) {
                    GatewayOpOutcome(false, errorJson(cmd, "missing_uuid"), errorReason = "missing_uuid")
                } else {
                    val code = params.country.trim().uppercase(Locale.ROOT)
                    val revoked = ctrl.revokeExternalDevice(uuid, code)
                    GatewayOpOutcome(
                        ok = revoked,
                        json = jsonObj("ok" to revoked, "cmd" to "sub-revoke-device", "country" to code, "revoked" to revoked),
                        errorReason = if (revoked) "" else "revoke_failed",
                    )
                }
            }
            else -> GatewayOpOutcome(false, jsonObj("ok" to false, "cmd" to cmd, "error" to "unsupported_cmd"), errorReason = "unsupported_cmd")
        }
    }

    private fun handleStatus(state: SubCtrlState, geoCfg: FakeGpsConfig): String {
        val country = state.store.activeCountryCode().orEmpty()
        val info = state.store.loadAccountInfo()
        val expiresAt = info?.publicKeyExpiresAt.orEmpty()
        val expiring = expiresAt.isNotEmpty() && SubscriptionClient().isKeyExpiringSoon(expiresAt)
        val geo = state.geoBinder.activeStatus()
        return jsonObj(
            "ok" to true, "cmd" to "sub-status", "country" to country, "protocol" to state.store.activeProtocol().orEmpty(),
            "active_devices" to (info?.activeDevices ?: 0), "max_devices" to (info?.maxDevices ?: 0),
            "key_expires_at" to expiresAt, "expiring_soon" to expiring, "catalog_count" to state.store.loadServices().size,
            "geo_active" to (geo?.applied == true), "geo_place_id" to geo?.place?.id.orEmpty(), "geo_country" to geo?.place?.country.orEmpty(),
            "consistency_mode" to (geo?.report?.mode ?: geoCfg.mode).name.lowercase(Locale.ROOT),
            "consistency_ok" to (geo?.report?.ok ?: true), "reason" to (geo?.reason ?: if (country.isEmpty()) "idle" else "ok"),
        )
    }

    private fun handleGeo(params: SubCtrlParams, state: SubCtrlState, geoCfg: FakeGpsConfig, filesDir: File? = null): String {
        val op = params.op.trim().lowercase(Locale.ROOT)
        if (op == "stop" || op == "route-stop") {
            state.geoBinder.unbind()
            return jsonObj("ok" to true, "cmd" to "geo", "op" to op, "geo_active" to false, "route_active" to false, "geo_place_id" to "", "geo_country" to "", "consistency_mode" to geoCfg.mode.name.lowercase(Locale.ROOT), "consistency_ok" to true, "reason" to "stopped")
        }
        if (op == "set") {
            val allPlaces = if (filesDir != null) FavoritePlacesStore.load(filesDir) + state.geoPlaces else state.geoPlaces
            val res = when {
                params.coords.isNotBlank() -> {
                    val pair = FavoritePlacesStore.parseCoordinateInput(params.coords)
                    if (pair == null) {
                        return jsonObj("ok" to false, "cmd" to "geo", "op" to "set", "geo_active" to false, "reason" to "invalid_coords")
                    }
                    val cc = params.country.trim().uppercase(Locale.ROOT).ifEmpty { "NL" }
                    val custom = GeoPlace("custom", params.name.ifBlank { "Custom" }, pair.first, pair.second, 15.0, 10.0, cc)
                    state.geoBinder.bindForPlace(custom, geoCfg, params.tzOffsetHours, params.localeTag)
                }
                params.placeId.isNotBlank() -> {
                    val p = GeoPlaces.findById(allPlaces, params.placeId)
                    if (p == null) {
                        return jsonObj("ok" to false, "cmd" to "geo", "op" to "set", "geo_active" to false, "reason" to "place_not_found")
                    }
                    val exitCc = params.country.trim().uppercase(Locale.ROOT).ifEmpty { p.country }
                    state.geoBinder.bindForPlace(p, geoCfg, params.tzOffsetHours, params.localeTag, exitCountry = exitCc)
                }
                params.country.isNotBlank() -> state.geoBinder.bindForCountry(params.country, geoCfg, allPlaces, params.tzOffsetHours, params.localeTag)
                else -> return jsonObj("ok" to false, "cmd" to "geo", "op" to "set", "geo_active" to false, "reason" to "missing_target")
            }
            val sample = state.geoBinder.lastSample()
            return jsonObj(
                "ok" to res.applied, "cmd" to "geo", "op" to "set", "geo_active" to res.applied,
                "geo_place_id" to res.place?.id.orEmpty(), "geo_country" to res.place?.country.orEmpty(),
                "lat" to (sample?.lat?.toString() ?: ""), "lon" to (sample?.lon?.toString() ?: ""),
                "consistency_mode" to res.report.mode.name.lowercase(Locale.ROOT),
                "consistency_ok" to res.report.ok, "reason" to res.reason,
            )
        }
        if (op == "favorite-add" && filesDir != null) {
            val pair = FavoritePlacesStore.parseCoordinateInput(params.coords)
                ?: return jsonObj("ok" to false, "cmd" to "geo", "op" to op, "error" to "invalid_coords")
            val id = params.placeId.trim().ifEmpty { "fav-" + System.currentTimeMillis() }
            val label = params.name.trim().ifEmpty { id }
            val cc = params.country.trim().uppercase(Locale.ROOT).ifEmpty { "NL" }
            val list = runCatching {
                FavoritePlacesStore.upsert(filesDir, GeoPlace(id, label, pair.first, pair.second, 15.0, 10.0, cc))
            }.getOrNull() ?: return jsonObj("ok" to false, "cmd" to "geo", "op" to op, "error" to "save_failed")
            return jsonObj("ok" to true, "cmd" to "geo", "op" to op, "id" to id, "count" to list.size)
        }
        if (op == "favorite-list" && filesDir != null) {
            val list = FavoritePlacesStore.load(filesDir)
            return jsonObj("ok" to true, "cmd" to "geo", "op" to op, "count" to list.size)
        }
        if (op == "favorite-del" && filesDir != null) {
            val list = runCatching { FavoritePlacesStore.delete(filesDir, params.placeId) }.getOrNull()
                ?: return jsonObj("ok" to false, "cmd" to "geo", "op" to op, "error" to "delete_failed")
            return jsonObj("ok" to true, "cmd" to "geo", "op" to op, "count" to list.size)
        }
        if (op == "route-start" && filesDir != null) {
            val rf = params.routeFile.trim()
            if (rf.isEmpty() || '/' in rf || '\\' in rf || rf.contains("..")) {
                return jsonObj("ok" to false, "cmd" to "geo", "op" to op, "error" to "invalid_route_file")
            }
            val file = File(filesDir, rf)
            val canonDir = runCatching { filesDir.canonicalPath }.getOrNull().orEmpty()
            val canonFile = runCatching { file.canonicalPath }.getOrNull().orEmpty()
            if (canonDir.isEmpty() || !canonFile.startsWith(canonDir + File.separator) || !file.isFile) {
                return jsonObj("ok" to false, "cmd" to "geo", "op" to op, "error" to "invalid_route_file")
            }
            val raw = runCatching {
                val maxBytes = 4 * 1024 * 1024
                val baos = java.io.ByteArrayOutputStream()
                val buf = ByteArray(8192)
                file.inputStream().use { inp ->
                    while (baos.size() < maxBytes) {
                        val n = inp.read(buf, 0, minOf(buf.size, maxBytes - baos.size()))
                        if (n <= 0) break
                        baos.write(buf, 0, n)
                    }
                }
                baos.toByteArray().toString(Charsets.UTF_8)
            }.getOrDefault("")
            val pts = GpxKmlRouteParser.parse(raw)
            val ok = pts.isNotEmpty() && state.geoBinder.startRoute(pts, params.speedMps, params.loopRoute, geoCfg)
            return jsonObj("ok" to ok, "cmd" to "geo", "op" to op, "points" to pts.size, "route_active" to state.geoBinder.isRouteActive())
        }
        val geo = state.geoBinder.activeStatus()
        val sample = state.geoBinder.lastSample()
        return jsonObj(
            "ok" to true, "cmd" to "geo", "op" to "status", "geo_active" to (geo?.applied == true || state.geoBinder.isRouteActive()),
            "route_active" to state.geoBinder.isRouteActive(),
            "geo_place_id" to geo?.place?.id.orEmpty(), "geo_country" to geo?.place?.country.orEmpty(),
            "lat" to (sample?.lat?.toString() ?: ""), "lon" to (sample?.lon?.toString() ?: ""),
            "consistency_mode" to (geo?.report?.mode ?: geoCfg.mode).name.lowercase(Locale.ROOT),
            "consistency_ok" to (geo?.report?.ok ?: true), "reason" to (geo?.reason ?: "idle"),
        )
    }

    fun sharedUiStore(context: Context): SubscriptionUiStore {
        val appCtx = context.applicationContext ?: context
        return getOrInitAppState(appCtx, isDebuggable(appCtx)).store
    }

    fun sharedGeoBinder(context: Context): FakeGpsBinder {
        val appCtx = context.applicationContext ?: context
        return getOrInitAppState(appCtx, isDebuggable(appCtx)).geoBinder
    }

    fun loadGeoPlaces(context: Context): List<GeoPlace> {
        val appCtx = context.applicationContext ?: context
        return getOrInitAppState(appCtx, isDebuggable(appCtx)).geoPlaces
    }

    fun resolveGeoPlace(context: Context, code: String): GeoPlace? {
        val appCtx = context.applicationContext ?: context
        val places = loadGeoPlaces(appCtx)
        val hints = runCatching {
            sharedUiStore(appCtx).loadMyProfiles()
                .filter { it.code.equals(code.trim(), ignoreCase = true) }
                .flatMap { listOf(it.countryName, it.cityName) }
        }.getOrDefault(emptyList())
        return GeoPlaces.findForProfile(places, code, hints)
    }

    fun loadGeoConfig(context: Context, base: FakeGpsConfig = FakeGpsConfig()): FakeGpsConfig {
        val appCtx = context.applicationContext ?: context
        val confFile = File(appCtx.filesDir, "fake-gps.conf")
        return if (confFile.isFile) runCatching { FakeGpsConfig.parse(confFile.readText()) }.getOrDefault(base) else base
    }

    fun notConfiguredJson(context: Context, cmd: String, params: SubCtrlParams): String {
        val baseCfg = loadGeoConfig(context, FakeGpsConfig())
        val geoCfg = if (params.mode != null) baseCfg.copy(mode = params.mode) else baseCfg
        return notConfiguredJson(cmd, params, geoCfg)
    }

    fun errorJson(cmd: String, error: String): String = jsonObj("ok" to false, "cmd" to cmd, "error" to error)

    private fun isDebuggable(context: Context): Boolean =
        (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

    @Synchronized
    private fun getOrInitAppState(context: Context, debuggable: Boolean): SubCtrlState {
        appState?.let { return it }
        val places = runCatching { context.assets.open("geo-places.json").bufferedReader().use { GeoPlaces.parseJson(it.readText()) } }.getOrDefault(emptyList())
        val gwStore = GatewayConfigStore.forContext(context)
        val uiStore = SubscriptionUiStore(
            SharedPrefsKeyValuePort(context),
            secureVpnKeyRead = { runCatching { gwStore.getSubscriptionVpnKey() }.getOrNull() },
            secureVpnKeyWrite = { v -> if (v.isNullOrBlank()) gwStore.deleteSubscriptionVpnKey() else gwStore.putSubscriptionVpnKey(v) },
        ).also { runCatching { it.migrateLegacySubscriptionVpnKey() } }
        return SubCtrlState(uiStore, FakeGpsBinder(MockLocationOverlay.createAndroid(context)), places, FakeGpsConfig(), debuggable).also { appState = it }
    }

    @Synchronized
    private fun getOrInitStubState(context: Context): SubCtrlState {
        stubAppState?.let { return it }
        val prod = getOrInitAppState(context, true)
        val stubStore = SubscriptionUiStore(SharedPrefsKeyValuePort(context, SharedPrefsKeyValuePort.STUB_PREFS_NAME))
        return SubCtrlState(stubStore, prod.geoBinder, prod.geoPlaces, FakeGpsConfig(), true).also { stubAppState = it }
    }

    private fun effectiveGeoCfg(params: SubCtrlParams, state: SubCtrlState) = if (params.mode != null) state.baseGeoConfig.copy(mode = params.mode) else state.baseGeoConfig
    private fun stubClient() = SubscriptionClient(post = ::offlineStubPost, keyFactory = { X25519KeyPair("stub-private-key".encodeToByteArray(), "stubPubKey") })
    private fun notConfiguredJson(cmd: String, params: SubCtrlParams, geoCfg: FakeGpsConfig) = if (cmd == "sub-switch") jsonObj("ok" to false, "cmd" to cmd, "country" to params.country.trim().uppercase(Locale.ROOT), "geo_place_id" to "", "geo_applied" to false, "consistency_mode" to geoCfg.mode.name.lowercase(Locale.ROOT), "consistency_ok" to false, "reason" to "gateway_not_configured", "error" to "gateway_not_configured") else jsonObj("ok" to false, "cmd" to cmd, "error" to "gateway_not_configured")
    @Suppress("DEPRECATION")
    private fun boolExtra(i: Intent, k: String, d: Boolean): Boolean {
        val raw = i.extras?.get(k) ?: return d
        return when (raw) {
            is Boolean -> raw
            is Number -> raw.toLong() != 0L
            is String -> when (raw.trim().lowercase(Locale.ROOT)) {
                "true", "1" -> true
                "false", "0" -> false
                else -> d
            }
            else -> d
        }
    }
    @Suppress("DEPRECATION")
    private fun doubleExtra(i: Intent, k: String): Double? {
        val raw = i.extras?.get(k) ?: return null
        return when (raw) {
            is Double -> raw.takeIf { it.isFinite() }
            is Float -> raw.toDouble().takeIf { it.isFinite() }
            is Number -> raw.toDouble().takeIf { it.isFinite() }
            is String -> raw.trim().toDoubleOrNull()?.takeIf { it.isFinite() }
            else -> null
        }
    }

    private class RawJson(val text: String)
    private fun rawJson(text: String) = RawJson(text)
    private fun jsonObj(vararg pairs: Pair<String, Any?>): String = pairs.joinToString(",", "{", "}") { (k, v) -> "\"${esc(k)}\":" + when (v) { null -> "null"; is Boolean, is Int, is Long -> v.toString(); is RawJson -> v.text; else -> "\"${esc(v.toString())}\"" } }
    private fun esc(s: String): String = buildString(s.length + 8) { for (c in s) when (c) { '\\' -> append("\\\\"); '"' -> append("\\\""); '\b' -> append("\\b"); '\u000C' -> append("\\f"); '\n' -> append("\\n"); '\r' -> append("\\r"); '\t' -> append("\\t"); else -> if (c.code < 0x20) append("\\u").append(c.code.toString(16).padStart(4, '0')) else append(c) } }
}
