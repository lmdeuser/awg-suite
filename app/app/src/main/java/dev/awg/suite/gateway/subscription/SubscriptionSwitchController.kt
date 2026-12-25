package dev.awg.suite.gateway.subscription

import dev.awg.suite.geo.FakeGpsBinder
import dev.awg.suite.geo.FakeGpsConfig
import dev.awg.suite.geo.GeoBindResult
import dev.awg.suite.geo.GeoPlace

sealed interface SwitchResult {
    data class Switched(
        val countryCode: String,
        val rawConfig: String,
        val expiresAt: String,
        val geoResult: GeoBindResult?,
    ) : SwitchResult

    data class CaptchaRequired(val challenge: CaptchaChallenge) : SwitchResult

    data class Failed(
        val reason: String,
        val geoResult: GeoBindResult? = null,
    ) : SwitchResult
}

class SubscriptionSwitchController(
    private val client: SubscriptionClient,
    private val store: SubscriptionUiStore,
    private val geoBinder: FakeGpsBinder? = null,
    private val applyTunnelConfig: (country: String, rawConfig: String) -> Boolean = { _, _ -> true },
) {
    fun refresh(cityResolver: (String) -> String = { "" }): Pair<List<ServerItem>, SubscriptionAccountInfo> {
        val info = client.fetchAccountInfo()
        val countries = if (info.hasCountriesField) info.availableCountries else info.availableCountries.ifEmpty { client.fetchServices() }
        store.saveServices(countries, cityResolver)
        store.saveAccountInfo(info)
        store.setSubscriptionEndDate(info.subscriptionEndDate)
        store.setSubscriptionExpiredByServer(info.subscriptionExpiredByServer)
        return store.loadServices() to info
    }

    fun switchCountry(
        countryCode: String,
        protocol: String = "awg",
        captcha: CaptchaSolution? = null,
        geoEnabled: Boolean = false,
        geoConfig: FakeGpsConfig = FakeGpsConfig(),
        geoPlaces: List<GeoPlace> = emptyList(),
        tzOffsetHours: Double? = null,
        localeTag: String? = null,
    ): SwitchResult {
        val code = countryCode.trim()
        if (code.isEmpty()) return SwitchResult.Failed("invalid_country_code")
        val geoResult = if (geoEnabled) {
            val binder = geoBinder ?: return SwitchResult.Failed("geo_binder_unavailable")
            val bound = binder.bindForCountry(code, geoConfig, geoPlaces, tzOffsetHours, localeTag)
            if (!bound.applied) return SwitchResult.Failed(bound.reason, bound)
            bound
        } else {
            null
        }
        val protocols = store.loadServices()
            .firstOrNull { it.code.equals(code, ignoreCase = true) }
            ?.protocols
            .orEmpty()
        val selectedProtocol = if (protocols.isNotEmpty() && protocol !in protocols) {
            protocols.first()
        } else {
            protocol
        }
        val cfg = try {
            client.fetchConfig(
                code,
                protocol,
                captcha,
                isConnectEvent = true,
                availableProtocols = protocols,
            )
        } catch (t: Throwable) {
            if (geoEnabled && geoResult?.applied == true) geoBinder?.unbind()
            throw t
        }
        return when (cfg) {
            is ConfigCaptchaRequired -> {
                if (geoEnabled && geoResult?.applied == true) geoBinder?.unbind()
                SwitchResult.CaptchaRequired(cfg.challenge)
            }
            is ConfigFailure -> {
                if (geoEnabled && geoResult?.applied == true) geoBinder?.unbind()
                SwitchResult.Failed(cfg.message.ifEmpty { cfg.kind.name }, geoResult)
            }
            ConfigNotNeeded -> {
                if (geoEnabled && geoResult?.applied == true) geoBinder?.unbind()
                SwitchResult.Failed("config_not_needed", geoResult)
            }
            is ConfigSuccess -> {
                val effectiveConfig = cfg.rawConfig.ifBlank { cfg.uapiConfig }
                if (!applyTunnelConfig(code, effectiveConfig)) {
                    if (geoEnabled && geoResult?.applied == true) geoBinder?.unbind()
                    SwitchResult.Failed("tunnel_apply_failed", geoResult)
                } else {
                    store.setActiveCountryCode(code)
                    store.setActiveProtocol(selectedProtocol)
                    runCatching { client.fetchAccountInfo() }.getOrNull()?.takeIf { it.maxDevices > 0 }?.let { info ->
                        store.saveAccountInfo(info)
                        if (info.subscriptionEndDate.isNotEmpty()) store.setSubscriptionEndDate(info.subscriptionEndDate)
                        store.setSubscriptionExpiredByServer(info.subscriptionExpiredByServer)
                    }
                    SwitchResult.Switched(code, effectiveConfig, cfg.publicKeyExpiresAt, geoResult)
                }
            }
        }
    }

    fun importKey(rawInput: String): SubscriptionKeyInfo {
        val info = client.importPremiumKey(rawInput)
        store.setServiceType(info.serviceType)
        store.setUserCountryCode(info.userCountryCode)
        store.setSubscriptionVpnKey(info.vpnKey.ifBlank { null })
        if (info.name.isNotBlank()) store.setSubscriptionName(info.name)
        if (info.description.isNotBlank()) store.setSubscriptionDescription(info.description)
        return info
    }

    fun exportV2Key(
        apiKey: String,
        name: String = "",
        description: String = "",
        protocol: String? = null,
    ): String {
        val proto = protocol?.trim()?.takeIf { it.isNotEmpty() } ?: store.activeProtocol() ?: "awg"
        return client.exportPremiumV2Key(
            name = name,
            description = description,
            serviceType = store.serviceType(),
            serviceProtocol = proto,
            userCountryCode = store.userCountryCode(),
            apiKey = apiKey,
        )
    }

    fun fetchNativeConfig(countryCode: String, protocol: String = "awg"): String {
        val code = countryCode.trim()
        require(code.isNotEmpty()) { "invalid_country_code" }
        val protocols = store.loadServices()
            .firstOrNull { it.code.equals(code, ignoreCase = true) }
            ?.protocols
            .orEmpty()
        val selectedProtocol = if (protocols.isNotEmpty() && protocol !in protocols) {
            protocols.first()
        } else {
            protocol.trim().ifEmpty { "awg" }
        }
        return client.fetchNativeConfig(code, selectedProtocol)
    }

    fun revokeExternalDevice(uuid: String, countryCode: String = ""): Boolean =
        client.deactivateExternalDevice(uuid.trim(), countryCode.trim())

    fun revoke(countryCode: String): Boolean {
        val ok = client.revokeConfig(countryCode.trim())
        if (ok) {
            store.setActiveCountryCode(null)
            geoBinder?.unbind()
        }
        return ok
    }
}
