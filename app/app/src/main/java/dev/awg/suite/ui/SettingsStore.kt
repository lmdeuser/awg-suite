package dev.awg.suite.ui

import android.content.Context
import dev.awg.suite.gateway.subscription.IssuedConfigSlot
import dev.awg.suite.gateway.subscription.SubscriptionJson
import dev.awg.suite.gateway.subscription.SupportInfo
import java.util.Locale

enum class PremiumStatus { ACTIVE, EXPIRING, EXPIRED, NONE }
data class DeviceSlot(
    val uuid: String,
    val name: String = "",
    val platform: String = "",
    val isCurrent: Boolean = false,
    val sourceType: String = "gateway_account",
    val serverCountryCode: String = "",
    val lastDownloaded: String = "",
    val workerLastUpdated: String = "",
) {
    val hasUpdate: Boolean
        get() = lastDownloaded.isNotEmpty() && workerLastUpdated.isNotEmpty() && lastDownloaded < workerLastUpdated
}
data class PremiumSummary(
    val status: PremiumStatus = PremiumStatus.NONE, val activeDevices: Int = 0, val maxDevices: Int = 0,
    val activeCountry: String = "", val activeProtocol: String = "", val expiresAt: String = "",
    val endDate: String = "", val gatewayConfigured: Boolean = false, val gatewayUrl: String = "",
    val hasKey: Boolean = false, val installationUuid: String = "", val devices: List<DeviceSlot> = emptyList(),
    val countryConfigs: List<DeviceSlot> = emptyList(),
    val customName: String = "", val description: String = "",
    val isRenewalAvailable: Boolean = false, val isInAppPurchase: Boolean = false,
    val supportInfo: SupportInfo = SupportInfo(),
    val availableCountries: List<Pair<String, String>> = emptyList(),
)
data class SettingsPrefs(
    val autostartEnabled: Boolean = false, val languageCode: String = "system",
    val protocol: String = "AWG 3.1", val theme: String = "AMOLED",
)

object SettingsStore {
    private const val PREFS_NAME = "awg_settings_ui"
    private const val KEY_AUTOSTART = "autostart_enabled"
    private const val KEY_LANGUAGE = "language_code"
    private const val KEY_PROTOCOL = "protocol_label"
    private const val KEY_THEME = "theme_label"

    fun load(ctx: Context): SettingsPrefs {
        val p = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return SettingsPrefs(
            autostartEnabled = p.getBoolean(KEY_AUTOSTART, false),
            languageCode = normalizeLanguage(p.getString(KEY_LANGUAGE, "system")),
            protocol = p.getString(KEY_PROTOCOL, "AWG 3.1")?.takeIf { it.isNotBlank() } ?: "AWG 3.1",
            theme = p.getString(KEY_THEME, "AMOLED")?.takeIf { it.isNotBlank() } ?: "AMOLED",
        )
    }

    fun save(ctx: Context, prefs: SettingsPrefs) {
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putBoolean(KEY_AUTOSTART, prefs.autostartEnabled)
            .putString(KEY_LANGUAGE, normalizeLanguage(prefs.languageCode))
            .putString(KEY_PROTOCOL, prefs.protocol.ifBlank { "AWG 3.1" })
            .putString(KEY_THEME, prefs.theme.ifBlank { "AMOLED" })
            .apply()
    }

    fun normalizeLanguage(raw: String?): String = when (raw?.trim()?.lowercase(Locale.ROOT)) {
        "ru" -> "ru"
        "en" -> "en"
        else -> "system"
    }

    fun resolvePremiumStatus(
        hasKey: Boolean,
        expiringSoon: Boolean,
        subscriptionStatus: String = "",
        expiredByServer: Boolean = false,
    ): PremiumStatus {
        if (!hasKey) return PremiumStatus.NONE
        val norm = subscriptionStatus.trim().lowercase(Locale.ROOT)
        if (expiredByServer || norm == "expired") return PremiumStatus.EXPIRED
        if (expiringSoon || norm == "expiring" || norm == "expiring_soon") return PremiumStatus.EXPIRING
        if (norm == "none" || norm == "inactive") return PremiumStatus.NONE
        return PremiumStatus.ACTIVE
    }

    fun parsePremiumSummary(
        subStatusJson: String,
        subscriptionStatus: String = "",
        endDate: String = "",
        gatewayConfigured: Boolean = false,
        gatewayUrl: String = "",
        hasKey: Boolean = false,
        installationUuid: String = "",
        devicesJson: String = "",
    ): PremiumSummary {
        val obj = parseObjectSafe(subStatusJson)
        return PremiumSummary(
            status = resolvePremiumStatus(
                hasKey, boolVal(obj["expiring_soon"], false), subscriptionStatus, boolVal(obj["expired_by_server"], false),
            ),
            activeDevices = if (hasKey) intVal(obj["active_devices"]).coerceAtLeast(0) else 0,
            maxDevices = if (hasKey) intVal(obj["max_devices"]).coerceAtLeast(0) else 0,
            activeCountry = if (hasKey) strVal(obj["country"]) else "",
            activeProtocol = if (hasKey) strVal(obj["protocol"]) else "",
            expiresAt = if (hasKey) strVal(obj["key_expires_at"]) else "",
            endDate = if (hasKey) endDate.trim() else "",
            gatewayConfigured = gatewayConfigured,
            gatewayUrl = gatewayUrl.trim(),
            hasKey = hasKey,
            installationUuid = installationUuid.trim(),
            devices = if (hasKey) parseDevicesJson(devicesJson, installationUuid) else emptyList(),
        )
    }

    fun parseDevicesJson(devicesJson: String, installationUuid: String = ""): List<DeviceSlot> {
        val trimmed = devicesJson.trim()
        if (trimmed.isEmpty()) return emptyList()
        val list: List<*> = when {
            trimmed.startsWith("[") -> runCatching {
                SubscriptionJson.parseObject("{\"items\":$trimmed}")["items"] as? List<*>
            }.getOrNull() ?: emptyList<Any?>()
            trimmed.startsWith("{") -> {
                val obj = parseObjectSafe(trimmed)
                (obj["devices"] as? List<*>) ?: (obj["items"] as? List<*>) ?: (obj["issued_configs"] as? List<*>) ?: emptyList<Any?>()
            }
            else -> emptyList<Any?>()
        }
        val selfUuid = installationUuid.trim()
        return list.mapNotNull { entry ->
            when (entry) {
                is String -> entry.trim().takeIf { it.isNotEmpty() }?.let { u ->
                    DeviceSlot(uuid = u, isCurrent = selfUuid.isNotEmpty() && u.equals(selfUuid, ignoreCase = true))
                }
                is Map<*, *> -> {
                    val uuid = strVal(entry["installation_uuid"]).ifEmpty { strVal(entry["uuid"]) }.ifEmpty { strVal(entry["id"]) }
                    val cc = strVal(entry["server_country_code"])
                    if (uuid.isEmpty() && cc.isEmpty()) null else DeviceSlot(
                        uuid = uuid,
                        name = strVal(entry["name"]).ifEmpty { strVal(entry["device_name"]) }.ifEmpty { strVal(entry["model"]) },
                        platform = strVal(entry["platform"]).ifEmpty { strVal(entry["os_version"]) }.ifEmpty { strVal(entry["os"]) },
                        isCurrent = selfUuid.isNotEmpty() && uuid.equals(selfUuid, ignoreCase = true),
                        sourceType = strVal(entry["source_type"]).ifEmpty { "gateway_account" },
                        serverCountryCode = cc,
                        lastDownloaded = strVal(entry["last_downloaded"]),
                        workerLastUpdated = strVal(entry["worker_last_updated"]),
                    )
                }
                else -> null
            }
        }
    }

    fun slotsFromIssuedConfigs(issued: List<IssuedConfigSlot>, selfUuid: String): Pair<List<DeviceSlot>, List<DeviceSlot>> {
        val all = issued.map {
            DeviceSlot(
                uuid = it.installationUuid,
                platform = it.osVersion,
                isCurrent = selfUuid.isNotEmpty() && it.installationUuid.equals(selfUuid, ignoreCase = true),
                sourceType = it.sourceType,
                serverCountryCode = it.serverCountryCode,
                lastDownloaded = it.lastDownloaded,
                workerLastUpdated = it.workerLastUpdated,
            )
        }
        return all.filter { it.sourceType != "country_config" } to all.filter { it.sourceType == "country_config" }
    }

    fun formatDiagnosticsReport(
        explainJson: String,
        resolverJson: String,
        netstackJson: String,
        filterJson: String,
    ): String {
        val ex = parseObjectSafe(explainJson)
        val res = parseObjectSafe(resolverJson)
        val net = parseObjectSafe(netstackJson)
        val flt = parseObjectSafe(filterJson)
        return buildString {
            appendLine("[Policy Explain]")
            if (ex.isEmpty()) {
                appendLine("target=(none)")
            } else {
                appendLine("target=${strVal(ex["target"]).ifEmpty { "-" }} dir=${strVal(ex["direction"]).ifEmpty { "-" }} rule=${strVal(ex["rule"]).ifEmpty { "-" }}")
                appendLine("filter=${strVal(ex["filter_action"]).ifEmpty { "none" }} tunnel=${boolVal(ex["tunnel_active"], false)} kill_switch=${boolVal(ex["kill_switch"], false)} horizon=${boolVal(ex["trusted_horizon"], false)}")
            }
            appendLine("[Resolver (Unbound)]")
            appendLine("init=${boolVal(res["initialized"], false)} pinning=${strVal(res["pinning"]).ifEmpty { "none" }} dnssec=${strVal(res["dnssec"]).ifEmpty { "disabled" }} compact_cache=${boolVal(res["compact_cache"], false)}")
            appendLine("[Netstack]")
            appendLine("active=${boolVal(net["active"], false)} mtu=${intVal(net["mtu"], 1280)} mss=${intVal(net["mss_clamp"], 1240)} protected_fds=${intVal(net["protected_fds"])} path_changes=${longVal(net["path_changes"])}")
            appendLine("rx_bytes=${longVal(net["vpn_rx_bytes"])} tx_bytes=${longVal(net["vpn_tx_bytes"])} drops=${longVal(net["rx_pool_drops"])}")
            appendLine("[DNS Filter]")
            append("dns=${boolVal(flt["dns_filter_enabled"], true)} adblock=${boolVal(flt["adblock_enabled"], true)} total=${longVal(flt["total_queries"])} blocked=${longVal(flt["blocked_today"])} allowed=${longVal(flt["allowed_today"])} rules=${longVal(flt["loaded_rules"])}")
        }
    }

    fun parseObjectSafe(raw: String): Map<String, Any?> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || !trimmed.startsWith("{")) return emptyMap()
        return runCatching { SubscriptionJson.parseObject(trimmed) }.getOrDefault(emptyMap())
    }

    private fun strVal(v: Any?): String = (v as? String)?.trim().orEmpty()
    private fun boolVal(v: Any?, def: Boolean): Boolean = v as? Boolean ?: def
    private fun intVal(v: Any?, def: Int = 0): Int = when (v) {
        is Long -> v.toInt()
        is Int -> v
        is Double -> if (v.isFinite()) v.toInt() else def
        else -> def
    }
    private fun longVal(v: Any?, def: Long = 0L): Long = when (v) {
        is Long -> v
        is Int -> v.toLong()
        is Double -> if (v.isFinite()) v.toLong() else def
        else -> def
    }
}
