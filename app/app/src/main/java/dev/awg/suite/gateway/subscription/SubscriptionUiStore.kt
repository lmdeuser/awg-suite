package dev.awg.suite.gateway.subscription

import android.content.Context
import java.util.Locale
import java.util.UUID

enum class ServerFilterTab { ALL, FAVORITES, MINE }

data class ServerItem(
    val code: String,
    val countryName: String,
    val cityName: String,
    val latencyMs: Int?,
    val protocols: List<String>,
    val isMyProfile: Boolean = false,
    val countryCodeL10n: String = "",
)

interface UiKeyValuePort {
    fun getString(key: String): String?
    fun putString(key: String, value: String?)
}

class SharedPrefsKeyValuePort(context: Context, prefsName: String = DEFAULT_PREFS_NAME) : UiKeyValuePort {
    private val prefs = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
    override fun getString(key: String): String? = prefs.getString(key, null)
    override fun putString(key: String, value: String?) {
        prefs.edit().apply { if (value == null) remove(key) else putString(key, value) }.apply()
    }
    companion object {
        const val DEFAULT_PREFS_NAME = "awg_sub_ui"
        const val STUB_PREFS_NAME = "awg_sub_ui_stub"
    }
}

class SubscriptionUiStore(
    private val kv: UiKeyValuePort,
    private val secureVpnKeyRead: (() -> String?)? = null,
    private val secureVpnKeyWrite: ((String?) -> Unit)? = null,
) {
    fun favorites(): Set<String> {
        val raw = kv.getString(KEY_FAVORITES)?.takeIf { it.isNotBlank() } ?: return emptySet()
        return runCatching {
            val obj = SubscriptionJson.parseObject(raw)
            SubscriptionJson.arrayAt(obj, "codes")
                .mapNotNull { (it as? String)?.trim()?.uppercase(Locale.ROOT)?.takeIf { c -> c.isNotEmpty() } }
                .toCollection(linkedSetOf())
        }.getOrDefault(emptySet())
    }

    fun isFavorite(code: String): Boolean = code.trim().uppercase(Locale.ROOT).let { it.isNotEmpty() && it in favorites() }

    fun toggleFavorite(code: String): Boolean {
        val norm = code.trim().uppercase(Locale.ROOT)
        if (norm.isEmpty()) return false
        val next = favorites().toMutableSet()
        val added = if (!next.add(norm)) { next.remove(norm); false } else true
        kv.putString(KEY_FAVORITES, SubscriptionJson.stringify(mapOf("codes" to next.toList())))
        return added
    }

    fun activeCountryCode(): String? = kv.getString(KEY_ACTIVE_COUNTRY)?.trim()?.takeIf { it.isNotEmpty() }
    fun setActiveCountryCode(code: String?) = kv.putString(KEY_ACTIVE_COUNTRY, code?.trim()?.takeIf { it.isNotEmpty() })
    fun activeProtocol(): String? = kv.getString(KEY_ACTIVE_PROTOCOL)?.trim()?.takeIf { it.isNotEmpty() }
    fun setActiveProtocol(proto: String?) = kv.putString(KEY_ACTIVE_PROTOCOL, proto?.trim()?.takeIf { it.isNotEmpty() })
    fun isFakeGpsEnabled(): Boolean = kv.getString(KEY_FAKE_GPS)?.let { it == "true" } ?: false
    fun setFakeGpsEnabled(enabled: Boolean) = kv.putString(KEY_FAKE_GPS, if (enabled) "true" else "false")

    fun installationUuid(): String {
        kv.getString(KEY_INSTALLATION_UUID)?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
        val created = UUID.randomUUID().toString()
        kv.putString(KEY_INSTALLATION_UUID, created)
        return created
    }

    fun serviceType(): String = kv.getString(KEY_SERVICE_TYPE)?.trim()?.takeIf { it.isNotEmpty() } ?: DEFAULT_SERVICE_TYPE
    fun setServiceType(type: String) = kv.putString(KEY_SERVICE_TYPE, type.trim().takeIf { it.isNotEmpty() })
    fun userCountryCode(): String = kv.getString(KEY_USER_COUNTRY_CODE)?.trim().orEmpty()
    fun setUserCountryCode(cc: String) = kv.putString(KEY_USER_COUNTRY_CODE, cc.trim().takeIf { it.isNotEmpty() })
    fun migrateLegacySubscriptionVpnKey() {
        val read = secureVpnKeyRead ?: return
        val write = secureVpnKeyWrite ?: return
        val legacy = kv.getString(KEY_SUBSCRIPTION_VPN_KEY)?.trim()?.takeIf { it.isNotEmpty() } ?: return
        val existing = runCatching { read()?.trim()?.takeIf { it.isNotEmpty() } }.getOrNull()
        if (existing != null) {
            kv.putString(KEY_SUBSCRIPTION_VPN_KEY, null)
            return
        }
        val wrote = runCatching { write(legacy) }.isSuccess
        val verified = wrote && runCatching { read()?.trim()?.takeIf { it.isNotEmpty() } }.getOrNull() != null
        if (verified) {
            kv.putString(KEY_SUBSCRIPTION_VPN_KEY, null)
        }
    }

    fun subscriptionVpnKey(): String? {
        val read = secureVpnKeyRead
        val write = secureVpnKeyWrite
        if (read != null && write != null) {
            migrateLegacySubscriptionVpnKey()
            return runCatching { read()?.trim()?.takeIf { it.isNotEmpty() } }.getOrNull()
        }
        return kv.getString(KEY_SUBSCRIPTION_VPN_KEY)?.trim()?.takeIf { it.isNotEmpty() }
    }

    fun setSubscriptionVpnKey(key: String?) {
        val norm = key?.trim()?.takeIf { it.isNotEmpty() }
        val write = secureVpnKeyWrite
        if (write != null) {
            val wrote = runCatching { write(norm) }.isSuccess
            if (norm == null || wrote) {
                kv.putString(KEY_SUBSCRIPTION_VPN_KEY, null)
            }
        } else {
            kv.putString(KEY_SUBSCRIPTION_VPN_KEY, norm)
        }
    }
    fun subscriptionName(): String = kv.getString(KEY_SUBSCRIPTION_NAME)?.trim().orEmpty()
    fun setSubscriptionName(name: String?) = kv.putString(KEY_SUBSCRIPTION_NAME, name?.trim()?.takeIf { it.isNotEmpty() })
    fun subscriptionDescription(): String = kv.getString(KEY_SUBSCRIPTION_DESC)?.trim().orEmpty()
    fun setSubscriptionDescription(desc: String?) = kv.putString(KEY_SUBSCRIPTION_DESC, desc?.trim()?.takeIf { it.isNotEmpty() })
    fun subscriptionEndDate(): String = kv.getString(KEY_SUBSCRIPTION_END_DATE)?.trim().orEmpty()
    fun setSubscriptionEndDate(endDate: String) = kv.putString(KEY_SUBSCRIPTION_END_DATE, endDate.trim().takeIf { it.isNotEmpty() })
    fun subscriptionExpiredByServer(): Boolean = kv.getString(KEY_SUBSCRIPTION_EXPIRED_BY_SERVER) == "true"
    fun setSubscriptionExpiredByServer(expired: Boolean) =
        kv.putString(KEY_SUBSCRIPTION_EXPIRED_BY_SERVER, if (expired) "true" else "false")

    fun saveServices(countries: List<SubscriptionCountry>, cityResolver: (String) -> String = { "" }) {
        val prev = loadServices().associateBy({ it.code.uppercase(Locale.ROOT) }, { it.latencyMs })
        saveItems(KEY_SERVICES, countries.map { ServerItem(it.code, it.name, cityResolver(it.code), prev[it.code.uppercase(Locale.ROOT)], it.protocols, false, it.codeL10n) })
    }

    fun updateLatencies(latencies: Map<String, Int>) {
        if (latencies.isEmpty()) return
        val norm = latencies.entries.associate { it.key.uppercase(Locale.ROOT) to it.value }
        val svc = loadServices()
        if (svc.isNotEmpty()) saveItems(KEY_SERVICES, svc.map { s -> norm[s.code.uppercase(Locale.ROOT)]?.let { s.copy(latencyMs = it) } ?: s })
        val mine = loadMyProfiles()
        if (mine.isNotEmpty()) saveItems(KEY_MY_PROFILES, mine.map { s -> norm[s.code.uppercase(Locale.ROOT)]?.let { s.copy(latencyMs = it) } ?: s })
    }

    fun loadServices(): List<ServerItem> = loadItems(KEY_SERVICES, forceMyProfile = false)

    fun saveAccountInfo(info: SubscriptionAccountInfo) = kv.putString(
        KEY_ACCOUNT,
        SubscriptionJson.stringify(
            mapOf(
                "active" to info.activeDevices,
                "max" to info.maxDevices,
                "expires_at" to info.publicKeyExpiresAt,
                "end_date" to info.subscriptionEndDate,
                "expired_by_server" to info.subscriptionExpiredByServer,
                "is_in_app_purchase" to info.isInAppPurchase,
                "is_renewal_available" to info.isRenewalAvailable,
                "description" to info.subscriptionDescription,
                "issued_configs" to info.issuedConfigs.map {
                    mapOf("installation_uuid" to it.installationUuid, "os_version" to it.osVersion,
                        "server_country_code" to it.serverCountryCode, "source_type" to it.sourceType,
                        "last_downloaded" to it.lastDownloaded, "worker_last_updated" to it.workerLastUpdated)
                },
                "support_info" to mapOf(
                    "telegram" to info.supportInfo.telegram, "email" to info.supportInfo.email,
                    "billing_email" to info.supportInfo.billingEmail, "website" to info.supportInfo.website,
                ),
            ),
        ),
    )

    @Suppress("UNCHECKED_CAST")
    fun loadAccountInfo(): SubscriptionAccountInfo? {
        val raw = kv.getString(KEY_ACCOUNT)?.takeIf { it.isNotBlank() } ?: return null
        return runCatching {
            val obj = SubscriptionJson.parseObject(raw)
            val issued = (obj["issued_configs"] as? List<*>).orEmpty().mapNotNull { e ->
                val m = e as? Map<String, Any?> ?: return@mapNotNull null
                IssuedConfigSlot(
                    SubscriptionJson.string(m, "installation_uuid"), SubscriptionJson.string(m, "os_version"),
                    SubscriptionJson.string(m, "server_country_code"), SubscriptionJson.string(m, "source_type", "gateway_account"),
                    SubscriptionJson.string(m, "last_downloaded"), SubscriptionJson.string(m, "worker_last_updated"),
                )
            }
            val sup = (obj["support_info"] as? Map<String, Any?>)?.let {
                SupportInfo(SubscriptionJson.string(it, "telegram"), SubscriptionJson.string(it, "email"),
                    SubscriptionJson.string(it, "billing_email"), SubscriptionJson.string(it, "website"))
            } ?: SupportInfo()
            SubscriptionAccountInfo(
                activeDevices = SubscriptionJson.int(obj, "active"),
                maxDevices = SubscriptionJson.int(obj, "max"),
                publicKeyExpiresAt = SubscriptionJson.string(obj, "expires_at"),
                subscriptionEndDate = SubscriptionJson.string(obj, "end_date"),
                subscriptionExpiredByServer = SubscriptionJson.boolean(obj, "expired_by_server", false),
                isInAppPurchase = SubscriptionJson.boolean(obj, "is_in_app_purchase", false),
                isRenewalAvailable = SubscriptionJson.boolean(obj, "is_renewal_available", false),
                subscriptionDescription = SubscriptionJson.string(obj, "description"),
                issuedConfigs = issued,
                supportInfo = sup,
            )
        }.getOrNull()
    }

    fun saveMyProfiles(profiles: List<ServerItem>) = saveItems(KEY_MY_PROFILES, profiles.map { it.copy(isMyProfile = true) })
    fun loadMyProfiles(): List<ServerItem> = loadItems(KEY_MY_PROFILES, forceMyProfile = true)

    fun clearSubscriptionState(preserveMyProfileIds: Set<String> = emptySet()) {
        val active = activeCountryCode()
        val isMyActive = active != null && (active in preserveMyProfileIds || loadMyProfiles().any { it.code.equals(active, ignoreCase = true) })
        kv.putString(KEY_SERVICES, null)
        kv.putString(KEY_ACCOUNT, null)
        kv.putString(KEY_SUBSCRIPTION_VPN_KEY, null)
        secureVpnKeyWrite?.invoke(null)
        kv.putString(KEY_SUBSCRIPTION_NAME, null)
        kv.putString(KEY_SUBSCRIPTION_DESC, null)
        kv.putString(KEY_SUBSCRIPTION_END_DATE, null)
        kv.putString(KEY_SUBSCRIPTION_EXPIRED_BY_SERVER, null)
        kv.putString(KEY_USER_COUNTRY_CODE, null)
        if (!isMyActive) {
            kv.putString(KEY_ACTIVE_COUNTRY, null)
            kv.putString(KEY_ACTIVE_PROTOCOL, null)
        }
    }

    private fun saveItems(key: String, items: List<ServerItem>) {
        val serialized = items.map {
            mapOf("code" to it.code, "country" to it.countryName, "city" to it.cityName, "latency_ms" to it.latencyMs, "protocols" to it.protocols, "mine" to it.isMyProfile, "l10n" to it.countryCodeL10n)
        }
        kv.putString(key, SubscriptionJson.stringify(mapOf("items" to serialized)))
    }

    private fun loadItems(key: String, forceMyProfile: Boolean): List<ServerItem> {
        val raw = kv.getString(key)?.takeIf { it.isNotBlank() } ?: return emptyList()
        return runCatching {
            val obj = SubscriptionJson.parseObject(raw)
            SubscriptionJson.arrayAt(obj, "items").mapNotNull { entry ->
                @Suppress("UNCHECKED_CAST")
                val m = entry as? Map<String, Any?> ?: return@mapNotNull null
                val code = SubscriptionJson.string(m, "code").takeIf { it.isNotBlank() } ?: return@mapNotNull null
                val latency = (m["latency_ms"] as? Long)?.toInt()
                val protocols = (m["protocols"] as? List<*>)?.mapNotNull { it as? String } ?: emptyList()
                val mine = forceMyProfile || SubscriptionJson.boolean(m, "mine", false)
                ServerItem(code, SubscriptionJson.string(m, "country"), SubscriptionJson.string(m, "city"), latency, protocols, mine, SubscriptionJson.string(m, "l10n"))
            }
        }.getOrDefault(emptyList())
    }

    companion object {
        private const val KEY_FAVORITES = "favorites"
        private const val KEY_ACTIVE_COUNTRY = "active_country"
        private const val KEY_ACTIVE_PROTOCOL = "active_protocol"
        private const val KEY_SERVICES = "services"
        private const val KEY_ACCOUNT = "account_info"
        private const val KEY_MY_PROFILES = "my_profiles"
        private const val KEY_FAKE_GPS = "fake_gps_enabled"
        private const val KEY_INSTALLATION_UUID = "installation_uuid"
        private const val KEY_SERVICE_TYPE = "service_type"
        private const val KEY_USER_COUNTRY_CODE = "user_country_code"
        private const val KEY_SUBSCRIPTION_VPN_KEY = "subscription_vpn_key"
        private const val KEY_SUBSCRIPTION_NAME = "subscription_name"
        private const val KEY_SUBSCRIPTION_DESC = "subscription_desc"
        private const val KEY_SUBSCRIPTION_END_DATE = "subscription_end_date"
        private const val KEY_SUBSCRIPTION_EXPIRED_BY_SERVER = "subscription_expired_by_server"
        private const val DEFAULT_SERVICE_TYPE = "amnezia-premium"

        fun filterServers(items: List<ServerItem>, query: String, tab: ServerFilterTab, favorites: Set<String>): List<ServerItem> {
            val favNorm = favorites.map { it.trim().uppercase(Locale.ROOT) }.toSet()
            val q = query.trim()
            return items.filter { item ->
                val tabOk = when (tab) {
                    ServerFilterTab.ALL -> true
                    ServerFilterTab.FAVORITES -> item.code.trim().uppercase(Locale.ROOT) in favNorm
                    ServerFilterTab.MINE -> item.isMyProfile
                }
                val queryOk = q.isEmpty() || item.code.contains(q, true) || item.countryName.contains(q, true) || item.cityName.contains(q, true)
                tabOk && queryOk
            }
        }

        fun previewFixtureServers(): List<ServerItem> = listOf(
            ServerItem("NL", "Netherlands", "Amsterdam", 34, listOf("awg", "wg")),
            ServerItem("DE", "Germany", "Frankfurt", 42, listOf("awg", "wg")),
            ServerItem("FI", "Finland", "Helsinki", 46, listOf("awg", "wg")),
            ServerItem("SE", "Sweden", "Stockholm", 51, listOf("awg", "wg")),
            ServerItem("PL", "Poland", "Warsaw", 54, listOf("awg", "wg")),
            ServerItem("FR", "France", "Paris", 63, listOf("awg", "wg")),
            ServerItem("CH", "Switzerland", "Zurich", 68, listOf("awg", "wg")),
            ServerItem("US", "United States", "New York", 124, listOf("awg", "wg")),
        )
    }
}
