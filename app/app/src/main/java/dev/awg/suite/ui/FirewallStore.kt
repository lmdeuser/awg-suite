package dev.awg.suite.ui

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import dev.awg.suite.AwgCoreBridge
import dev.awg.suite.gateway.subscription.SubscriptionJson
import java.util.Locale

data class AppFirewallEntry(
    val packageName: String,
    val action: String = "allow",
    val allowWifi: Boolean = true,
    val allowCellular: Boolean = true,
)

object FirewallStore {
    private const val PREFS_NAME = "awg_firewall_ui"
    private const val KEY_RULES_JSON = "rules_json"
    private val VALID_ACTIONS = setOf("allow", "block", "direct", "vpn")

    fun normalizeAction(raw: String): String? {
        val norm = raw.trim().lowercase(Locale.ROOT)
        return if (norm in VALID_ACTIONS) norm else null
    }

    fun isValidPackageName(pkg: String): Boolean {
        if (pkg.isBlank() || pkg.length > 192 || '.' !in pkg) return false
        return pkg.all { it.isLetterOrDigit() || it == '.' || it == '_' }
    }

    fun parseEntries(rawJson: String): List<AppFirewallEntry> {
        val trimmed = rawJson.trim()
        if (trimmed.isEmpty() || !trimmed.startsWith("[")) return emptyList()
        val parsed = runCatching {
            SubscriptionJson.parseObject("{\"items\":$trimmed}")["items"] as? List<*>
        }.getOrNull() ?: return emptyList()
        val out = ArrayList<AppFirewallEntry>()
        for (item in parsed) {
            val m = item as? Map<*, *> ?: continue
            val pkg = (m["package"] as? String)?.trim().orEmpty()
            val act = (m["action"] as? String)?.let(::normalizeAction) ?: continue
            if (!isValidPackageName(pkg)) continue
            val wifi = m["wifi"] as? Boolean ?: true
            val cell = m["cellular"] as? Boolean ?: true
            out.removeAll { it.packageName == pkg }
            out.add(AppFirewallEntry(pkg, act, wifi, cell))
        }
        return out
    }

    fun serializeEntries(entries: List<AppFirewallEntry>): String {
        val list = entries.map {
            linkedMapOf<String, Any?>(
                "package" to it.packageName,
                "action" to it.action,
                "wifi" to it.allowWifi,
                "cellular" to it.allowCellular,
            )
        }
        return SubscriptionJson.stringify(list)
    }

    fun buildNativeFirewallJson(entries: List<AppFirewallEntry>, resolveUid: (String) -> Int): String {
        val list = ArrayList<Map<String, Any?>>()
        for (e in entries) {
            val uid = resolveUid(e.packageName)
            if (uid < 0) continue
            list.add(
                linkedMapOf(
                    "uid" to uid,
                    "action" to e.action,
                    "wifi" to e.allowWifi,
                    "cellular" to e.allowCellular,
                ),
            )
        }
        return SubscriptionJson.stringify(list)
    }

    fun load(ctx: Context): List<AppFirewallEntry> {
        val raw = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getString(KEY_RULES_JSON, "").orEmpty()
        return parseEntries(raw)
    }

    fun upsert(ctx: Context, entry: AppFirewallEntry): List<AppFirewallEntry> {
        val normAct = normalizeAction(entry.action) ?: return load(ctx)
        if (!isValidPackageName(entry.packageName)) return load(ctx)
        val cur = load(ctx).filterNot { it.packageName == entry.packageName }.toMutableList()
        val isDefault = normAct == "allow" && entry.allowWifi && entry.allowCellular
        if (!isDefault) {
            cur.add(entry.copy(action = normAct))
        }
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putString(KEY_RULES_JSON, serializeEntries(cur)).apply()
        return cur
    }

    fun detectPhysicalTransport(ctx: Context): String {
        val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return "other"
        val active = cm.activeNetwork
        val activeCaps = active?.let { cm.getNetworkCapabilities(it) }
        if (activeCaps != null && activeCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
            if (activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return "wifi"
            if (activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return "cellular"
        }
        var bestScore = -1
        var bestTransport = "other"
        @Suppress("DEPRECATION")
        for (net in cm.allNetworks) {
            val c = cm.getNetworkCapabilities(net) ?: continue
            if (!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
                !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            ) continue
            val validated = if (c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 100 else 0
            val (tScore, tName) = when {
                c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 20 to "wifi"
                c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 10 to "cellular"
                else -> 0 to "other"
            }
            val score = validated + tScore
            if (score > bestScore) {
                bestScore = score
                bestTransport = tName
            }
        }
        return bestTransport
    }

    fun applyToNative(ctx: Context): Int {
        val entries = load(ctx)
        val nativeJson = buildNativeFirewallJson(entries) { pkg ->
            runCatching { ctx.packageManager.getApplicationInfo(pkg, 0).uid }.getOrDefault(-1)
        }
        val transport = detectPhysicalTransport(ctx)
        return runCatching { AwgCoreBridge.nativePolicySetFirewallJson(nativeJson, transport) }.getOrDefault(-1)
    }
}
