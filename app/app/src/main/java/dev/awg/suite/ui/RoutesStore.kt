package dev.awg.suite.ui

import android.content.Context
import android.content.pm.ApplicationInfo
import dev.awg.suite.gateway.subscription.SubscriptionJson
import java.util.Locale

enum class AppRouteMode { ALL_VPN, BYPASS_SELECTED, ONLY_SELECTED }
enum class RuleDirection { DIRECT, VPN }
data class AppEntry(val packageName: String, val label: String, val uid: Int)

data class RoutesState(
    val appMode: AppRouteMode = AppRouteMode.ALL_VPN,
    val selectedApps: Set<String> = emptySet(),
    val domainRuleMode: RuleDirection = RuleDirection.DIRECT,
    val domainRules: List<String> = emptyList(),
    val ruBypass: Boolean = true,
    val ipRuleMode: RuleDirection = RuleDirection.DIRECT,
    val ipRules: List<String> = emptyList(),
    val homeBypass: Boolean = false,
    val horizonTrusted: Boolean = false,
    val autoClassifyApps: Boolean = true,
    val manualExcludedApps: Set<String> = emptySet(),
    val manualSelectedApps: Set<String> = selectedApps,
) {
    fun appsCount(): Int = if (appMode == AppRouteMode.ALL_VPN) 0 else selectedApps.size
    fun domainsCount(): Int = domainRules.size + if (ruBypass) 1 else 0
    fun ipsCount(): Int = ipRules.size
    fun vpnRulesCount(): Int = (if (appMode == AppRouteMode.ONLY_SELECTED) selectedApps.size else 0) +
        (if (domainRuleMode == RuleDirection.VPN) domainRules.size else 0) +
        (if (ipRuleMode == RuleDirection.VPN) ipRules.size else 0)
    fun directRulesCount(): Int = (if (appMode == AppRouteMode.BYPASS_SELECTED) selectedApps.size else 0) +
        (if (domainRuleMode == RuleDirection.DIRECT) domainRules.size else 0) +
        (if (ruBypass) 1 else 0) + (if (ipRuleMode == RuleDirection.DIRECT) ipRules.size else 0)
}

object RoutesStore {
    private const val PREFS_NAME = "awg_routes_ui"
    private const val PROT_PREFS = "awg_protection_ui"
    private const val CANDIDATE_CACHE_TTL_MS = 30_000L
    private val candidateLock = Any()
    @Volatile private var cachedCandidates: List<String>? = null
    @Volatile private var cachedCandidatesAtMs: Long = 0L

    fun invalidatePackageCache() { synchronized(candidateLock) { cachedCandidates = null; cachedCandidatesAtMs = 0L } }

    fun parseLines(raw: String): List<String> =
        raw.lineSequence().map { it.trim().lowercase(Locale.ROOT) }.filter { it.isNotEmpty() }.distinct().toList()

    private fun isValidIpv4(ip: String): Boolean {
        val parts = ip.split('.')
        return parts.size == 4 && parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all(Char::isDigit) && (p.toIntOrNull() ?: -1) in 0..255 }
    }

    private fun isHexGroup(g: String): Boolean = g.length in 1..4 && g.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

    private fun isValidIpv6(ip: String): Boolean {
        if (!ip.contains(':') || ip.any { it.isWhitespace() || it == '%' }) return false
        val dbl = ip.indexOf("::")
        if (dbl >= 0) {
            if (ip.indexOf("::", dbl + 2) >= 0) return false
            val left = ip.substring(0, dbl).let { if (it.isEmpty()) emptyList() else it.split(':') }
            val right = ip.substring(dbl + 2).let { if (it.isEmpty()) emptyList() else it.split(':') }
            return left.size + right.size <= 7 && left.all(::isHexGroup) && right.all(::isHexGroup)
        }
        val groups = ip.split(':')
        return groups.size == 8 && groups.all(::isHexGroup)
    }

    fun isValidCidr(raw: String): Boolean {
        val t = raw.trim(); val slash = t.indexOf('/')
        if (slash <= 0 || slash == t.lastIndex || t.indexOf('/', slash + 1) >= 0) return false
        val addr = t.substring(0, slash); val pfxStr = t.substring(slash + 1)
        if (!pfxStr.all(Char::isDigit)) return false
        val pfx = pfxStr.toIntOrNull() ?: return false
        return if (addr.contains(':')) pfx in 0..128 && isValidIpv6(addr) else pfx in 0..32 && isValidIpv4(addr)
    }

    fun buildPolicyJson(
        state: RoutesState,
        killSwitch: Boolean = false,
        appUidMap: Map<String, Int> = emptyMap(),
        tunnelActive: Boolean = false,
        extraRuDomains: List<String> = emptyList(),
        defaultVpn: Boolean = true,
    ): String {
        val appDir = if (state.appMode == AppRouteMode.ONLY_SELECTED) "vpn" else "direct"
        val apps = if (state.appMode == AppRouteMode.ALL_VPN) emptyList()
        else state.selectedApps.mapNotNull { appUidMap[it]?.takeIf { u -> u >= 0 } }.distinct().sorted().map { mapOf("uid" to it, "dir" to appDir) }
        val domDir = if (state.domainRuleMode == RuleDirection.VPN) "vpn" else "direct"
        val userDomains = state.domainRules.map { it.trim().trim('.').lowercase(Locale.ROOT) }.filter { it.isNotEmpty() }.distinct()
        val userSet = userDomains.toSet()
        val domains = ArrayList<Map<String, String>>(userDomains.size + extraRuDomains.size)
        userDomains.forEach { domains.add(mapOf("suffix" to it, "dir" to domDir)) }
        if (state.ruBypass) {
            extraRuDomains.map { it.trim().trim('.').lowercase(Locale.ROOT) }
                .filter { it.isNotEmpty() && it !in userSet }.distinct()
                .forEach { domains.add(mapOf("suffix" to it, "dir" to "direct")) }
        }
        val cidrDir = if (state.ipRuleMode == RuleDirection.VPN) "vpn" else "direct"
        val validCidrs = state.ipRules.map { it.trim() }.filter(::isValidCidr).distinct()
        val cidrsV4 = validCidrs.filter { !it.contains(':') }.map { mapOf("cidr" to it, "dir" to cidrDir) }
        val cidrsV6 = validCidrs.filter { it.contains(':') }.map { mapOf("cidr" to it, "dir" to cidrDir) }
        val payload = linkedMapOf<String, Any?>(
            "tunnel_active" to tunnelActive, "kill_switch" to killSwitch, "bypass_lan" to true,
            "trusted_horizon" to (state.homeBypass && state.horizonTrusted), "ru_tld_bypass" to state.ruBypass,
            "default_vpn" to defaultVpn,
            "apps" to apps, "domains" to domains, "cidrs" to cidrsV4,
        )
        if (cidrsV6.isNotEmpty()) payload["cidrs_v6"] = cidrsV6
        return SubscriptionJson.stringify(payload)
    }

    fun load(ctx: Context): RoutesState {
        val p = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val autoOn = p.getBoolean("auto_classify_apps", true)
        val appModeRaw = p.getString("app_mode", "") ?: ""
        val appMode = if (appModeRaw.isNotEmpty()) {
            runCatching { AppRouteMode.valueOf(appModeRaw) }.getOrDefault(AppRouteMode.ALL_VPN)
        } else if (autoOn) AppRouteMode.BYPASS_SELECTED else AppRouteMode.ALL_VPN
        val domMode = runCatching { RuleDirection.valueOf(p.getString("domain_mode", "") ?: "") }.getOrDefault(RuleDirection.DIRECT)
        val ipMode = runCatching { RuleDirection.valueOf(p.getString("ip_mode", "") ?: "") }.getOrDefault(RuleDirection.DIRECT)
        val manualSel = p.getStringSet("selected_apps", emptySet()).orEmpty().toSet()
        val manualExcl = p.getStringSet("manual_excluded_apps", emptySet()).orEmpty().toSet()
        val effApps = if (autoOn && appMode != AppRouteMode.ALL_VPN) {
            SmartAppClassifier.mergeAutoApps(appMode, manualSel, manualExcl, resolveCandidatePackages(ctx), true)
        } else manualSel
        return RoutesState(
            appMode, effApps, domMode,
            parseLines(p.getString("domain_rules", "").orEmpty()), p.getBoolean("ru_bypass", true), ipMode,
            parseLines(p.getString("ip_rules", "").orEmpty()).filter(::isValidCidr),
            p.getBoolean("home_bypass", false), p.getBoolean("horizon_trusted", false),
            autoOn, manualExcl, manualSel,
        )
    }

    fun save(ctx: Context, state: RoutesState) {
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putString("app_mode", state.appMode.name).putStringSet("selected_apps", state.manualSelectedApps)
            .putString("domain_mode", state.domainRuleMode.name).putString("domain_rules", state.domainRules.joinToString("\n"))
            .putBoolean("ru_bypass", state.ruBypass).putString("ip_mode", state.ipRuleMode.name)
            .putString("ip_rules", state.ipRules.joinToString("\n")).putBoolean("home_bypass", state.homeBypass)
            .putBoolean("horizon_trusted", state.horizonTrusted)
            .putBoolean("auto_classify_apps", state.autoClassifyApps)
            .putStringSet("manual_excluded_apps", state.manualExcludedApps).apply()
    }

    fun loadKillSwitch(ctx: Context): Boolean = ctx.getSharedPreferences(PROT_PREFS, Context.MODE_PRIVATE).getBoolean("kill_switch", false)

    fun savePolicyJson(ctx: Context, policyJson: String, ruBypass: Boolean) {
        ctx.getSharedPreferences(PROT_PREFS, Context.MODE_PRIVATE).edit()
            .putString("policy_json", policyJson).putBoolean("ru_tld_bypass", ruBypass).apply()
    }

    fun resolveCandidatePackages(ctx: Context): List<String> {
        val now = android.os.SystemClock.elapsedRealtime()
        cachedCandidates?.let { cached ->
            if (now - cachedCandidatesAtMs < CANDIDATE_CACHE_TTL_MS) return cached
        }
        val fresh = runCatching {
            val pm = ctx.packageManager; val selfPkg = ctx.packageName
            pm.getInstalledApplications(0).mapNotNull { info ->
                val pkg = info.packageName
                if (pkg == selfPkg || SmartAppClassifier.classify(pkg) == SmartRouteHint.UNKNOWN) return@mapNotNull null
                if ((info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 && pm.getLaunchIntentForPackage(pkg) == null) return@mapNotNull null
                pkg
            }
        }.getOrDefault(emptyList())
        synchronized(candidateLock) { cachedCandidates = fresh; cachedCandidatesAtMs = now }
        return fresh
    }

    @Suppress("DEPRECATION")
    fun resolveInstalledApps(ctx: Context): List<AppEntry> = runCatching {
        val pm = ctx.packageManager; val selfPkg = ctx.packageName
        pm.getInstalledApplications(0).mapNotNull { info ->
            if (info.packageName == selfPkg) return@mapNotNull null
            if ((info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 && pm.getLaunchIntentForPackage(info.packageName) == null) return@mapNotNull null
            val label = runCatching { pm.getApplicationLabel(info).toString() }.getOrDefault("").ifBlank { info.packageName }
            AppEntry(info.packageName, label, info.uid)
        }.sortedWith(compareBy({ it.label.lowercase(Locale.ROOT) }, { it.packageName }))
    }.getOrDefault(emptyList())

    @Suppress("DEPRECATION")
    fun buildUidMap(ctx: Context, state: RoutesState): Map<String, Int> {
        if (state.appMode == AppRouteMode.ALL_VPN || state.selectedApps.isEmpty()) return emptyMap()
        val pm = ctx.packageManager
        return state.selectedApps.mapNotNull { pkg -> runCatching { pkg to pm.getApplicationInfo(pkg, 0).uid }.getOrNull() }.toMap()
    }
}
