package dev.awg.suite.ui

import android.content.Context
import android.provider.Settings
import dev.awg.suite.gateway.subscription.SubscriptionJson
import java.util.Locale

enum class DnsAction { ALLOW, BLOCK, REWRITE }
enum class DnsLogFilter { ALL, BLOCKED, ALLOWED }

data class FilterStatsSnapshot(
    val totalQueries: Long = 0L,
    val blockedToday: Long = 0L,
    val allowedToday: Long = 0L,
    val rewrittenToday: Long = 0L,
    val loadedRules: Long = 0L,
    val hourlyBlocked: List<Long> = List(24) { 0L },
    val dnsFilterEnabled: Boolean = true,
    val adblockEnabled: Boolean = true,
)

data class DnsLogEntry(
    val tsMs: Long,
    val qname: String,
    val qtype: Int,
    val action: DnsAction,
    val ruleText: String,
    val source: String,
    val elapsedUs: Long,
)

data class ProtectionState(
    val dnsFilterEnabled: Boolean = true,
    val adblockEnabled: Boolean = true,
    val killSwitch: Boolean = false,
    val userRules: List<String> = emptyList(),
    val extraRules: String = "",
)

object ProtectionStore {
    private const val PREFS_NAME = "awg_protection_ui"
    private const val KEY_DNS_FILTER = "dns_filter_enabled"
    private const val KEY_ADBLOCK = "adblock_enabled"
    private const val KEY_KILL_SWITCH = "kill_switch"
    private const val KEY_USER_RULES = "user_rules"
    private const val KEY_EXTRA_RULES = "extra_rules"

    private const val SECURE_ALWAYS_ON_APP = "always_on_vpn_app"
    private const val SECURE_ALWAYS_ON_LOCKDOWN = "always_on_vpn_lockdown"

    fun systemKillSwitchEnabled(ctx: Context): Boolean = runCatching {
        val app = Settings.Secure.getString(ctx.contentResolver, SECURE_ALWAYS_ON_APP)
        val lockdown = Settings.Secure.getInt(ctx.contentResolver, SECURE_ALWAYS_ON_LOCKDOWN, 0) != 0
        app == ctx.packageName && lockdown
    }.getOrDefault(false)

    fun syncSystemKillSwitch(ctx: Context, enabled: Boolean): Boolean = runCatching {
        if (enabled) {
            Settings.Secure.putString(ctx.contentResolver, SECURE_ALWAYS_ON_APP, ctx.packageName)
            Settings.Secure.putInt(ctx.contentResolver, SECURE_ALWAYS_ON_LOCKDOWN, 1)
        } else {
            Settings.Secure.putInt(ctx.contentResolver, SECURE_ALWAYS_ON_LOCKDOWN, 0)
        }
        true
    }.getOrDefault(false)

    fun load(ctx: Context): ProtectionState {
        val p = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val rules = p.getString(KEY_USER_RULES, "").orEmpty()
            .lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.distinct().toList()
        return ProtectionState(
            dnsFilterEnabled = p.getBoolean(KEY_DNS_FILTER, true),
            adblockEnabled = p.getBoolean(KEY_ADBLOCK, true),
            killSwitch = p.getBoolean(KEY_KILL_SWITCH, false) || systemKillSwitchEnabled(ctx),
            userRules = rules,
            extraRules = p.getString(KEY_EXTRA_RULES, "").orEmpty(),
        )
    }

    fun save(ctx: Context, state: ProtectionState) {
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putBoolean(KEY_DNS_FILTER, state.dnsFilterEnabled)
            .putBoolean(KEY_ADBLOCK, state.adblockEnabled)
            .putBoolean(KEY_KILL_SWITCH, state.killSwitch)
            .putString(KEY_USER_RULES, combinedUserRules(state))
            .putString(KEY_EXTRA_RULES, state.extraRules)
            .apply()
    }

    fun normalizeDomain(domain: String): String {
        val trimmed = domain.trim().trim('.').lowercase(Locale.ROOT)
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() || it.code < 0x20 || it == '^' || it == '|' }) {
            return ""
        }
        return trimmed
    }

    fun applyOneTapRule(state: ProtectionState, domain: String, allow: Boolean): ProtectionState {
        val norm = normalizeDomain(domain)
        if (norm.isEmpty()) return state
        val blockRule = "||$norm^"
        val allowRule = "@@||$norm^"
        val nextRule = if (allow) allowRule else blockRule
        val filtered = state.userRules.filterNot { it.equals(blockRule, ignoreCase = true) || it.equals(allowRule, ignoreCase = true) }
        return state.copy(userRules = (filtered + nextRule).distinct())
    }

    fun combinedUserRules(state: ProtectionState): String =
        state.userRules.asSequence().map { it.trim() }.filter { it.isNotEmpty() }.distinct().joinToString("\n")

    fun parseFilterStatsJson(raw: String): FilterStatsSnapshot {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || !trimmed.startsWith("{")) return FilterStatsSnapshot()
        val obj = runCatching { SubscriptionJson.parseObject(trimmed) }.getOrNull() ?: return FilterStatsSnapshot()
        val rawHours = obj["hourly_blocked"] as? List<*>
        val hours = List(24) { idx -> toLong(rawHours?.getOrNull(idx)).coerceAtLeast(0L) }
        return FilterStatsSnapshot(
            totalQueries = toLong(obj["total_queries"]).coerceAtLeast(0L),
            blockedToday = toLong(obj["blocked_today"]).coerceAtLeast(0L),
            allowedToday = toLong(obj["allowed_today"]).coerceAtLeast(0L),
            rewrittenToday = toLong(obj["rewritten_today"]).coerceAtLeast(0L),
            loadedRules = toLong(obj["loaded_rules"]).coerceAtLeast(0L),
            hourlyBlocked = hours,
            dnsFilterEnabled = obj["dns_filter_enabled"] as? Boolean ?: true,
            adblockEnabled = obj["adblock_enabled"] as? Boolean ?: true,
        )
    }

    @Suppress("UNCHECKED_CAST")
    fun parseDnsLogJson(raw: String): List<DnsLogEntry> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || !trimmed.startsWith("[")) return emptyList()
        val arr = runCatching {
            SubscriptionJson.parseObject("{\"items\":$trimmed}")["items"] as? List<*>
        }.getOrNull() ?: return emptyList()
        return arr.mapNotNull { item ->
            val map = item as? Map<String, Any?> ?: return@mapNotNull null
            val qname = (map["qname"] as? String).orEmpty()
            if (qname.isEmpty()) return@mapNotNull null
            val action = when ((map["action"] as? String).orEmpty().lowercase(Locale.ROOT)) {
                "block" -> DnsAction.BLOCK
                "rewrite" -> DnsAction.REWRITE
                else -> DnsAction.ALLOW
            }
            DnsLogEntry(
                tsMs = toLong(map["ts_ms"]),
                qname = qname,
                qtype = toLong(map["qtype"]).toInt().coerceAtLeast(0),
                action = action,
                ruleText = (map["rule_text"] as? String).orEmpty(),
                source = (map["source"] as? String).orEmpty(),
                elapsedUs = toLong(map["elapsed_us"]).coerceAtLeast(0L),
            )
        }
    }

    fun filterEntries(entries: List<DnsLogEntry>, query: String, filter: DnsLogFilter): List<DnsLogEntry> {
        val q = query.trim().lowercase(Locale.ROOT)
        return entries.filter { entry ->
            val matchesFilter = when (filter) {
                DnsLogFilter.ALL -> true
                DnsLogFilter.BLOCKED -> entry.action == DnsAction.BLOCK
                DnsLogFilter.ALLOWED -> entry.action == DnsAction.ALLOW
            }
            val matchesQuery = q.isEmpty() ||
                entry.qname.lowercase(Locale.ROOT).contains(q) ||
                entry.ruleText.lowercase(Locale.ROOT).contains(q)
            matchesFilter && matchesQuery
        }
    }

    fun qtypeLabel(qtype: Int): String = when (qtype) {
        1 -> "A"; 5 -> "CNAME"; 15 -> "MX"; 16 -> "TXT"; 28 -> "AAAA"; 65 -> "HTTPS"
        else -> "TYPE$qtype"
    }

    private fun toLong(value: Any?): Long = when (value) {
        is Long -> value
        is Int -> value.toLong()
        is Double -> if (value.isFinite()) value.toLong() else 0L
        else -> 0L
    }
}
