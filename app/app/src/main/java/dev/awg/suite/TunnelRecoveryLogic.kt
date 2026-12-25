package dev.awg.suite

import dev.awg.suite.gateway.subscription.ConfigErrorKind
import dev.awg.suite.gateway.subscription.ServerItem
import dev.awg.suite.gateway.subscription.SubscriptionJson
import java.util.Locale

enum class RecoveryAction { NONE, PROACTIVE_REBIND, REBIND, REFRESH_CONFIG, FAILOVER_COUNTRY, ROTATE_KEY }

data class WatchdogSample(val active: Boolean = false, val txBytes: Long = 0L, val rxBytes: Long = 0L, val lastHandshakeEpochS: Long = 0L)

data class RecoveryState(
    val prevTxBytes: Long = -1L, val prevRxBytes: Long = -1L,
    val prevMonotonicMs: Long = -1L, val prevBoottimeMs: Long = -1L,
    val lastHandshakeEpochS: Long = 0L, val unansweredTxTicks: Int = 0,
    val stallStartedMs: Long = 0L, val lastRebindMs: Long = 0L,
    val lastRefreshMs: Long = 0L, val lastFailoverMs: Long = 0L,
    val failoverAttempts: Int = 0,
    val roamGraceUntilMs: Long = 0L, val connectedSinceMs: Long = 0L, val lastKeyCheckMs: Long = 0L,
)

object TunnelRecoveryLogic {
    const val SUSPEND_DELTA_MS = 5_000L
    const val LONG_SLEEP_REBIND_MS = 180_000L
    const val ROAM_GRACE_MS = 10_000L
    const val REBIND_AFTER_MS = 12_000L
    const val REFRESH_AFTER_MS = 24_000L
    const val FAILOVER_AFTER_MS = 38_000L
    const val MAX_FAILOVER_INTERVAL_MS = 300_000L
    const val HANDSHAKE_STALE_S = 210L
    const val FAILURE_COOLDOWN_MS = 10 * 60_000L
    const val KEY_ROTATION_CHECK_INTERVAL_MS = 10 * 60_000L
    const val FEED_UPDATE_STABLE_DELAY_MS = 25_000L
    const val FEED_UPDATE_INTERVAL_MS = 24 * 60 * 60_000L
    const val FEED_RETRY_BACKOFF_MS = 4 * 60 * 60_000L
    const val SUB_REFRESH_INTERVAL_MS = 12 * 60 * 60_000L
    const val SUB_RETRY_BACKOFF_MS = 2 * 60 * 60_000L

    private val PREFERRED_HUBS = listOf("DE", "NL", "FI", "SE", "CH", "AT", "PL", "FR", "GB", "US")
    private val COMPATIBLE_PROTOCOLS = setOf("awg", "amneziawg", "wireguard", "wg")
    private val NON_RETRYABLE_ERRORS = setOf(
        "vpn_prepare_required", "private_dns_required", "captcha_required", "subscription_expired",
        "no_active_config", "missing_subscription_key", "client_update_required", "update_required",
        "service_destroyed", "validation", "unauthorized", "forbidden",
    )

    fun parseWatchdogJson(raw: String): WatchdogSample {
        val trimmed = raw.trim()
        if (!trimmed.startsWith("{")) return WatchdogSample()
        val obj = runCatching { SubscriptionJson.parseObject(trimmed) }.getOrNull() ?: return WatchdogSample()
        fun toLong(v: Any?): Long = when (v) { is Number -> v.toLong(); is String -> v.trim().toLongOrNull() ?: 0L; else -> 0L }
        val hs = toLong(obj["last_handshake_epoch_s"]).takeIf { it > 0L } ?: toLong(obj["last_handshake_s"])
        return WatchdogSample(obj["active"] == true, toLong(obj["tx_bytes"]).coerceAtLeast(0L), toLong(obj["rx_bytes"]).coerceAtLeast(0L), hs.coerceAtLeast(0L))
    }

    fun onNetworkChanged(state: RecoveryState, nowMonotonicMs: Long): RecoveryState =
        state.copy(unansweredTxTicks = 0, stallStartedMs = 0L, failoverAttempts = 0, roamGraceUntilMs = maxOf(state.roamGraceUntilMs, nowMonotonicMs + ROAM_GRACE_MS))

    fun onTunnelSessionStarted(prev: RecoveryState, preserveRecovery: Boolean): RecoveryState =
        if (!preserveRecovery) RecoveryState(lastKeyCheckMs = prev.lastKeyCheckMs)
        else prev.copy(prevTxBytes = -1L, prevRxBytes = -1L, prevMonotonicMs = -1L, prevBoottimeMs = -1L, lastHandshakeEpochS = 0L, unansweredTxTicks = 0)

    fun hasFreshTrafficOrHandshake(prev: RecoveryState, sample: WatchdogSample, isInitialConnect: Boolean): Boolean =
        if (isInitialConnect) sample.lastHandshakeEpochS > 0L || sample.rxBytes > 0L
        else (prev.prevRxBytes >= 0L && sample.rxBytes > prev.prevRxBytes) ||
            (sample.lastHandshakeEpochS > prev.lastHandshakeEpochS && sample.lastHandshakeEpochS > 0L)

    fun isConfigFailureRetryable(kind: ConfigErrorKind, message: String): Boolean = when (kind) {
        ConfigErrorKind.SUBSCRIPTION_EXPIRED, ConfigErrorKind.UPDATE_REQUIRED, ConfigErrorKind.VALIDATION -> false
        else -> isAutoRetryableError(message)
    }

    fun isAutoRetryableError(reason: String): Boolean {
        val norm = reason.trim().lowercase(Locale.ROOT)
        if (norm.isEmpty()) return true
        if (norm in NON_RETRYABLE_ERRORS) return false
        return !norm.contains("captcha") && !norm.contains("expired") && !norm.contains("private_dns") &&
            !norm.contains("update_required") && !norm.contains("update is required") && !norm.startsWith("geo_bind_failed")
    }

    fun evaluateTick(
        state: RecoveryState, sample: WatchdogSample, uiState: VpnConnectionState,
        nowMonotonicMs: Long, nowBoottimeMs: Long, nowEpochS: Long,
        canAutoRefresh: Boolean, canFailover: Boolean, hasPhysicalNetwork: Boolean, keyExpiringSoon: Boolean,
    ): Pair<RecoveryState, RecoveryAction> {
        val suspendDelta = if (state.prevMonotonicMs >= 0L && state.prevBoottimeMs >= 0L)
            (nowBoottimeMs - state.prevBoottimeMs) - (nowMonotonicMs - state.prevMonotonicMs) else 0L
        val base = state.copy(
            prevTxBytes = sample.txBytes, prevRxBytes = sample.rxBytes,
            prevMonotonicMs = nowMonotonicMs, prevBoottimeMs = nowBoottimeMs,
            lastHandshakeEpochS = maxOf(state.lastHandshakeEpochS, sample.lastHandshakeEpochS),
            connectedSinceMs = if (uiState == VpnConnectionState.CONNECTED && state.connectedSinceMs == 0L) nowMonotonicMs else state.connectedSinceMs,
        )
        if (suspendDelta >= SUSPEND_DELTA_MS) {
            val wake = base.copy(unansweredTxTicks = 0, stallStartedMs = 0L, roamGraceUntilMs = maxOf(base.roamGraceUntilMs, nowMonotonicMs + ROAM_GRACE_MS))
            val act = if (hasPhysicalNetwork && suspendDelta >= LONG_SLEEP_REBIND_MS && uiState == VpnConnectionState.CONNECTED) RecoveryAction.PROACTIVE_REBIND else RecoveryAction.NONE
            return wake to act
        }
        if (!hasPhysicalNetwork) return base.copy(unansweredTxTicks = 0, stallStartedMs = 0L) to RecoveryAction.NONE

        val rxAdvanced = state.prevRxBytes >= 0L && sample.rxBytes > state.prevRxBytes
        val hsAdvanced = sample.lastHandshakeEpochS > state.lastHandshakeEpochS && sample.lastHandshakeEpochS > 0L
        if (rxAdvanced || hsAdvanced) {
            return checkKeyRotation(base.copy(unansweredTxTicks = 0, stallStartedMs = 0L, failoverAttempts = 0), uiState, nowMonotonicMs, canAutoRefresh, keyExpiringSoon)
        }
        if (nowMonotonicMs < base.roamGraceUntilMs) return base to RecoveryAction.NONE

        val connecting = uiState == VpnConnectionState.CONNECTING || uiState == VpnConnectionState.RECONNECTING
        val txAdvanced = state.prevTxBytes >= 0L && sample.txBytes > state.prevTxBytes
        val hsStale = sample.lastHandshakeEpochS > 0L && nowEpochS > 0L && (nowEpochS - sample.lastHandshakeEpochS) >= HANDSHAKE_STALE_S
        var ticks = base.unansweredTxTicks
        var stallStart = base.stallStartedMs
        if (connecting) {
            if (sample.lastHandshakeEpochS <= 0L && sample.rxBytes <= 0L) {
                if (stallStart == 0L) stallStart = nowMonotonicMs
            } else if (txAdvanced) {
                ticks += 1
                if (ticks >= 2 && stallStart == 0L) stallStart = nowMonotonicMs
            }
        } else if (uiState == VpnConnectionState.CONNECTED && txAdvanced) {
            ticks += 1
            if ((ticks >= 2 || hsStale) && stallStart == 0L) stallStart = nowMonotonicMs
        }
        val tracked = base.copy(unansweredTxTicks = ticks, stallStartedMs = stallStart)
        if (stallStart == 0L) return checkKeyRotation(tracked, uiState, nowMonotonicMs, canAutoRefresh, keyExpiringSoon)

        val stalledFor = nowMonotonicMs - stallStart
        val failoverWait = (FAILOVER_AFTER_MS shl tracked.failoverAttempts.coerceAtMost(3)).coerceAtMost(MAX_FAILOVER_INTERVAL_MS)
        return when {
            stalledFor >= FAILOVER_AFTER_MS && canFailover && (tracked.lastFailoverMs == 0L || nowMonotonicMs - tracked.lastFailoverMs >= failoverWait) ->
                tracked.copy(lastFailoverMs = nowMonotonicMs, failoverAttempts = tracked.failoverAttempts + 1) to RecoveryAction.FAILOVER_COUNTRY
            stalledFor >= REFRESH_AFTER_MS && canAutoRefresh && (tracked.lastRefreshMs == 0L || nowMonotonicMs - tracked.lastRefreshMs >= FAILOVER_AFTER_MS) ->
                tracked.copy(lastRefreshMs = nowMonotonicMs) to RecoveryAction.REFRESH_CONFIG
            stalledFor >= REBIND_AFTER_MS && (tracked.lastRebindMs == 0L || nowMonotonicMs - tracked.lastRebindMs >= REBIND_AFTER_MS) ->
                tracked.copy(lastRebindMs = nowMonotonicMs) to RecoveryAction.REBIND
            else -> tracked to RecoveryAction.NONE
        }
    }

    private fun checkKeyRotation(state: RecoveryState, uiState: VpnConnectionState, nowMs: Long, canAutoRefresh: Boolean, keyExpiringSoon: Boolean): Pair<RecoveryState, RecoveryAction> {
        if (uiState == VpnConnectionState.CONNECTED && canAutoRefresh && keyExpiringSoon &&
            (state.lastKeyCheckMs == 0L || nowMs - state.lastKeyCheckMs >= KEY_ROTATION_CHECK_INTERVAL_MS)
        ) return state.copy(lastKeyCheckMs = nowMs) to RecoveryAction.ROTATE_KEY
        return state to RecoveryAction.NONE
    }

    fun pickBestCountry(servers: List<ServerItem>, favorites: Set<String>, excludeCodes: Set<String> = emptySet(), failedUntilMs: Map<String, Long> = emptyMap(), nowMs: Long = 0L): String? {
        val compat = servers.filter { !it.isMyProfile && it.code.isNotBlank() && (it.protocols.isEmpty() || it.protocols.any { p -> p.trim().lowercase(Locale.ROOT) in COMPATIBLE_PROTOCOLS }) }
        if (compat.isEmpty()) return null
        val excl = excludeCodes.map { it.trim().uppercase(Locale.ROOT) }.toSet()
        val favs = favorites.map { it.trim().uppercase(Locale.ROOT) }.toSet()
        val cooled = failedUntilMs.entries.filter { it.value > nowMs }.map { it.key.trim().uppercase(Locale.ROOT) }.toSet()
        fun rank(item: ServerItem): List<Int> {
            val c = item.code.trim().uppercase(Locale.ROOT)
            val lat = item.latencyMs?.takeIf { it > 0 } ?: Int.MAX_VALUE
            return listOf(if (c in favs) 0 else 1, if (lat < Int.MAX_VALUE) 0 else 1, lat, PREFERRED_HUBS.indexOf(c).let { if (it >= 0) it else PREFERRED_HUBS.size })
        }
        val cmp = Comparator<ServerItem> { a, b ->
            val ra = rank(a); val rb = rank(b)
            for (i in ra.indices) { val d = ra[i].compareTo(rb[i]); if (d != 0) return@Comparator d }
            a.code.compareTo(b.code, ignoreCase = true)
        }
        val fresh = compat.filter { val c = it.code.trim().uppercase(Locale.ROOT); c !in excl && c !in cooled }
        if (fresh.isNotEmpty()) return fresh.minWithOrNull(cmp)?.code
        val nonExcl = compat.filter { it.code.trim().uppercase(Locale.ROOT) !in excl }
        return if (nonExcl.isNotEmpty()) nonExcl.minByOrNull { failedUntilMs[it.code.trim().uppercase(Locale.ROOT)] ?: 0L }?.code else compat.minWithOrNull(cmp)?.code
    }

    fun reconnectBackoffMs(attempt: Int): Long = when { attempt <= 0 -> 2_000L; attempt == 1 -> 5_000L; attempt == 2 -> 12_000L; else -> 30_000L }

    fun shouldAutoUpdateFeeds(nowMs: Long, connectedSinceMs: Long, lastSuccessMs: Long, lastAttemptMs: Long): Boolean {
        val okMs = if (lastSuccessMs > nowMs) 0L else lastSuccessMs
        val tryMs = if (lastAttemptMs > nowMs) 0L else lastAttemptMs
        return connectedSinceMs > 0L && nowMs - connectedSinceMs >= FEED_UPDATE_STABLE_DELAY_MS &&
            (okMs <= 0L || nowMs - okMs >= FEED_UPDATE_INTERVAL_MS) &&
            (tryMs <= 0L || nowMs - tryMs >= FEED_RETRY_BACKOFF_MS)
    }

    fun shouldAutoRefreshSubscription(nowMs: Long, lastSuccessMs: Long, lastAttemptMs: Long): Boolean {
        val okMs = if (lastSuccessMs > nowMs) 0L else lastSuccessMs
        val tryMs = if (lastAttemptMs > nowMs) 0L else lastAttemptMs
        return (okMs <= 0L || nowMs - okMs >= SUB_REFRESH_INTERVAL_MS) &&
            (tryMs <= 0L || nowMs - tryMs >= SUB_RETRY_BACKOFF_MS)
    }
}
