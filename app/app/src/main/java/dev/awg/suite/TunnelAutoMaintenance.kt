package dev.awg.suite

import android.content.Context
import android.util.Log
import dev.awg.suite.ui.FilterFeedUpdater
import dev.awg.suite.ui.ProtectionStore
import java.util.concurrent.atomic.AtomicBoolean

object TunnelAutoMaintenance {
    private const val TAG = "AWGVPN"
    private const val PREFS = "awg_auto_state"
    private val inFlight = AtomicBoolean(false)

    fun maybeRun(
        ctx: Context,
        connectedSinceEpochMs: Long,
        hasPremiumKey: Boolean,
        isStillConnected: () -> Boolean,
        refreshSubscription: () -> Boolean,
    ) {
        val now = System.currentTimeMillis()
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val needFeeds = TunnelRecoveryLogic.shouldAutoUpdateFeeds(
            nowMs = now,
            connectedSinceMs = connectedSinceEpochMs,
            lastSuccessMs = prefs.getLong("feeds_ok_ms", 0L),
            lastAttemptMs = prefs.getLong("feeds_try_ms", 0L),
        )
        val needSub = hasPremiumKey && TunnelRecoveryLogic.shouldAutoRefreshSubscription(
            nowMs = now,
            lastSuccessMs = prefs.getLong("sub_ok_ms", 0L),
            lastAttemptMs = prefs.getLong("sub_try_ms", 0L),
        )
        if (!needFeeds && !needSub) return
        if (!inFlight.compareAndSet(false, true)) return
        val appCtx = ctx.applicationContext ?: ctx
        Thread({
            try {
                if (needFeeds && isStillConnected()) {
                    prefs.edit().putLong("feeds_try_ms", now).apply()
                    val ok = runCatching {
                        FilterFeedUpdater.updateAllFeeds(appCtx, null, ProtectionStore.load(appCtx))
                    }.isSuccess
                    if (ok) {
                        prefs.edit().putLong("feeds_ok_ms", System.currentTimeMillis()).apply()
                        Log.i(TAG, "auto_feeds_updated")
                    }
                }
                if (needSub && isStillConnected()) {
                    prefs.edit().putLong("sub_try_ms", now).apply()
                    val ok = runCatching { refreshSubscription() }.getOrDefault(false)
                    if (ok) {
                        prefs.edit().putLong("sub_ok_ms", System.currentTimeMillis()).apply()
                        Log.i(TAG, "auto_subscription_refreshed")
                    }
                }
            } finally {
                inFlight.set(false)
            }
        }, "awg-auto-maint").apply { isDaemon = true; start() }
    }
}
