package dev.awg.suite

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.provider.Settings
import dev.awg.suite.ui.SettingsStore

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED) return
        val appCtx = context.applicationContext ?: context
        val alwaysOn = runCatching {
            Settings.Secure.getString(appCtx.contentResolver, "always_on_vpn_app") == appCtx.packageName
        }.getOrDefault(false)
        if (!SettingsStore.load(appCtx).autostartEnabled && !alwaysOn) return
        if (VpnService.prepare(appCtx) != null) return
        runCatching {
            appCtx.startForegroundService(
                Intent(appCtx, AwgVpnService::class.java).apply {
                    action = AwgVpnService.ACTION_UI_CONNECT
                },
            )
        }
    }
}
