package dev.awg.suite

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.provider.Settings
import dev.awg.suite.ui.ProtectionStore
import dev.awg.suite.ui.SettingsStore

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED) return
        val appCtx = context.applicationContext ?: context
        val alwaysOn = runCatching {
            Settings.Secure.getString(appCtx.contentResolver, "always_on_vpn_app") == appCtx.packageName
        }.getOrDefault(false)
        val autostart = SettingsStore.load(appCtx).autostartEnabled || alwaysOn
        val killSwitch = ProtectionStore.load(appCtx).killSwitch
        if (!autostart && !killSwitch) return
        if (VpnService.prepare(appCtx) != null) return
        val action = if (autostart) AwgVpnService.ACTION_UI_CONNECT else AwgVpnService.ACTION_KILL_SWITCH_CHANGED
        runCatching {
            appCtx.startForegroundService(Intent(appCtx, AwgVpnService::class.java).apply { this.action = action })
        }
    }
}
