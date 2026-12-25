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
        val act = intent?.action ?: return
        val isBoot = act == Intent.ACTION_BOOT_COMPLETED
        val isReplaced = act == Intent.ACTION_MY_PACKAGE_REPLACED
        if (!isBoot && !isReplaced) return
        val appCtx = context.applicationContext ?: context
        val autoPrefs = appCtx.getSharedPreferences("awg_auto_state", Context.MODE_PRIVATE)
        val alwaysOn = runCatching {
            Settings.Secure.getString(appCtx.contentResolver, "always_on_vpn_app") == appCtx.packageName
        }.getOrDefault(false)
        val autostart = (isBoot && SettingsStore.load(appCtx).autostartEnabled) ||
            alwaysOn ||
            (isReplaced && autoPrefs.getBoolean("desired_connected", false))
        if (isBoot && !autostart) autoPrefs.edit().putBoolean("desired_connected", false).apply()
        val killSwitch = ProtectionStore.load(appCtx).killSwitch
        if (!autostart && !killSwitch) return
        if (VpnService.prepare(appCtx) != null) return
        val action = if (autostart) AwgVpnService.ACTION_UI_CONNECT else AwgVpnService.ACTION_KILL_SWITCH_CHANGED
        runCatching {
            appCtx.startForegroundService(Intent(appCtx, AwgVpnService::class.java).apply { this.action = action })
        }
    }
}
