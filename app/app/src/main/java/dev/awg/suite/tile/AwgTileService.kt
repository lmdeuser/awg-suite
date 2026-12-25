package dev.awg.suite.tile

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import dev.awg.suite.AwgVpnService
import dev.awg.suite.MainActivity
import dev.awg.suite.R
import dev.awg.suite.VpnConnectionState
import dev.awg.suite.VpnUiState
import dev.awg.suite.storage.FilesDirIpc

class AwgTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        syncTile(isLiveActive())
    }

    override fun onClick() {
        super.onClick()
        val nextActive = !isLiveActive()
        if (nextActive && VpnService.prepare(this) != null) {
            val openMain = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            runCatching {
                if (Build.VERSION.SDK_INT >= 34) {
                    startActivityAndCollapse(PendingIntent.getActivity(this, 0, openMain, PendingIntent.FLAG_IMMUTABLE))
                } else {
                    startActivityAndCollapseLegacy(openMain)
                }
            }
            return
        }
        FilesDirIpc.fromFilesDir(filesDir).writeText(
            STATE_KEY,
            if (nextActive) STATE_ACTIVE else STATE_INACTIVE,
        )
        syncTile(nextActive)
        val intent = Intent(this, AwgVpnService::class.java).setAction(AwgVpnService.ACTION_TILE_TOGGLE)
        runCatching { startForegroundService(intent) }
        Log.i(TAG, "tile_click desired_active=$nextActive")
    }

    @Suppress("DEPRECATION", "StartActivityAndCollapseDeprecated")
    private fun startActivityAndCollapseLegacy(intent: Intent) {
        startActivityAndCollapse(intent)
    }

    private fun isLiveActive(): Boolean {
        val st = VpnUiState.snapshot().state
        return st == VpnConnectionState.CONNECTED || st == VpnConnectionState.CONNECTING || st == VpnConnectionState.RECONNECTING
    }

    private fun syncTile(active: Boolean) {
        val tile = qsTile ?: return
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(R.string.awg_tile_label)
        tile.updateTile()
    }

    companion object {
        const val STATE_KEY = "tile_desired_state"
        const val STATE_ACTIVE = "active"
        const val STATE_INACTIVE = "inactive"
        private const val TAG = "AWGTILE"

        fun syncState(context: Context, active: Boolean) {
            val appCtx = context.applicationContext ?: context
            runCatching {
                FilesDirIpc.fromFilesDir(appCtx.filesDir).writeText(
                    STATE_KEY,
                    if (active) STATE_ACTIVE else STATE_INACTIVE,
                )
            }
            runCatching {
                requestListeningState(appCtx, ComponentName(appCtx, AwgTileService::class.java))
            }
        }
    }
}
