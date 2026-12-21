package dev.awg.suite.tile

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import dev.awg.suite.AwgVpnService
import dev.awg.suite.R
import dev.awg.suite.storage.FilesDirIpc

class AwgTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        val desiredActive = readDesiredActive()
        syncTile(desiredActive)
    }

    override fun onClick() {
        super.onClick()
        val nextActive = !readDesiredActive()
        FilesDirIpc.fromFilesDir(filesDir).writeText(
            STATE_KEY,
            if (nextActive) STATE_ACTIVE else STATE_INACTIVE,
        )
        syncTile(nextActive)
        val intent = Intent(this, AwgVpnService::class.java).setAction(AwgVpnService.ACTION_TILE_TOGGLE)
        startForegroundService(intent)
        Log.i(TAG, "tile_click desired_active=$nextActive")
    }

    private fun readDesiredActive(): Boolean =
        FilesDirIpc.fromFilesDir(filesDir).readText(STATE_KEY) == STATE_ACTIVE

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
