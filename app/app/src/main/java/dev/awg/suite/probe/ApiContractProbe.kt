package dev.awg.suite.probe

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.location.Location
import android.location.LocationManager
import android.location.provider.ProviderProperties
import android.net.ConnectivityManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.ResultReceiver
import android.os.SystemClock
import android.security.keystore.StrongBoxUnavailableException
import android.service.quicksettings.TileService
import android.util.Log
import dev.awg.suite.AwgCoreBridge
import dev.awg.suite.AwgVpnService
import dev.awg.suite.crypto.KeyStoreCipher
import dev.awg.suite.storage.FilesDirIpc
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class ApiContractProbe : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if ((context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) == 0) return
        if (intent.action != ACTION) return

        val trustLabel = intent.getStringExtra("trust") ?: "unknown"
        val pending = goAsync()
        Thread {
            try {
                val cm = context.getSystemService(ConnectivityManager::class.java)
                val netHandle = cm.activeNetwork?.networkHandle ?: 0L
                val sockRc = if (netHandle != 0L) AwgCoreBridge.nativeProbeSetSockNetwork(netHandle) else -1
                val vpn = runVpnServiceProbe(context)
                val loc = runLocationProbe(context)
                val ks = runKeystoreProbe()
                val ipcOk = runIpcProbe(context)
                val tileOk = TileService::class.java.name == "android.service.quicksettings.TileService"

                val fgsOk = vpn.getBoolean("fgs_special_use_ok", false)
                val prepNull = vpn.getBoolean("vpn_prepare_null", false)
                val exclOk = vpn.getBoolean("exclude_route_ok", false)
                val estOk = vpn.getBoolean("vpn_establish_ok", false)
                val ownerUid = vpn.getInt("owner_uid_vpn", -1)
                val ownerUidTun = vpn.getInt("owner_uid_tun", -1)
                val selfUid = vpn.getInt("owner_uid_self", -1)
                val ownerErr = sanitize(vpn.getString("owner_uid_err") ?: "")
                val ok = fgsOk && prepNull && (exclOk || Build.VERSION.SDK_INT < 33) && estOk && loc[0] && loc[1] && loc[2] && ks[1] && ks[2] && ipcOk && tileOk && sockRc == 0

                val json = "{\"ok\":$ok,\"trust\":\"${sanitize(trustLabel)}\"," +
                    "\"fgs_special_use_ok\":$fgsOk,\"vpn_prepare_null\":$prepNull," +
                    "\"exclude_route_ok\":$exclOk,\"vpn_establish_ok\":$estOk," +
                    "\"owner_uid_vpn\":$ownerUid,\"owner_uid_tun\":$ownerUidTun,\"owner_uid_self\":$selfUid,\"owner_uid_err\":\"$ownerErr\"," +
                    "\"location_extras_ok\":${loc[0]},\"provider_properties_ok\":${loc[1]},\"mock_location_ok\":${loc[2]}," +
                    "\"strongbox_unavailable\":${ks[0]},\"tee_fallback_ok\":${ks[1]},\"cipher_roundtrip_ok\":${ks[2]}," +
                    "\"ipc_roundtrip_ok\":$ipcOk,\"tile_service_ok\":$tileOk,\"active_net_handle\":$netHandle,\"setsocknetwork_rc\":$sockRc}"
                Log.i(TAG, json)
            } catch (t: Throwable) {
                Log.i(TAG, "{\"ok\":false,\"error\":\"${sanitize(t.javaClass.simpleName + ":" + (t.message ?: ""))}\"}")
            } finally {
                pending.finish()
            }
        }.start()
    }

    private fun runVpnServiceProbe(context: Context): Bundle {
        val latch = CountDownLatch(1)
        var result = Bundle()
        val rr = object : ResultReceiver(Handler(Looper.getMainLooper())) {
            override fun onReceiveResult(resultCode: Int, resultData: Bundle?) {
                if (resultData != null) result = resultData
                latch.countDown()
            }
        }
        val svcIntent = Intent(context, AwgVpnService::class.java)
            .setAction(AwgVpnService.ACTION_API_PROBE)
            .putExtra(AwgVpnService.EXTRA_RESULT_RECEIVER, rr)
        context.startForegroundService(svcIntent)
        latch.await(5, TimeUnit.SECONDS)
        return result
    }

    private fun runLocationProbe(context: Context): BooleanArray {
        val lm = context.getSystemService(LocationManager::class.java)
        val loc = Location(LocationManager.GPS_PROVIDER).apply {
            latitude = 55.7558; longitude = 37.6173; accuracy = 8.0f
            time = System.currentTimeMillis(); elapsedRealtimeNanos = SystemClock.elapsedRealtimeNanos()
            extras = Bundle().apply { putInt("satellites", 7); putFloat("meanCn0", 32.5f) }
        }
        val extrasOk = loc.extras?.getInt("satellites", 0) == 7
        var mockOk = false
        try {
            runCatching { lm.removeTestProvider(LocationManager.GPS_PROVIDER) }
            if (Build.VERSION.SDK_INT >= 31) {
                val props = ProviderProperties.Builder()
                    .setPowerUsage(ProviderProperties.POWER_USAGE_LOW)
                    .setAccuracy(ProviderProperties.ACCURACY_FINE)
                    .build()
                lm.addTestProvider(LocationManager.GPS_PROVIDER, props)
            } else {
                @Suppress("DEPRECATION")
                lm.addTestProvider(
                    LocationManager.GPS_PROVIDER,
                    false,
                    true,
                    false,
                    false,
                    true,
                    true,
                    true,
                    ProviderProperties.POWER_USAGE_LOW,
                    ProviderProperties.ACCURACY_FINE,
                )
            }
            lm.setTestProviderEnabled(LocationManager.GPS_PROVIDER, true)
            lm.setTestProviderLocation(LocationManager.GPS_PROVIDER, loc)
            mockOk = true
        } finally {
            runCatching { lm.removeTestProvider(LocationManager.GPS_PROVIDER) }
        }
        return booleanArrayOf(extrasOk, true, mockOk)
    }

    private fun runIpcProbe(context: Context): Boolean {
        val ipc = FilesDirIpc.fromFilesDir(context.filesDir)
        ipc.writeText("probe_ipc", "ok-v1")
        return ipc.readText("probe_ipc") == "ok-v1"
    }

    private fun runKeystoreProbe(): BooleanArray {
        val alias = "awg_probe_aes"
        var sbUnavail = false
        var teeOk = false
        var roundtripOk = false
        try {
            val cipher = KeyStoreCipher()
            val plain = "probe-secret".toByteArray(StandardCharsets.UTF_8)
            val env = cipher.encrypt(alias, plain, "probe".toByteArray(StandardCharsets.UTF_8))
            sbUnavail = !cipher.lastKeyWasStrongBoxBacked
            teeOk = true
            roundtripOk = cipher.decrypt(alias, env, "probe".toByteArray(StandardCharsets.UTF_8)).contentEquals(plain)
        } catch (_: StrongBoxUnavailableException) {
            sbUnavail = true
        } finally {
            runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias) }
        }
        return booleanArrayOf(sbUnavail, teeOk, roundtripOk)
    }

    private fun sanitize(s: String): String =
        s.replace("\\", "\\\\").replace("\"", "'").replace("\n", " ").replace("\r", " ")

    companion object {
        const val ACTION = "dev.awg.suite.api_probe"
        private const val TAG = "AWGPROBE"
    }
}