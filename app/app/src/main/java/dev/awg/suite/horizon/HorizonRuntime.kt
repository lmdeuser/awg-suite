package dev.awg.suite.horizon

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import dev.awg.suite.AwgCoreBridge
import dev.awg.suite.dns.ResolverRuntime
import dev.awg.suite.ui.SettingsStore
import java.io.File
import java.net.Inet4Address
import java.net.Inet6Address
import java.nio.file.Files

object HorizonRuntime {
    private const val MAX_PROFILE_BYTES = 64 * 1024
    @Volatile private var trackedPhysicalNetworks: List<Network> = emptyList()

    fun updatePhysicalNetworks(networks: Collection<Network>) {
        trackedPhysicalNetworks = networks.toList()
    }

    fun loadProfilesBundle(filesDir: File): String {
        val dir = File(filesDir, "horizons.d")
        if (!dir.isDirectory) return ""
        val files = dir.listFiles()?.filter { it.isFile && it.name.endsWith(".conf") }?.sortedBy { it.name } ?: return ""
        val sb = StringBuilder()
        for (file in files) {
            if (runCatching { Files.isSymbolicLink(file.toPath()) }.getOrDefault(true)) continue
            if (file.length() <= 0L || file.length() > MAX_PROFILE_BYTES) continue
            val body = runCatching { file.readText(Charsets.UTF_8) }.getOrNull() ?: continue
            val stem = file.name.removeSuffix(".conf").ifBlank { "home" }
            sb.append("===HORIZON:").append(stem).append("===\n")
            sb.append(body)
            if (!body.endsWith('\n')) sb.append('\n')
        }
        return sb.toString()
    }

    fun formatUplinkLine(
        iface: String,
        isPrimary: Boolean,
        gw4: String,
        gw6: String,
        localIps: List<String>,
    ): String = "$iface|${if (isPrimary) "1" else "0"}|$gw4|$gw6|${localIps.joinToString(",")}"

    fun collectUplinks(
        ctx: Context,
        extraPhysicalNetworks: List<Network> = emptyList(),
    ): Pair<String, Long> {
        val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return "" to 0L
        val ordered = LinkedHashMap<Long, Network>()
        val active = cm.activeNetwork
        if (active != null) {
            val caps = cm.getNetworkCapabilities(active)
            if (caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            ) {
                ordered[active.networkHandle] = active
            }
        }
        for (net in extraPhysicalNetworks + trackedPhysicalNetworks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            ) {
                ordered.putIfAbsent(net.networkHandle, net)
            }
        }
        val sb = StringBuilder()
        var primaryNh = 0L
        var idx = 0
        for ((nh, net) in ordered) {
            val lp = cm.getLinkProperties(net) ?: continue
            val iface = lp.interfaceName?.trim().orEmpty().ifEmpty { "net$idx" }
            val localIps = ArrayList<String>()
            for (la in lp.linkAddresses) {
                val addr = la.address ?: continue
                if (addr.isLoopbackAddress || addr.isLinkLocalAddress) continue
                val host = addr.hostAddress?.substringBefore('%').orEmpty()
                if (host.isNotEmpty()) localIps.add("$host/${la.prefixLength}")
            }
            var gw4 = ""
            var gw6 = ""
            for (route in lp.routes) {
                if (!route.isDefaultRoute) continue
                val gw = route.gateway ?: continue
                val host = gw.hostAddress?.substringBefore('%').orEmpty()
                if (gw is Inet4Address && gw4.isEmpty()) gw4 = host
                else if (gw is Inet6Address && gw6.isEmpty()) gw6 = host
            }
            if (localIps.isEmpty() && gw4.isEmpty() && gw6.isEmpty()) continue
            val isPrimary = (primaryNh == 0L)
            if (isPrimary) primaryNh = nh
            sb.append(formatUplinkLine(iface, isPrimary, gw4, gw6, localIps)).append('\n')
            idx++
        }
        return sb.toString() to primaryNh
    }

    fun evaluateLive(
        ctx: Context,
        autoHomeHorizon: Boolean = true,
        timeoutMs: Int = 3000,
        physicalNetHandle: Long = 0L,
        extraPhysicalNetworks: List<Network> = emptyList(),
    ): String {
        val profiles = loadProfilesBundle(ctx.filesDir)
        val (uplinks, discoveredNh) = collectUplinks(ctx, extraPhysicalNetworks)
        val effNh = when {
            physicalNetHandle != 0L -> physicalNetHandle
            discoveredNh != 0L -> discoveredNh
            else -> ResolverRuntime.activeNetHandle()
        }
        return AwgCoreBridge.nativeHorizonEvaluateJson(profiles, uplinks, effNh, autoHomeHorizon, timeoutMs)
    }

    fun isTrustedJson(json: String): Boolean = SettingsStore.parseObjectSafe(json)["trusted"] == true
    fun isStandbyJson(json: String): Boolean = SettingsStore.parseObjectSafe(json)["standby_home_gateway"] == true
}
