package dev.awg.suite.dns

import dev.awg.suite.AwgCoreBridge
import dev.awg.suite.ctrl.CtrlStatus
import dev.awg.suite.ctrl.VpnPathState
import dev.awg.suite.storage.FilesDirIpc
import java.io.File

interface ResolverBackend {
    fun setProtectCallback(protector: Any?)
    fun resolverInit(stateDir: String, rootKeyPath: String, tlsBundlePath: String, disableIpv6: Boolean, compactCache: Boolean): Int
    fun resolverResolveWire(queryWire: ByteArray): ByteArray
    fun resolverQueryForTest(qname: String, qtype: Int, netHandle: Long, overrideBundle: String, overrideHostPort: String): String
    fun resolverStatusJson(): String
    fun resolverShutdown()
    fun onNetworkChanged(netHandle: Long) {}
    fun tunnelStart(tunFd: Int, uapi: String, netHandle: Long, splitMode: String): Int = -1
    fun tunnelStop() {}
    fun netstackStatsJson(): String = "{\"active\":false,\"mtu\":1280,\"mss_clamp\":1240,\"protected_fds\":0,\"setsocknetwork_skipped\":true,\"resolver_flush_count\":0,\"path_changes\":0}"
}

object JniResolverBackend : ResolverBackend {
    override fun setProtectCallback(protector: Any?) = AwgCoreBridge.nativeSetProtectCallback(protector)
    override fun resolverInit(stateDir: String, rootKeyPath: String, tlsBundlePath: String, disableIpv6: Boolean, compactCache: Boolean) =
        AwgCoreBridge.nativeResolverInit(stateDir, rootKeyPath, tlsBundlePath, disableIpv6, compactCache)
    override fun resolverResolveWire(queryWire: ByteArray) = AwgCoreBridge.nativeResolverResolveWire(queryWire)
    override fun resolverQueryForTest(qname: String, qtype: Int, netHandle: Long, overrideBundle: String, overrideHostPort: String) =
        AwgCoreBridge.nativeResolverQueryForTest(qname, qtype, netHandle, overrideBundle, overrideHostPort)
    override fun resolverStatusJson() = AwgCoreBridge.nativeResolverStatusJson()
    override fun resolverShutdown() = AwgCoreBridge.nativeResolverShutdown()
    override fun onNetworkChanged(netHandle: Long) = AwgCoreBridge.nativeOnNetworkChanged(netHandle)
    override fun tunnelStart(tunFd: Int, uapi: String, netHandle: Long, splitMode: String) =
        AwgCoreBridge.nativeTunnelStart(tunFd, uapi, netHandle, splitMode)
    override fun tunnelStop() = AwgCoreBridge.nativeTunnelStop()
    override fun netstackStatsJson() = AwgCoreBridge.nativeNetstackStatsJson()
}

data class StatusSnapshot(
    val initialized: Boolean = false, val pinning: String = "system", val dnssec: String = "enforcing",
    val compactCache: Boolean = false, val tunnelActive: Boolean = false, val netHandle: Long = 0L,
)

object ResolverRuntime {
    private var snap = StatusSnapshot()
    @Synchronized fun snapshot(): StatusSnapshot = snap
    @Synchronized fun activeNetHandle(): Long = snap.netHandle
    @Synchronized fun setTunnelActive(active: Boolean, netHandle: Long = snap.netHandle) { snap = snap.copy(tunnelActive = active, netHandle = netHandle) }
    fun onNetworkChanged(netHandle: Long, backend: ResolverBackend = JniResolverBackend) {
        synchronized(this) { snap = snap.copy(netHandle = netHandle) }
        backend.onNetworkChanged(netHandle)
    }

    fun start(
        filesDir: File, rootKeyBytes: ByteArray, tlsBundlePath: String = "", disableIpv6: Boolean = true,
        compactCache: Boolean = false, netHandle: Long = 0L, protector: Any? = null,
        backend: ResolverBackend = JniResolverBackend, fileOps: FilesDirIpc.FileOps = FilesDirIpc.AndroidFileOps, tunnelActive: Boolean = false,
    ): Int {
        val stateDir = File(filesDir, "state")
        val rootKeyFile = File(stateDir, "root.key")
        if (!rootKeyFile.isFile || rootKeyFile.length() == 0L) FilesDirIpc(stateDir, fileOps).writeBytes("root.key", rootKeyBytes)
        if (tlsBundlePath.isEmpty()) runCatching { SystemCaBundleExporter.exportToStateDir(filesDir, fileOps) }
        if (protector != null) backend.setProtectCallback(protector)
        if (netHandle != 0L) backend.onNetworkChanged(netHandle)
        val rc = backend.resolverInit(stateDir.absolutePath, rootKeyFile.absolutePath, tlsBundlePath, disableIpv6, compactCache)
        synchronized(this) {
            if (rc == 0) {
                val st = backend.resolverStatusJson()
                val pin = jsonStr(st, "pinning")?.takeIf { it != "none" } ?: if (tlsBundlePath.isEmpty()) "system" else "pinned"
                snap = StatusSnapshot(true, pin, jsonStr(st, "dnssec") ?: "enforcing", compactCache, tunnelActive, netHandle)
            } else snap = StatusSnapshot()
        }
        return rc
    }

    fun queryForTest(
        filesDir: File, rootKeyBytes: ByteArray, qname: String, qtype: Int = 1, netHandle: Long = 0L,
        overrideBundle: String = "", overrideHostPort: String = "", disableIpv6: Boolean = true, compactCache: Boolean = false,
        backend: ResolverBackend = JniResolverBackend, fileOps: FilesDirIpc.FileOps = FilesDirIpc.AndroidFileOps,
    ): String {
        if (!snapshot().initialized) start(filesDir, rootKeyBytes, "", disableIpv6, compactCache, netHandle, null, backend, fileOps)
        val raw = backend.resolverQueryForTest(qname, qtype, netHandle, overrideBundle, overrideHostPort).replace("\r", "").replace("\n", "")
        synchronized(this) {
            val nextDnssec = if (overrideHostPort.isEmpty()) jsonStr(raw, "dnssec") ?: snap.dnssec else snap.dnssec
            snap = snap.copy(pinning = jsonStr(raw, "pinning")?.takeIf { it != "none" } ?: snap.pinning, dnssec = nextDnssec)
        }
        return raw
    }

    fun stop(backend: ResolverBackend = JniResolverBackend) { backend.resolverShutdown(); synchronized(this) { snap = StatusSnapshot() } }

    fun currentCtrlStatus(context: android.content.Context? = null): CtrlStatus {
        val s = snapshot()
        val tetherLabel = dev.awg.suite.tether.TetherRuntime.currentStatusLabel(context)
        if (!s.initialized && !s.tunnelActive) return CtrlStatus.defaultStatus().copy(tether = tetherLabel)
        return CtrlStatus.defaultStatus().copy(
            tunnelActive = s.tunnelActive, vpnPathState = if (s.tunnelActive) VpnPathState.IN_PATH else VpnPathState.DOWN,
            pinning = s.pinning, dnssec = s.dnssec, tether = tetherLabel,
        )
    }

    private fun jsonStr(json: String, key: String): String? = Regex("\"$key\"\\s*:\\s*\"([^\"]+)\"").find(json)?.groupValues?.getOrNull(1)
}
