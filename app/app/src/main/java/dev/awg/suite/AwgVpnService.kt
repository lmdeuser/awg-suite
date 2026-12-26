package dev.awg.suite

import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.ResultReceiver
import android.os.SystemClock
import android.system.OsConstants
import android.util.Log
import dev.awg.suite.ctrl.GatewayOpOutcome
import dev.awg.suite.ctrl.SubCtrlHandler
import dev.awg.suite.dns.ResolverRuntime
import dev.awg.suite.gateway.GatewayConfig
import dev.awg.suite.gateway.GatewayConfigStore
import dev.awg.suite.gateway.GatewaySecretKind
import dev.awg.suite.gateway.GatewayTransport
import dev.awg.suite.gateway.SocketProtector
import dev.awg.suite.gateway.subscription.ServerItem
import dev.awg.suite.gateway.subscription.SubscriptionAuth
import dev.awg.suite.gateway.subscription.SubscriptionClient
import dev.awg.suite.gateway.subscription.SubscriptionRuntime
import dev.awg.suite.gateway.subscription.SubscriptionSwitchController
import dev.awg.suite.gateway.subscription.SubscriptionUiStore
import dev.awg.suite.gateway.subscription.X25519KeyPair
import dev.awg.suite.geo.GeoPlaces
import dev.awg.suite.profile.ProfileImporter
import dev.awg.suite.profile.ProfileMetadata
import dev.awg.suite.storage.FilesDirIpc
import dev.awg.suite.tile.AwgTileService
import dev.awg.suite.ui.AppRouteMode
import dev.awg.suite.ui.ProtectionStore
import dev.awg.suite.ui.RoutesStore
import dev.awg.suite.ui.SettingsStore
import java.io.Closeable
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class AwgVpnService : VpnService() {
    private data class PauseSnapshot(
        val uapi: String,
        val splitMode: String,
        val tlsBundle: String,
        val disableIpv6: Boolean,
        val countryCode: String,
        val tunnelDns: String,
        val iface: IfaceParams,
    )

    @Volatile private var tunFd: Closeable? = null
    @Volatile private var nativeTunnelActive: Boolean = false
    @Volatile private var standbyDirectActive: Boolean = false
    @Volatile private var lastTunnelSnapshot: PauseSnapshot? = null
    @Volatile private var pauseSnapshot: PauseSnapshot? = null
    private val pauseResumeRunnable = Runnable {
        if (!destroyed) {
            handlePauseResume(lastStartId)
        }
    }
    @Volatile private var killSwitchTunnel: Boolean = false
    @Volatile private var tunnelEstablishing: Boolean = false
    @Volatile private var destroyed: Boolean = false
    private val socketProtector = SocketProtector(
        vpnProtect = { fd -> super.protect(fd) },
        isTunnelOrKillSwitchActive = { tunFd != null || nativeTunnelActive || standbyDirectActive || killSwitchTunnel || tunnelEstablishing },
        resolveUid = { proto, srcIp, srcPort, dstIp, dstPort ->
            resolveFlowOwnerUid(proto, srcIp, srcPort, dstIp, dstPort)
        },
    )

    private fun resolveFlowOwnerUid(
        proto: Int,
        srcIp: Int,
        srcPort: Int,
        dstIp: Int,
        dstPort: Int,
    ): Int {
        val osProto = when (proto) {
            6 -> OsConstants.IPPROTO_TCP
            17 -> OsConstants.IPPROTO_UDP
            else -> return -1
        }
        if (srcPort !in 1..65535 || dstPort !in 1..65535) return -1
        val cm = getSystemService(ConnectivityManager::class.java) ?: return -1
        return runCatching {
            val srcAddr = InetAddress.getByAddress(
                byteArrayOf(
                    ((srcIp ushr 24) and 0xFF).toByte(),
                    ((srcIp ushr 16) and 0xFF).toByte(),
                    ((srcIp ushr 8) and 0xFF).toByte(),
                    (srcIp and 0xFF).toByte(),
                ),
            )
            val dstAddr = InetAddress.getByAddress(
                byteArrayOf(
                    ((dstIp ushr 24) and 0xFF).toByte(),
                    ((dstIp ushr 16) and 0xFF).toByte(),
                    ((dstIp ushr 8) and 0xFF).toByte(),
                    (dstIp and 0xFF).toByte(),
                ),
            )
            cm.getConnectionOwnerUid(
                osProto,
                InetSocketAddress(srcAddr, srcPort),
                InetSocketAddress(dstAddr, dstPort),
            )
        }.getOrDefault(-1)
    }
    private val uiSvcExec = java.util.concurrent.Executors.newSingleThreadExecutor()
    private val statsExec = java.util.concurrent.Executors.newSingleThreadExecutor()
    private val subOpExec = java.util.concurrent.Executors.newSingleThreadExecutor()
    private val connectGen = AtomicInteger(0)
    private val activeOps = AtomicInteger(0)
    private val netLock = Any()
    private val subLock = Any()
    private val tunnelLock = Any()
    @Volatile private var connectingStartedMs: Long = 0L
    @Volatile private var lastRebindMs: Long = 0L
    @Volatile private var captchaLeaseUntilMs: Long = 0L
    @Volatile private var activeNotificationText: String = "Tunnel standby"
    @Volatile private var recoveryState = RecoveryState()
    @Volatile private var connectedSinceEpochMs: Long = 0L
    @Volatile private var waitingForNetwork: Boolean = false
    @Volatile private var reconnectAttempt: Int = 0
    @Volatile private var lastStartId: Int = 0
    @Volatile private var desiredConnectedMem: Boolean? = null
    private val autoStateLock = Any()
    private val recoveryInFlight = AtomicBoolean(false)
    private val failedCountryCooldowns = ConcurrentHashMap<String, Long>()
    private var subRuntime: SubscriptionRuntime? = null
    private var subRuntimeKey: String = ""
    private val physicalNetworks = LinkedHashMap<Long, Network>()
    private var currentPhysicalNetHandle: Long = 0L
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    private val statsHandler = Handler(Looper.getMainLooper())
    @Volatile private var statsTickerRunning = false
    @Volatile private var statsTickGen = 0
    @Volatile private var statsTickSid = 0
    private val statsSessionId = AtomicInteger(0)
    private val autoReconnectRunnable = Runnable {
        if (destroyed || !isDesiredConnected() || nativeTunnelActive || activeOps.get() > 0) return@Runnable
        val nh = synchronized(netLock) { currentPhysicalNetHandle }
        if (nh == 0L) {
            waitingForNetwork = true
            VpnUiState.setState(VpnConnectionState.RECONNECTING)
            updateNotification("Waiting for network...")
            return@Runnable
        }
        Log.i(TAG, "auto_reconnect attempt=$reconnectAttempt net_handle=$nh")
        handleUiConnect(Intent(this, AwgVpnService::class.java).apply { action = ACTION_UI_CONNECT }, lastStartId)
    }
    private val statsTicker = object : Runnable {
        override fun run() {
            val gen = statsTickGen
            val sid = statsTickSid
            if (!statsTickerRunning || !nativeTunnelActive || connectGen.get() != gen || statsSessionId.get() != sid) return
            statsExec.execute {
                if (!statsTickerRunning || !nativeTunnelActive || connectGen.get() != gen || statsSessionId.get() != sid) return@execute
                val json = runCatching { AwgCoreBridge.nativeNetstackStatsJson() }.getOrDefault("")
                val (rx, tx) = VpnUiState.parseNetstackBytes(json)
                val wd = TunnelRecoveryLogic.parseWatchdogJson(runCatching { AwgCoreBridge.nativeAwgWatchdogStatusJson() }.getOrDefault(""))
                val uiStore = SubCtrlHandler.sharedUiStore(this@AwgVpnService)
                val gwStore = GatewayConfigStore.forContext(this@AwgVpnService)
                val hasKey = runCatching { gwStore.hasSecret(GatewaySecretKind.API_KEY) }.getOrDefault(false)
                val savedIds = if (hasKey) runCatching { ProfileImporter(FilesDirIpc.fromFilesDir(filesDir)).listSavedIds().toSet() }.getOrDefault(emptySet()) else emptySet()
                val expiresAt = if (hasKey) uiStore.loadAccountInfo()?.publicKeyExpiresAt.orEmpty() else ""
                val keyExpiringSoon = expiresAt.isNotEmpty() && SubscriptionClient().isKeyExpiringSoon(expiresAt)
                val servicesCount = if (hasKey) uiStore.loadServices().size else 0
                val nh = synchronized(netLock) { currentPhysicalNetHandle }
                var delayMs = 1000L
                var becomeConnected = false
                var action = RecoveryAction.NONE
                var activeCode = ""
                var shouldCheckMaint = false
                synchronized(tunnelLock) {
                    if (destroyed || connectGen.get() != gen || statsSessionId.get() != sid || !nativeTunnelActive) return@execute
                    VpnUiState.recordSample(rx, tx)
                    var snap = VpnUiState.snapshot()
                    activeCode = snap.activeCountryCode.ifBlank { uiStore.activeCountryCode().orEmpty() }
                    val isInitial = snap.state == VpnConnectionState.CONNECTING
                    if ((isInitial || snap.state == VpnConnectionState.RECONNECTING) &&
                        TunnelRecoveryLogic.hasFreshTrafficOrHandshake(recoveryState, wd, isInitialConnect = isInitial)
                    ) {
                        VpnUiState.setState(VpnConnectionState.CONNECTED, activeCountryCode = activeCode.ifEmpty { null })
                        snap = VpnUiState.snapshot()
                        becomeConnected = true
                        reconnectAttempt = 0
                        connectedSinceEpochMs = System.currentTimeMillis()
                    }
                    val canAutoRefresh = hasKey && isDesiredConnected() && activeCode.isNotEmpty() && activeCode !in savedIds
                    val res = TunnelRecoveryLogic.evaluateTick(
                        state = recoveryState, sample = wd, uiState = snap.state,
                        nowMonotonicMs = SystemClock.uptimeMillis(), nowBoottimeMs = SystemClock.elapsedRealtime(),
                        nowEpochS = System.currentTimeMillis() / 1000L,
                        canAutoRefresh = canAutoRefresh, canFailover = canAutoRefresh && servicesCount > 1,
                        hasPhysicalNetwork = nh != 0L, keyExpiringSoon = keyExpiringSoon,
                    )
                    recoveryState = res.first
                    action = if (isDesiredConnected()) res.second else RecoveryAction.NONE
                    delayMs = when {
                        nh == 0L -> 2000L
                        snap.state == VpnConnectionState.CONNECTING || snap.state == VpnConnectionState.RECONNECTING -> 500L
                        else -> 1000L
                    }
                    shouldCheckMaint = snap.state == VpnConnectionState.CONNECTED && connectedSinceEpochMs > 0L && action == RecoveryAction.NONE
                }
                if (becomeConnected && !destroyed && connectGen.get() == gen && statsSessionId.get() == sid) {
                    AwgTileService.syncState(this@AwgVpnService, true)
                    updateNotification(getString(R.string.notif_tunnel_active))
                }
                when (action) {
                    RecoveryAction.PROACTIVE_REBIND -> if (nh != 0L && !destroyed && connectGen.get() == gen && statsSessionId.get() == sid) {
                        Log.i(TAG, "doze_proactive_rebind net_handle=$nh")
                        runCatching { AwgCoreBridge.nativeOnNetworkChanged(nh) }
                    }
                    RecoveryAction.REBIND -> if (nh != 0L && !destroyed && connectGen.get() == gen && statsSessionId.get() == sid) {
                        Log.i(TAG, "auto_heal_rebind net_handle=$nh")
                        synchronized(tunnelLock) {
                            if (!destroyed && connectGen.get() == gen && statsSessionId.get() == sid && nativeTunnelActive) {
                                VpnUiState.setState(VpnConnectionState.RECONNECTING, activeCountryCode = activeCode.ifEmpty { null })
                                updateNotification("Reconnecting...")
                            }
                        }
                        runCatching { AwgCoreBridge.nativeOnNetworkChanged(nh) }
                    }
                    RecoveryAction.REFRESH_CONFIG, RecoveryAction.FAILOVER_COUNTRY, RecoveryAction.ROTATE_KEY ->
                        triggerAutonomousRecovery(action, activeCode, gen, sid)
                    RecoveryAction.NONE -> Unit
                }
                if (shouldCheckMaint) {
                    TunnelAutoMaintenance.maybeRun(
                        ctx = this@AwgVpnService,
                        connectedSinceEpochMs = connectedSinceEpochMs,
                        hasPremiumKey = hasKey,
                        isStillConnected = { !destroyed && connectGen.get() == gen && statsSessionId.get() == sid && nativeTunnelActive },
                        refreshSubscription = { refreshSubscriptionInBackground(gwStore, uiStore) },
                    )
                }
                if (statsTickerRunning && nativeTunnelActive && connectGen.get() == gen && statsSessionId.get() == sid) {
                    statsHandler.postDelayed(this, delayMs)
                }
            }
        }
    }

    private fun startStatsTicker(gen: Int, sid: Int) {
        statsHandler.removeCallbacks(statsTicker)
        statsTickGen = gen
        statsTickSid = sid
        statsTickerRunning = true
        val initialDelay = if (VpnUiState.snapshot().state == VpnConnectionState.CONNECTING) 400L else 1000L
        statsHandler.postDelayed(statsTicker, initialDelay)
    }

    private fun stopStatsTicker() {
        statsTickerRunning = false
        statsHandler.removeCallbacks(statsTicker)
    }

    private fun registerPhysicalNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        synchronized(netLock) {
            if (netCallback != null) return
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    val caps = cm.getNetworkCapabilities(network) ?: return
                    if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return
                    synchronized(netLock) {
                        if (netCallback !== this) return
                        physicalNetworks[network.networkHandle] = network
                    }
                    refreshPhysicalNetwork(cm, "onAvailable")
                }
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    synchronized(netLock) {
                        if (netCallback !== this) return
                        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        ) {
                            physicalNetworks.remove(network.networkHandle)
                        } else {
                            physicalNetworks[network.networkHandle] = network
                        }
                    }
                    refreshPhysicalNetwork(cm, "onCapabilitiesChanged")
                }
                override fun onLost(network: Network) {
                    synchronized(netLock) {
                        if (netCallback !== this) return
                        physicalNetworks.remove(network.networkHandle)
                    }
                    refreshPhysicalNetwork(cm, "onLost")
                }
            }
            netCallback = cb
            cm.registerNetworkCallback(req, cb)
        }
        refreshPhysicalNetwork(cm, "register")
    }

    private fun unregisterPhysicalNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java)
        val cb = synchronized(netLock) {
            val prev = netCallback
            netCallback = null
            physicalNetworks.clear()
            currentPhysicalNetHandle = 0L
            prev
        }
        if (cm != null && cb != null) runCatching { cm.unregisterNetworkCallback(cb) }
    }

    private fun resolvePhysicalNetwork(cm: ConnectivityManager?): Pair<Network?, Long> {
        if (cm == null) return null to 0L
        synchronized(netLock) {
            var best: Network? = null
            var bestScore = Int.MIN_VALUE
            for (n in physicalNetworks.values) {
                val c = cm.getNetworkCapabilities(n) ?: continue
                if (!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                    !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                ) continue
                var score = if (c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 100 else 0
                score += when {
                    c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 30
                    c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 20
                    c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 10
                    else -> 0
                }
                if (score >= bestScore) {
                    bestScore = score
                    best = n
                }
            }
            if (best != null) return best to best.networkHandle
        }
        val act = cm.activeNetwork
        if (act != null) {
            val c = cm.getNetworkCapabilities(act)
            if (c != null && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                return act to act.networkHandle
            }
        }
        return null to 0L
    }

    private fun refreshPhysicalNetwork(cm: ConnectivityManager, reason: String) {
        val (net, nh) = resolvePhysicalNetwork(cm)
        val snapshotNets = synchronized(netLock) { physicalNetworks.values.toList() }
        dev.awg.suite.horizon.HorizonRuntime.updatePhysicalNetworks(
            if (net != null) listOf(net) + snapshotNets else snapshotNets,
        )
        val caps = net?.let { cm.getNetworkCapabilities(it) }
        val transportName = when {
            caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            else -> "other"
        }
        runCatching { AwgCoreBridge.nativePolicySetTransport(transportName) }
        val changed = synchronized(netLock) {
            if (nh == currentPhysicalNetHandle) false
            else {
                currentPhysicalNetHandle = nh
                true
            }
        }
        if (changed) {
            synchronized(tunnelLock) {
                recoveryState = TunnelRecoveryLogic.onNetworkChanged(recoveryState, SystemClock.uptimeMillis())
            }
            if (tunFd != null || nativeTunnelActive) {
                runCatching { setUnderlyingNetworks(if (net != null) arrayOf(net) else emptyArray()) }
            }
            ResolverRuntime.onNetworkChanged(nh)
            Log.i(TAG, "physical_net_changed reason=$reason net_handle=$nh")
            if (nh != 0L && waitingForNetwork && isDesiredConnected() && !nativeTunnelActive && !destroyed && !recoveryInFlight.get()) {
                waitingForNetwork = false
                reconnectAttempt = 0
                scheduleAutoReconnect(500L)
            }
        }
    }

    private fun autoPrefs() = getSharedPreferences("awg_auto_state", MODE_PRIVATE)
    private fun isDesiredConnected(): Boolean = synchronized(autoStateLock) {
        desiredConnectedMem ?: autoPrefs().getBoolean("desired_connected", false).also { desiredConnectedMem = it }
    }
    private fun setDesiredConnected(v: Boolean) = synchronized(autoStateLock) {
        desiredConnectedMem = v; autoPrefs().edit().putBoolean("desired_connected", v).apply()
    }
    private fun cityResolver(): (String) -> String {
        val places = SubCtrlHandler.loadGeoPlaces(this)
        return { cc -> GeoPlaces.findByCountry(places, cc)?.label?.substringBefore(',') ?: "" }
    }
    private fun scheduleAutoReconnect(delayMs: Long = TunnelRecoveryLogic.reconnectBackoffMs(reconnectAttempt++)) {
        if (!destroyed && isDesiredConnected()) { statsHandler.removeCallbacks(autoReconnectRunnable); statsHandler.postDelayed(autoReconnectRunnable, delayMs) }
    }
    private fun cancelAutoReconnect() = statsHandler.removeCallbacks(autoReconnectRunnable)

    private fun abortAutonomousRecovery(reason: String, expectedGen: Int, expectedSid: Int) {
        Log.w(TAG, "auto_recovery_stopped reason=$reason")
        setDesiredConnected(false)
        waitingForNetwork = false
        cancelAutoReconnect()
        synchronized(tunnelLock) {
            if (destroyed || connectGen.get() != expectedGen || statsSessionId.get() != expectedSid) return@synchronized
            teardownTunnelLocked(stopNative = true, bumpGen = true, state = VpnConnectionState.ERROR, errorReason = reason, enterKillSwitch = true)
        }
        statsHandler.post { if (!destroyed) stopServiceIfNoKillSwitch(lastStartId) }
    }

    private fun triggerAutonomousRecovery(action: RecoveryAction, currentCode: String, expectedGen: Int, expectedSid: Int) {
        if (!recoveryInFlight.compareAndSet(false, true)) return
        subOpExec.execute {
            try {
                if (destroyed || connectGen.get() != expectedGen || statsSessionId.get() != expectedSid || !isDesiredConnected()) return@execute
                val gwStore = GatewayConfigStore.forContext(this); val uiStore = SubCtrlHandler.sharedUiStore(this)
                val gwConfig = runCatching { gwStore.loadBootstrap() }.getOrNull() ?: return@execute
                val kb = runCatching { gwStore.getSecret(GatewaySecretKind.API_KEY) }.getOrNull() ?: return@execute
                val apiKey = try { kb.toString(Charsets.UTF_8) } finally { kb.fill(0) }
                if (apiKey.isBlank()) return@execute
                val (_, nh) = resolvePhysicalNetwork(getSystemService(ConnectivityManager::class.java))
                if (nh == 0L) return@execute
                val now = SystemClock.elapsedRealtime()
                val targetCode = if (action == RecoveryAction.FAILOVER_COUNTRY) {
                    failedCountryCooldowns[currentCode.uppercase(Locale.ROOT)] = now + TunnelRecoveryLogic.FAILURE_COOLDOWN_MS
                    TunnelRecoveryLogic.pickBestCountry(uiStore.loadServices(), uiStore.favorites(), setOf(currentCode), failedCountryCooldowns, now) ?: currentCode
                } else currentCode
                if (targetCode.isBlank()) return@execute
                if (action != RecoveryAction.ROTATE_KEY) {
                    synchronized(tunnelLock) {
                        if (!destroyed && connectGen.get() == expectedGen && statsSessionId.get() == expectedSid) {
                            VpnUiState.setState(VpnConnectionState.RECONNECTING, activeCountryCode = currentCode.ifEmpty { null })
                            updateNotification("Reconnecting...")
                        }
                    }
                }
                Log.i(TAG, "auto_recovery action=$action from=$currentCode to=$targetCode")
                val rt = runCatching { subscriptionClientFor(gwStore, gwConfig, apiKey, nh, uiStore) }.getOrNull() ?: return@execute
                val protocols = uiStore.loadServices().firstOrNull { it.code.equals(targetCode, true) }?.protocols.orEmpty()
                val proto = (uiStore.activeProtocol() ?: "awg").let { p -> if (protocols.isNotEmpty() && p !in protocols) protocols.first() else p }
                when (val cfg = runCatching { rt.client.fetchConfig(targetCode, proto, isConnectEvent = true, availableProtocols = protocols) }.getOrNull()) {
                    is dev.awg.suite.gateway.subscription.ConfigSuccess -> {
                        val raw = cfg.rawConfig.ifBlank { cfg.uapiConfig }
                        val uapi = resolveTunnelUapi(raw) ?: return@execute
                        val iface = extractInterfaceParams(raw)
                        val freshInfo = if (cfg.publicKeyExpiresAt.isBlank() && action == RecoveryAction.ROTATE_KEY) {
                            runCatching { rt.client.fetchAccountInfo() }.getOrNull()?.takeIf { it.maxDevices > 0 }
                        } else null
                        var ok = false
                        synchronized(tunnelLock) {
                            if (destroyed || connectGen.get() != expectedGen || statsSessionId.get() != expectedSid) return@synchronized
                            ok = runCatching {
                                startTunnelSession(uapi, "ru-bypass", "", true, isLowRamDevice(), targetCode, false, iface.dns, iface, expectedGen, preserveRecovery = true)
                            }.getOrDefault(false)
                            if (ok) {
                                runCatching { gwStore.putSecret(GatewaySecretKind.CACHED_CONFIG, raw.toByteArray(Charsets.UTF_8)) }
                                uiStore.setActiveCountryCode(targetCode); uiStore.setActiveProtocol(proto)
                                val baseInfo = freshInfo ?: uiStore.loadAccountInfo()
                                if (baseInfo != null) {
                                    val patched = if (cfg.publicKeyExpiresAt.isNotBlank()) baseInfo.copy(publicKeyExpiresAt = cfg.publicKeyExpiresAt) else baseInfo
                                    uiStore.saveAccountInfo(patched)
                                }
                            }
                        }
                        if (!ok) statsHandler.post { if (!destroyed) stopServiceIfNoKillSwitch(lastStartId) }
                    }
                    is dev.awg.suite.gateway.subscription.ConfigCaptchaRequired -> {
                        if (action == RecoveryAction.ROTATE_KEY) Log.w(TAG, "auto_rotate_skipped reason=captcha_required")
                        else abortAutonomousRecovery("captcha_required", expectedGen, expectedSid)
                    }
                    is dev.awg.suite.gateway.subscription.ConfigFailure -> {
                        if (!TunnelRecoveryLogic.isConfigFailureRetryable(cfg.kind, cfg.message)) {
                            if (action == RecoveryAction.ROTATE_KEY) Log.w(TAG, "auto_rotate_skipped reason=${cfg.kind.name}")
                            else abortAutonomousRecovery(cfg.message.ifEmpty { cfg.kind.name }, expectedGen, expectedSid)
                        }
                    }
                    else -> Unit
                }
            } finally { recoveryInFlight.set(false) }
        }
    }

    private fun refreshSubscriptionInBackground(gwStore: GatewayConfigStore, uiStore: SubscriptionUiStore): Boolean {
        val gwConfig = runCatching { gwStore.loadBootstrap() }.getOrNull() ?: return false
        val kb = runCatching { gwStore.getSecret(GatewaySecretKind.API_KEY) }.getOrNull() ?: return false
        val apiKey = try { kb.toString(Charsets.UTF_8) } finally { kb.fill(0) }
        if (apiKey.isBlank()) return false
        val (_, nh) = resolvePhysicalNetwork(getSystemService(ConnectivityManager::class.java))
        if (nh == 0L) return false
        val rt = runCatching { subscriptionClientFor(gwStore, gwConfig, apiKey, nh, uiStore) }.getOrNull() ?: return false
        return runCatching { SubscriptionSwitchController(rt.client, uiStore).refresh(cityResolver()); true }.getOrDefault(false)
    }

    private fun hasActiveRuntime(): Boolean =
        ResolverRuntime.snapshot().initialized || tunFd != null || nativeTunnelActive || standbyDirectActive || killSwitchTunnel ||
            (isDesiredConnected() && waitingForNetwork) ||
            activeOps.get() > 0 || System.currentTimeMillis() < captchaLeaseUntilMs ||
            VpnUiState.snapshot().state == VpnConnectionState.CONNECTING ||
            VpnUiState.snapshot().state == VpnConnectionState.RECONNECTING

    private fun updateNotification(text: String) {
        activeNotificationText = text
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, buildNotification(text))
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
        ensureNotificationChannel()
        val curText = if (nativeTunnelActive || killSwitchTunnel || ResolverRuntime.snapshot().initialized) activeNotificationText else "Tunnel standby"
        val standbyNotif = buildNotification(curText)
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, standbyNotif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, standbyNotif)
        }

        if (intent == null || intent.action.isNullOrEmpty() || intent.action == "android.net.VpnService") {
            val alwaysOn = intent?.action == "android.net.VpnService"
            return when {
                alwaysOn || isDesiredConnected() ->
                    handleUiConnect(Intent(this, AwgVpnService::class.java).apply { action = ACTION_UI_CONNECT }, startId)
                ProtectionStore.load(this).killSwitch -> handleKillSwitchChanged(startId)
                else -> {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf(startId)
                    START_NOT_STICKY
                }
            }
        }
        val isDebuggable = (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        if (intent?.action == ACTION_API_PROBE && isDebuggable) {
            val rr = getResultReceiverExtra(intent)
            Thread {
                val out = runVpnAndFgsProbe()
                rr?.send(0, out)
                Handler(Looper.getMainLooper()).post {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf(startId)
                }
            }.start()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_GATEWAY_SELF_TEST && isDebuggable) {
            val keepRunning = ResolverRuntime.snapshot().initialized || tunFd != null || nativeTunnelActive || standbyDirectActive
            Thread {
                val cm = getSystemService(ConnectivityManager::class.java)
                val (_, netHandle) = resolvePhysicalNetwork(cm)
                AwgCoreBridge.nativeSetProtectCallback(this)
                val raw = AwgCoreBridge.nativeGatewayTransportSelfTest(netHandle).replace("\r", "").replace("\n", "")
                val line = if (raw.startsWith("{")) {
                    "{\"cmd\":\"gateway-transport-self-test\"," + raw.substring(1)
                } else {
                    "{\"cmd\":\"gateway-transport-self-test\",\"ok\":false,\"protected_fds\":0}"
                }
                Log.i(TAG_CTRL, line)
                Handler(Looper.getMainLooper()).post {
                    if (!keepRunning) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf(startId)
                    }
                }
            }.start()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_M8_TRANSPORT_SELF_TEST && isDebuggable) {
            Thread {
                val cm = getSystemService(ConnectivityManager::class.java)
                val (_, netHandle) = resolvePhysicalNetwork(cm)
                AwgCoreBridge.nativeSetProtectCallback(socketProtector)
                val vless = AwgCoreBridge.nativeParsePhase2ProfileJson(
                    "vless://550e8400-e29b-41d4-a716-446655440000@edge.example.net:443?security=reality&sni=example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=a1b2#NL",
                )
                val sub = AwgCoreBridge.nativeParseSubscriptionPayloadJson(
                    "https://sub.example.net/feed",
                    "trojan://pass123@tr.example.net:443?sni=tr.example.net#NodeB\n",
                )
                val codecOk = vless.contains("\"ok\":true") && sub.contains("\"ok\":true")
                val raw = AwgCoreBridge.nativeXraySelfTestJson(netHandle).replace("\r", "").replace("\n", "")
                val line = if (raw.startsWith("{") && raw.endsWith("}")) {
                    "{\"cmd\":\"m8-transport-self-test\",\"codec_ok\":$codecOk," + raw.substring(1)
                } else {
                    "{\"cmd\":\"m8-transport-self-test\",\"ok\":false,\"codec_ok\":$codecOk}"
                }
                Log.i(TAG_CTRL, line)
                Handler(Looper.getMainLooper()).post {
                    if (!destroyed && !hasActiveRuntime()) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf(startId)
                    }
                }
            }.start()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_M8_DOUBLE_VPN_SELF_TEST && isDebuggable) {
            Thread {
                val cm = getSystemService(ConnectivityManager::class.java)
                val (_, netHandle) = resolvePhysicalNetwork(cm)
                AwgCoreBridge.nativeSetProtectCallback(socketProtector)
                val h1 = "private_key=1111111111111111111111111111111111111111111111111111111111111111\npublic_key=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nendpoint=198.51.100.10:51820\n"
                val h2 = "private_key=2222222222222222222222222222222222222222222222222222222222222222\npublic_key=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\nendpoint=203.0.113.20:51821\n"
                val plan = AwgCoreBridge.nativeDoubleVpnPlanJson(h1, h2, 1280, "NL", "CH")
                val planOk = plan.contains("\"ok\":true") && plan.contains("\"hop2_inner_mtu\":1200")
                val raw = AwgCoreBridge.nativeDoubleVpnSelfTestJson(netHandle).replace("\r", "").replace("\n", "")
                val line = if (raw.startsWith("{") && raw.endsWith("}")) {
                    "{\"cmd\":\"m8-double-vpn-self-test\",\"plan_ok\":$planOk," + raw.substring(1)
                } else {
                    "{\"cmd\":\"m8-double-vpn-self-test\",\"ok\":false,\"plan_ok\":$planOk}"
                }
                Log.i(TAG_CTRL, line)
                Handler(Looper.getMainLooper()).post {
                    if (!destroyed && !hasActiveRuntime()) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf(startId)
                    }
                }
            }.start()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_RESOLVER_START && isDebuggable) {
            if (!startResolverSession(
                    intent.getStringExtra(EXTRA_TLS_BUNDLE) ?: "",
                    intent.getBooleanExtra(EXTRA_DISABLE_IPV6, true),
                    resolveCompactCache(intent),
                )
            ) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf(startId)
                return START_NOT_STICKY
            }
            updateNotification("Resolver active")
            return START_STICKY
        }
        if (intent?.action == ACTION_RESOLVER_STOP && isDebuggable) {
            return stopResolverSession(startId)
        }
        if (intent?.action == ACTION_TUNNEL_START && isDebuggable) {
            val rawStart = intent.getStringExtra(EXTRA_UAPI) ?: ""
            val iface = extractInterfaceParams(rawStart)
            val tdns = intent.getStringExtra(EXTRA_TUNNEL_DNS)?.trim().orEmpty().ifEmpty { iface.dns }
            if (!startTunnelSession(
                    rawStart,
                    intent.getStringExtra(EXTRA_SPLIT_MODE) ?: "ru-bypass",
                    intent.getStringExtra(EXTRA_TLS_BUNDLE) ?: "",
                    intent.getBooleanExtra(EXTRA_DISABLE_IPV6, true),
                    resolveCompactCache(intent),
                    allowDefaultTestUapi = true,
                    tunnelDns = tdns,
                    iface = iface,
                )
            ) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf(startId)
                return START_NOT_STICKY
            }
            updateNotification(getString(R.string.notif_tunnel_active))
            return START_STICKY
        }
        if (intent?.action == ACTION_TUNNEL_STOP && isDebuggable) {
            return stopTunnelSession(startId)
        }
        if (intent?.action == ACTION_HORIZON_STANDBY && isDebuggable) {
            if (!startStandbyDirectSession(
                    intent.getBooleanExtra(EXTRA_DISABLE_IPV6, true),
                    resolveCompactCache(intent),
                )
            ) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf(startId)
                return START_NOT_STICKY
            }
            updateNotification("Trusted home standby")
            return START_STICKY
        }
        if (intent?.action == ACTION_PAUSE_START) {
            val ttl = intent.getIntExtra(EXTRA_PAUSE_TTL_SEC, 300).coerceIn(10, 86400)
            return handlePauseStart(ttl, startId, getResultReceiverExtra(intent))
        }
        if (intent?.action == ACTION_PAUSE_RESUME) {
            return handlePauseResume(startId, getResultReceiverExtra(intent))
        }
        if (intent?.action == ACTION_TILE_TOGGLE) {
            return handleTileToggle(startId)
        }
        if (intent?.action == ACTION_UI_CONNECT) {
            return handleUiConnect(intent, startId)
        }
        if (intent?.action == ACTION_UI_DISCONNECT) {
            return stopTunnelSession(startId)
        }
        if (intent.action == ACTION_UI_SWITCH_COUNTRY) {
            cancelAutoReconnect()
            waitingForNetwork = false
            val country = intent.getStringExtra(EXTRA_COUNTRY) ?: ""
            val myId = intent.getStringExtra(EXTRA_MY_PROFILE_ID)?.trim()?.takeIf { it.isNotEmpty() }
            val explicitRaw = intent.getStringExtra(EXTRA_UAPI) ?: ""
            val splitMode = intent.getStringExtra(EXTRA_SPLIT_MODE) ?: "ru-bypass"
            val tlsBundle = intent.getStringExtra(EXTRA_TLS_BUNDLE) ?: ""
            val disableIpv6 = intent.getBooleanExtra(EXTRA_DISABLE_IPV6, true)
            val compactCache = resolveCompactCache(intent)
            val (gen, prevCountry) = synchronized(tunnelLock) {
                val prev = VpnUiState.snapshot().activeCountryCode
                beginConnecting(country) to prev
            }
            uiSvcExec.execute {
                if (connectGen.get() != gen) return@execute
                val raw = if (myId != null) {
                    runCatching { ProfileImporter(FilesDirIpc.fromFilesDir(filesDir)).open(myId) }.getOrNull().orEmpty()
                } else explicitRaw
                val uapi = VpnUiState.resolveUiUapi(raw, AwgCoreBridge::nativeProfileToUapi)
                val iface = extractInterfaceParams(raw)
                val ok = synchronized(tunnelLock) {
                    if (connectGen.get() != gen) return@synchronized false
                    val started = if (uapi == null) failTunnelStart("no_active_config") else runCatching {
                        startTunnelSession(
                            uapi, splitMode, tlsBundle, disableIpv6, compactCache, country,
                            allowDefaultTestUapi = false, tunnelDns = iface.dns, iface = iface, expectedGen = gen,
                        )
                    }.getOrElse { failTunnelStart("tunnel_start_exception") }
                    if (started) {
                        setDesiredConnected(true)
                        if (myId == null && raw.isNotEmpty()) {
                            runCatching { GatewayConfigStore.forContext(this).putSecret(GatewaySecretKind.CACHED_CONFIG, raw.toByteArray(Charsets.UTF_8)) }
                        }
                    } else if (uapi != null) {
                        val reason = VpnUiState.snapshot().errorReason.ifBlank { "switch_failed" }
                        VpnUiState.setState(VpnConnectionState.ERROR, activeCountryCode = prevCountry.ifEmpty { null }, errorReason = reason)
                    }
                    started
                }
                statsHandler.post {
                    if (connectGen.get() != gen) return@post
                    if (!ok) stopServiceIfNoKillSwitch(startId)
                    else updateNotification(getString(R.string.notif_tunnel_active))
                }
            }
            return START_STICKY
        }
        if (intent.action == ACTION_SUB_OP) {
            return handleSubOp(intent, startId)
        }
        if (intent.action == ACTION_KILL_SWITCH_CHANGED) {
            return handleKillSwitchChanged(startId)
        }
        if (!hasActiveRuntime()) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    private fun stopServiceIfNoKillSwitch(startId: Int = lastStartId) {
        if (synchronized(tunnelLock) { killSwitchTunnel }) {
            updateNotification("Kill switch active")
            return
        }
        if (isDesiredConnected() || activeOps.get() > 0 || System.currentTimeMillis() < captchaLeaseUntilMs) return
        stopForeground(STOP_FOREGROUND_REMOVE)
        val effId = if (startId > 0) startId else lastStartId
        if (effId > 0) stopSelf(effId) else stopSelf()
    }

    private fun handleKillSwitchChanged(startId: Int): Int {
        val enabled = ProtectionStore.load(this).killSwitch
        val synced = ProtectionStore.syncSystemKillSwitch(this, enabled)
        if (!synced && enabled != ProtectionStore.systemKillSwitchEnabled(this)) {
            Log.w(TAG, "android_kill_switch_sync_failed enabled=$enabled")
        }
        var keep = false
        synchronized(tunnelLock) {
            if (enabled) {
                keep = if (tunFd == null || killSwitchTunnel) enterKillSwitchLocked() else true
            } else if (killSwitchTunnel) {
                teardownTunnelLocked(
                    stopNative = true, bumpGen = true, state = VpnConnectionState.DISCONNECTED, enterKillSwitch = false,
                )
                keep = false
            } else {
                keep = tunFd != null || nativeTunnelActive || standbyDirectActive
            }
        }
        if (!keep) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (enabled) {
            updateNotification(if (killSwitchTunnel) "Kill switch active" else getString(R.string.notif_tunnel_active))
        }
        return START_STICKY
    }

    private fun privateDnsAllowsTunnel(): Boolean {
        val mode = runCatching {
            android.provider.Settings.Global.getString(contentResolver, "private_dns_mode")
        }.getOrNull()?.trim()?.lowercase(Locale.ROOT).orEmpty()
        return mode != "hostname"
    }

    private fun enterKillSwitchLocked(): Boolean {
        if (killSwitchTunnel && tunFd != null) {
            ensureNativeFilterAndPolicyInitialized(tunnelActive = false)
            return true
        }
        val old = tunFd
        val pfd = runCatching {
            Builder()
                .setSession("awg-kill-switch")
                .setMtu(1280)
                .addAddress("10.255.0.2", 32)
                .addAddress("fd00::1", 128)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer("10.254.0.1")
                .setBlocking(false)
                .establish()
        }.getOrNull()
        if (pfd == null) {
            ensureNativeFilterAndPolicyInitialized(tunnelActive = false)
            return false
        }
        tunFd = pfd
        killSwitchTunnel = true
        runCatching { old?.close() }
        ensureNativeFilterAndPolicyInitialized(tunnelActive = false)
        Log.i(TAG, "kill_switch_tunnel active=true")
        return true
    }

    private fun isLowRamDevice(): Boolean {
        val am = getSystemService(ActivityManager::class.java) ?: return false
        if (am.isLowRamDevice) return true
        val mi = ActivityManager.MemoryInfo()
        am.getMemoryInfo(mi)
        return mi.totalMem in 1L..(3L * 1024L * 1024L * 1024L)
    }

    private fun resolveCompactCache(intent: Intent): Boolean =
        if (intent.hasExtra(EXTRA_COMPACT_CACHE)) intent.getBooleanExtra(EXTRA_COMPACT_CACHE, false) else isLowRamDevice()

    private fun buildNotification(text: String): Notification {
        val launchIntent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }
        val contentIntent = PendingIntent.getActivity(this, 0, launchIntent, PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("AWG Suite")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_qs_tile)
            .setContentIntent(contentIntent)
            .setOngoing(true)
            .build()
    }

    private fun handleUiConnect(intent: Intent, startId: Int): Int {
        setDesiredConnected(true)
        cancelAutoReconnect()
        waitingForNetwork = false
        val country = intent.getStringExtra(EXTRA_COUNTRY)?.trim().orEmpty()
        val explicitUapi = intent.getStringExtra(EXTRA_UAPI)?.takeIf { it.isNotBlank() }
        val explicitMyId = intent.getStringExtra(EXTRA_MY_PROFILE_ID)?.trim()?.takeIf { it.isNotEmpty() }
        val uiStore = SubCtrlHandler.sharedUiStore(this)
        val gwStoreCheck = GatewayConfigStore.forContext(this)
        val hasAnyPremiumKey = runCatching { gwStoreCheck.hasSecret(GatewaySecretKind.API_KEY) }.getOrDefault(false)
        val activeCode = uiStore.activeCountryCode()?.trim()?.takeIf { it.isNotEmpty() }
        val importer = ProfileImporter(FilesDirIpc.fromFilesDir(filesDir))
        val savedIds = runCatching { importer.listSavedIds() }.getOrDefault(emptyList())
        val myId = if (explicitUapi != null) null else explicitMyId ?: activeCode?.takeIf { id ->
            (country.isEmpty() || country == id) && (id in savedIds || uiStore.loadMyProfiles().any { it.code == id })
        } ?: if (country.isEmpty() && !hasAnyPremiumKey && savedIds.isNotEmpty()) savedIds.first() else null
        var targetCode = country.ifEmpty {
            if (myId != null) "" else activeCode
                ?: TunnelRecoveryLogic.pickBestCountry(uiStore.loadServices(), uiStore.favorites(), failedUntilMs = failedCountryCooldowns, nowMs = SystemClock.elapsedRealtime()).orEmpty()
        }
        var notifyText = getString(R.string.notif_tunnel_active)
        var rawConfigForDns = ""
        var syncExpectedGen: Int? = null
        val uapi = if (myId != null) {
            val raw = runCatching { importer.open(myId) }.getOrNull()?.takeIf { it.isNotBlank() }
            rawConfigForDns = raw.orEmpty()
            val converted = raw?.let { AwgCoreBridge.nativeProfileToUapi(it, "")?.takeIf { u -> u.isNotBlank() } }
            if (converted != null) {
                val meta = importer.loadCatalog().firstOrNull { it.id == myId }
                val existing = uiStore.loadMyProfiles()
                val label = meta?.label?.takeIf { it.isNotBlank() }
                    ?: existing.firstOrNull { it.code == myId }?.countryName?.takeIf { it.isNotBlank() }
                    ?: ProfileImporter.extractDisplayLabel(raw).ifBlank { myId }
                val proto = meta?.protocol?.takeIf { it.isNotBlank() } ?: ProfileMetadata.DEFAULT_PROTOCOL
                uiStore.setActiveCountryCode(myId)
                uiStore.setActiveProtocol(proto)
                uiStore.saveMyProfiles(existing.filterNot { it.code == myId } + ServerItem(myId, label, proto, null, listOf(proto), true))
                targetCode = myId
                notifyText = getString(R.string.notif_tunnel_active_label, label)
            }
            converted
        } else {
            val gwStore = GatewayConfigStore.forContext(this)
            val (raw, hasApiKey, readGen) = synchronized(tunnelLock) {
                Triple(explicitUapi ?: readCachedConfig(), gwStore.hasSecret(GatewaySecretKind.API_KEY), connectGen.get())
            }
            syncExpectedGen = readGen
            val expiresAt = uiStore.loadAccountInfo()?.publicKeyExpiresAt.orEmpty()
            val expired = expiresAt.isNotEmpty() && SubscriptionClient().isKeyExpiringSoon(expiresAt)
            if (explicitUapi == null && (raw.isBlank() || expired || targetCode.isEmpty()) && hasApiKey) {
                val gen = beginConnectingIfCurrent(targetCode, readGen) ?: return START_STICKY
                val splitMode = intent.getStringExtra(EXTRA_SPLIT_MODE) ?: "ru-bypass"
                val tlsBundle = intent.getStringExtra(EXTRA_TLS_BUNDLE) ?: ""
                val disableIpv6 = intent.getBooleanExtra(EXTRA_DISABLE_IPV6, true)
                val compactCache = resolveCompactCache(intent)
                Thread {
                    if (connectGen.get() != gen || destroyed) return@Thread
                    var fetchedRaw = raw
                    var fetchedExpiresAt = ""
                    var fetchedProto = ""
                    var resolvedTarget = targetCode
                    var freshInfo: dev.awg.suite.gateway.subscription.SubscriptionAccountInfo? = null
                    var fetchSucceeded = false
                    var fetchErr = ""
                    val apiKeyBytes = runCatching { gwStore.getSecret(GatewaySecretKind.API_KEY) }.getOrNull()
                    val apiKey = try { apiKeyBytes?.toString(Charsets.UTF_8).orEmpty() } finally { apiKeyBytes?.fill(0) }
                    val gwConfig = runCatching { gwStore.loadBootstrap() }.getOrNull()
                    if (apiKey.isNotBlank() && gwConfig != null) {
                        val ready = synchronized(tunnelLock) {
                            if (connectGen.get() != gen || destroyed) false
                            else { registerPhysicalNetworkCallback(); true }
                        }
                        if (!ready) return@Thread
                        val (_, nh) = resolvePhysicalNetwork(getSystemService(ConnectivityManager::class.java))
                        if (nh == 0L) {
                            val parked = synchronized(tunnelLock) {
                                if (destroyed || connectGen.get() != gen || !isDesiredConnected()) false
                                else {
                                    waitingForNetwork = true
                                    VpnUiState.setState(VpnConnectionState.RECONNECTING, activeCountryCode = resolvedTarget.ifEmpty { null })
                                    true
                                }
                            }
                            if (parked) Handler(Looper.getMainLooper()).post { if (!destroyed && connectGen.get() == gen && waitingForNetwork) updateNotification("Waiting for network...") }
                            return@Thread
                        }
                        val rt = runCatching { subscriptionClientFor(gwStore, gwConfig, apiKey, nh, uiStore) }.getOrNull()
                        if (rt != null) {
                            if (resolvedTarget.isEmpty()) {
                                val svcs = runCatching { SubscriptionSwitchController(rt.client, uiStore).refresh(cityResolver()).first }.getOrDefault(emptyList())
                                resolvedTarget = TunnelRecoveryLogic.pickBestCountry(
                                    svcs.ifEmpty { uiStore.loadServices() }, uiStore.favorites(),
                                    failedUntilMs = failedCountryCooldowns, nowMs = SystemClock.elapsedRealtime(),
                                ).orEmpty()
                            }
                            if (resolvedTarget.isNotEmpty()) {
                                val protocols = uiStore.loadServices().firstOrNull { it.code.equals(resolvedTarget, ignoreCase = true) }?.protocols.orEmpty()
                                val proto = uiStore.activeProtocol() ?: "awg"
                                fetchedProto = if (protocols.isNotEmpty() && proto !in protocols) protocols.first() else proto
                                when (val cfg = runCatching { rt.client.fetchConfig(resolvedTarget, proto, isConnectEvent = true, availableProtocols = protocols) }.getOrNull()) {
                                    is dev.awg.suite.gateway.subscription.ConfigSuccess -> {
                                        val eff = cfg.rawConfig.ifBlank { cfg.uapiConfig }
                                        if (eff.isNotBlank()) {
                                            fetchedRaw = eff
                                            fetchedExpiresAt = cfg.publicKeyExpiresAt
                                            fetchSucceeded = true
                                            if (connectGen.get() == gen && !destroyed) {
                                                freshInfo = runCatching { rt.client.fetchAccountInfo() }.getOrNull()?.takeIf { it.maxDevices > 0 }
                                            }
                                        }
                                    }
                                    is dev.awg.suite.gateway.subscription.ConfigCaptchaRequired -> fetchErr = "captcha_required"
                                    is dev.awg.suite.gateway.subscription.ConfigFailure -> if (fetchedRaw.isBlank()) {
                                        fetchErr = if (!TunnelRecoveryLogic.isConfigFailureRetryable(cfg.kind, cfg.message)) cfg.kind.name.lowercase(Locale.ROOT)
                                        else cfg.message.ifEmpty { cfg.kind.name }
                                    }
                                    dev.awg.suite.gateway.subscription.ConfigNotNeeded -> if (fetchedRaw.isBlank()) fetchErr = "config_not_needed"
                                    null -> if (fetchedRaw.isBlank()) fetchErr = "gateway_fetch_failed"
                                }
                            } else {
                                fetchErr = "gateway_no_servers"
                            }
                        }
                    }
                    if (connectGen.get() != gen || destroyed) return@Thread
                    val uapiFetched = if (fetchErr == "captcha_required") null else VpnUiState.resolveUiUapi(fetchedRaw, AwgCoreBridge::nativeProfileToUapi)
                    val ifaceFetched = extractInterfaceParams(fetchedRaw)
                    val started = synchronized(tunnelLock) {
                        if (connectGen.get() != gen || destroyed) return@synchronized false
                        if (fetchSucceeded && uapiFetched != null) {
                            runCatching { gwStore.putSecret(GatewaySecretKind.CACHED_CONFIG, fetchedRaw.toByteArray(Charsets.UTF_8)) }
                            uiStore.setActiveCountryCode(resolvedTarget)
                            if (fetchedProto.isNotEmpty()) uiStore.setActiveProtocol(fetchedProto)
                            val infoToSave = freshInfo ?: uiStore.loadAccountInfo()
                            if (infoToSave != null) {
                                val patched = if (fetchedExpiresAt.isNotBlank()) infoToSave.copy(publicKeyExpiresAt = fetchedExpiresAt) else infoToSave
                                uiStore.saveAccountInfo(patched)
                            }
                            if (freshInfo != null) {
                                if (freshInfo.subscriptionEndDate.isNotEmpty()) uiStore.setSubscriptionEndDate(freshInfo.subscriptionEndDate)
                                uiStore.setSubscriptionExpiredByServer(freshInfo.subscriptionExpiredByServer)
                            }
                        }
                        if (uapiFetched == null) failTunnelStart(fetchErr.ifBlank { "no_active_config" }) else runCatching {
                            startTunnelSession(
                                uapiFetched, splitMode, tlsBundle, disableIpv6, compactCache, resolvedTarget, allowDefaultTestUapi = false,
                                tunnelDns = ifaceFetched.dns, iface = ifaceFetched, expectedGen = gen,
                            )
                        }.getOrElse { failTunnelStart("tunnel_start_exception") }
                    }
                    Handler(Looper.getMainLooper()).post {
                        if (connectGen.get() != gen) return@post
                        if (!started) stopServiceIfNoKillSwitch(startId)
                        else updateNotification(notifyText)
                    }
                }.start()
                return START_STICKY
            }
            rawConfigForDns = raw
            VpnUiState.resolveUiUapi(raw, AwgCoreBridge::nativeProfileToUapi)
        }
        val gen = syncExpectedGen?.let {
            beginConnectingIfCurrent(targetCode, it) ?: return START_STICKY
        } ?: beginConnecting(targetCode)
        val splitMode = intent.getStringExtra(EXTRA_SPLIT_MODE) ?: "ru-bypass"
        val tlsBundle = intent.getStringExtra(EXTRA_TLS_BUNDLE) ?: ""
        val disableIpv6 = intent.getBooleanExtra(EXTRA_DISABLE_IPV6, true)
        val compactCache = resolveCompactCache(intent)
        uiSvcExec.execute {
            if (connectGen.get() != gen) return@execute
            val iface = extractInterfaceParams(rawConfigForDns)
            val ok = synchronized(tunnelLock) {
                if (connectGen.get() != gen || destroyed) return@synchronized false
                if (uapi == null) failTunnelStart("no_active_config") else runCatching {
                    startTunnelSession(
                        uapi, splitMode, tlsBundle, disableIpv6, compactCache, targetCode, allowDefaultTestUapi = false,
                        tunnelDns = iface.dns, iface = iface, expectedGen = gen,
                    )
                }.getOrElse { failTunnelStart("tunnel_start_exception") }
            }
            statsHandler.post {
                if (connectGen.get() != gen) return@post
                if (!ok) stopServiceIfNoKillSwitch(startId)
                else updateNotification(notifyText)
            }
        }
        return START_STICKY
    }

    private fun handleTileToggle(startId: Int): Int {
        val desired = FilesDirIpc.fromFilesDir(filesDir).readText(AwgTileService.STATE_KEY)
        val active = desired == AwgTileService.STATE_ACTIVE
        Log.i(TAG, "tile_toggle desired_active=$active")
        if (!active) return stopTunnelSession(startId)
        val connectIntent = Intent(this, AwgVpnService::class.java).apply { action = ACTION_UI_CONNECT }
        return handleUiConnect(connectIntent, startId)
    }

    private fun startResolverSession(tlsBundle: String, disableIpv6: Boolean, compactCache: Boolean): Boolean = synchronized(tunnelLock) {
        connectGen.incrementAndGet()
        if (nativeTunnelActive || standbyDirectActive) {
            AwgCoreBridge.nativeTunnelStop()
            nativeTunnelActive = false
            standbyDirectActive = false
        }
        runCatching { tunFd?.close() }
        tunFd = null
        registerPhysicalNetworkCallback()
        val cm = getSystemService(ConnectivityManager::class.java)
        val (physNet, netHandle) = resolvePhysicalNetwork(cm)
        val rootKeyBytes = assets.open("root.key").use { it.readBytes() }
        val rc = ResolverRuntime.start(filesDir, rootKeyBytes, tlsBundle, disableIpv6, compactCache, netHandle, protector = socketProtector)
        if (rc != 0) {
            Log.e(TAG, "resolver_start failed rc=$rc net_handle=$netHandle")
            return@synchronized false
        }
        ensureNativeFilterAndPolicyInitialized(tunnelActive = false)
        if (prepare(this) == null) {
            tunFd = Builder()
                .setSession("awg-resolver")
                .setMtu(1280)
                .addAddress("10.255.0.2", 30)
                .addAddress("fd00::1", 128)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer("10.255.0.1")
                .setBlocking(false)
                .establish()
            if (tunFd != null && physNet != null) runCatching { setUnderlyingNetworks(arrayOf(physNet)) }
        }
        ResolverRuntime.setTunnelActive(tunFd != null, netHandle)
        Log.i(TAG, "resolver_start rc=$rc tun=${tunFd != null} net_handle=$netHandle compact=$compactCache")
        return@synchronized true
    }

    private fun clearPauseStateLocked() {
        statsHandler.removeCallbacks(pauseResumeRunnable)
        pauseSnapshot = null
        runCatching { AwgCoreBridge.nativePauseResumeJson() }
    }

    private fun stopResolverSession(startId: Int): Int {
        synchronized(tunnelLock) {
            connectGen.incrementAndGet()
            stopStatsTicker()
            clearPauseStateLocked()
            if (nativeTunnelActive || standbyDirectActive) {
                AwgCoreBridge.nativeTunnelStop()
                nativeTunnelActive = false
                standbyDirectActive = false
            }
            runCatching { tunFd?.close() }
            tunFd = null
            killSwitchTunnel = false
            unregisterPhysicalNetworkCallback()
            ResolverRuntime.stop()
            VpnUiState.setState(VpnConnectionState.DISCONNECTED)
            ensureNativeFilterAndPolicyInitialized(tunnelActive = false)
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf(startId)
        return START_NOT_STICKY
    }

    private fun buildDefaultTestUapi(): String {
        val rng = SecureRandom()
        val priv = ByteArray(32).also { rng.nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val pub = ByteArray(32).also { rng.nextBytes(it) }.joinToString("") { "%02x".format(it) }
        return "private_key=$priv\nreplace_peers=true\npublic_key=$pub\nendpoint=127.0.0.1:51820\nallowed_ip=0.0.0.0/0\n"
    }

    private fun readCachedConfig(): String {
        val gwStore = GatewayConfigStore.forContext(this)
        val bytes = runCatching { gwStore.getSecret(GatewaySecretKind.CACHED_CONFIG) }.getOrNull() ?: return ""
        return try { bytes.toString(Charsets.UTF_8) } finally { bytes.fill(0) }
    }

    private fun readBoundedAsset(name: String, maxBytes: Int = 1048576): String = runCatching {
        assets.open(name).use { stream ->
            val buf = ByteArray(8192)
            val out = java.io.ByteArrayOutputStream()
            while (out.size() < maxBytes) {
                val n = stream.read(buf, 0, minOf(buf.size, maxBytes - out.size()))
                if (n <= 0) break
                out.write(buf, 0, n)
            }
            out.toByteArray().toString(Charsets.UTF_8)
        }
    }.getOrDefault("")

    private fun extractInterfaceParams(rawConfig: String): IfaceParams =
        TunnelAddressing.extractInterfaceParams(rawConfig) { AwgCoreBridge.nativeDecodeVpnUri(it) }

    private fun extractInterfaceDns(rawConfig: String): String = extractInterfaceParams(rawConfig).dns

    private fun ensureNativeFilterAndPolicyInitialized(
        splitMode: String = "ru-bypass",
        tunnelActive: Boolean = false,
        tunnelDns: String = "",
        iface: IfaceParams = IfaceParams(),
    ) {
        val prot = ProtectionStore.load(this)
        dev.awg.suite.ui.FilterFeedUpdater.ensureRuCidrsLoaded(this)
        dev.awg.suite.ui.FilterFeedUpdater.ensureFilterConfigured(this, prot)
        val hasRoutes = getSharedPreferences("awg_routes_ui", MODE_PRIVATE).all.isNotEmpty()
        val hasProtPolicy = getSharedPreferences("awg_protection_ui", MODE_PRIVATE).contains("policy_json")
        val policyBase = if (hasRoutes || prot.killSwitch || hasProtPolicy || splitMode == "ru-bypass") {
            val loaded = RoutesStore.load(this)
            val routes = if (splitMode == "full") loaded.copy(ruBypass = false) else loaded
            RoutesStore.buildPolicyJson(
                routes, prot.killSwitch, RoutesStore.buildUidMap(this, routes), tunnelActive,
                dev.awg.suite.ui.FilterFeedUpdater.loadRuEcosystemDomains(this), defaultVpn = splitMode != "direct",
            )
        } else {
            "{\"tunnel_active\":$tunnelActive,\"kill_switch\":false,\"bypass_lan\":true,\"ru_tld_bypass\":${splitMode == "ru-bypass"},\"default_vpn\":${splitMode != "direct"}}"
        }
        val spExtra = ",\"send_payload_json\":\"${escJson(iface.sendPayloadJson)}\""
        val extra = ",\"tunnel_dns\":\"${escJson(tunnelDns)}\",\"tun_ipv4\":\"${escJson(iface.addressV4)}\",\"local_dns\":\"${escJson(iface.localDnsV4)}\",\"mtu\":${iface.mtu}$spExtra"
        val policyJson = if ((tunnelActive || tunnelDns.isNotEmpty() || iface.sendPayloadJson.isNotEmpty()) && policyBase.endsWith("}")) policyBase.dropLast(1) + extra + "}" else policyBase
        runCatching { AwgCoreBridge.nativePolicyConfigure(policyJson) }
        runCatching { dev.awg.suite.ui.FirewallStore.applyToNative(this) }
        applyPolicyConfigFilesIfPresent(splitMode, tunnelActive)
    }

    private fun readBoundedLocalConfig(file: File, maxBytes: Int = 1048576): String? {
        if (!file.exists()) return ""
        val canonParent = runCatching { filesDir.canonicalPath }.getOrNull() ?: return null
        val canonFile = runCatching { file.canonicalPath }.getOrNull() ?: return null
        if (!canonFile.startsWith(canonParent + File.separator) || !file.isFile || file.length() > maxBytes.toLong()) {
            Log.w(TAG, "policy_file_rejected path=${file.name}")
            return null
        }
        return runCatching { file.readText(Charsets.UTF_8) }.getOrNull()
    }

    private fun applyPolicyConfigFilesIfPresent(splitMode: String, tunnelActive: Boolean) {
        val pFile = File(filesDir, "policy.conf")
        val dFile = File(filesDir, "direct-exceptions.conf")
        val aFile = File(filesDir, "app-split.conf")
        if (!pFile.exists() && !dFile.exists() && !aFile.exists()) return
        val pText = readBoundedLocalConfig(pFile) ?: return
        val dText = readBoundedLocalConfig(dFile) ?: return
        val aText = readBoundedLocalConfig(aFile) ?: return
        val uidMap = StringBuilder()
        if (aText.isNotBlank()) {
            for (raw in aText.lineSequence()) {
                val parts = raw.trim().split(Regex("\\s+"))
                if (parts.size == 2 && !parts[0].startsWith("#")) {
                    val pkg = parts[1]
                    val uid = runCatching { packageManager.getApplicationInfo(pkg, 0).uid }.getOrDefault(-1)
                    if (uid >= 0) uidMap.append(pkg).append('=').append(uid).append('\n')
                }
            }
        }
        val hObj = SettingsStore.parseObjectSafe(runCatching { AwgCoreBridge.nativeHorizonStatusJson() }.getOrDefault("{}"))
        val horizonTrusted = hObj["trusted"] == true
        val horizonStandby = hObj["standby_home_gateway"] == true
        val ok = runCatching {
            AwgCoreBridge.nativePolicyApplyFiles(
                pText, dText, aText, splitMode, "", tunnelActive, horizonTrusted, horizonStandby, uidMap.toString(),
            )
        }.getOrDefault(false)
        if (!ok) {
            Log.w(TAG, "policy_files_apply_failed split_mode=$splitMode")
        }
    }

    override fun onCreate() {
        super.onCreate()
        runCatching {
            val ks = ProtectionStore.load(this).killSwitch
            if (!ProtectionStore.syncSystemKillSwitch(this, ks) && ks != ProtectionStore.systemKillSwitchEnabled(this)) {
                Log.w(TAG, "android_kill_switch_sync_failed enabled=$ks")
            }
        }
        uiSvcExec.execute {
            synchronized(tunnelLock) {
                if (!nativeTunnelActive && tunFd == null && !ResolverRuntime.snapshot().initialized) {
                    ensureNativeFilterAndPolicyInitialized(tunnelActive = false)
                }
            }
        }
    }

    private fun teardownTunnelLocked(
        stopNative: Boolean,
        bumpGen: Boolean,
        state: VpnConnectionState,
        errorReason: String = "",
        enterKillSwitch: Boolean = false,
        keepNetworkMonitor: Boolean = false,
    ) {
        if (bumpGen) connectGen.incrementAndGet()
        stopStatsTicker()
        clearPauseStateLocked()
        connectingStartedMs = 0L
        lastRebindMs = 0L
        recoveryState = RecoveryState()
        connectedSinceEpochMs = 0L
        if (stopNative && (nativeTunnelActive || standbyDirectActive)) {
            AwgCoreBridge.nativeTunnelStop()
            nativeTunnelActive = false
            standbyDirectActive = false
        }
        if (enterKillSwitch && !destroyed && ProtectionStore.load(this).killSwitch) {
            killSwitchTunnel = false
            ResolverRuntime.stop()
            runCatching { SubCtrlHandler.sharedGeoBinder(this).unbind() }
            VpnUiState.setState(state, errorReason = errorReason)
            AwgTileService.syncState(this, false)
            if (!enterKillSwitchLocked()) {
                runCatching { tunFd?.close() }
                tunFd = null
                killSwitchTunnel = false
                if (!keepNetworkMonitor) unregisterPhysicalNetworkCallback()
                ensureNativeFilterAndPolicyInitialized(tunnelActive = false)
            }
            return
        }
        killSwitchTunnel = false
        runCatching { tunFd?.close() }
        tunFd = null
        if (!keepNetworkMonitor) unregisterPhysicalNetworkCallback()
        ResolverRuntime.stop()
        runCatching { SubCtrlHandler.sharedGeoBinder(this).unbind() }
        VpnUiState.setState(state, errorReason = errorReason)
        AwgTileService.syncState(this, false)
        ensureNativeFilterAndPolicyInitialized(tunnelActive = false)
    }

    private fun failTunnelStart(reason: String): Boolean {
        Log.w(TAG, "tunnel_start_failed reason=$reason")
        val retryable = isDesiredConnected() && !destroyed && TunnelRecoveryLogic.isAutoRetryableError(reason)
        if (!retryable) {
            setDesiredConnected(false)
            waitingForNetwork = false
            cancelAutoReconnect()
        }
        teardownTunnelLocked(
            stopNative = false, bumpGen = false,
            state = if (retryable) VpnConnectionState.RECONNECTING else VpnConnectionState.ERROR,
            errorReason = reason, enterKillSwitch = true, keepNetworkMonitor = retryable,
        )
        if (retryable) {
            registerPhysicalNetworkCallback()
            val nh = synchronized(netLock) { currentPhysicalNetHandle }
            waitingForNetwork = (nh == 0L)
            if (nh != 0L) scheduleAutoReconnect() else statsHandler.post { if (!destroyed && waitingForNetwork && isDesiredConnected()) updateNotification("Waiting for network...") }
        }
        return false
    }

    private fun beginConnecting(countryCode: String): Int = synchronized(tunnelLock) {
        val gen = connectGen.incrementAndGet()
        VpnUiState.setState(VpnConnectionState.CONNECTING, activeCountryCode = countryCode.ifEmpty { null })
        gen
    }

    private fun beginConnectingIfCurrent(countryCode: String, expectedGen: Int): Int? = synchronized(tunnelLock) {
        if (destroyed || connectGen.get() != expectedGen) return@synchronized null
        beginConnecting(countryCode)
    }

    private fun failTunnelStartIfCurrent(reason: String, expectedGen: Int): Boolean = synchronized(tunnelLock) {
        if (connectGen.get() != expectedGen) false else failTunnelStart(reason)
    }

    private fun startTunnelSession(
        uapiRaw: String, splitMode: String, tlsBundle: String, disableIpv6: Boolean, compactCache: Boolean,
        countryCode: String = "",
        allowDefaultTestUapi: Boolean = false,
        tunnelDns: String = "",
        iface: IfaceParams = IfaceParams(),
        expectedGen: Int = -1,
        preserveRecovery: Boolean = false,
    ): Boolean = synchronized(tunnelLock) {
        if (expectedGen != -1 && connectGen.get() != expectedGen) return@synchronized false
        val uapi = if (uapiRaw.isNotEmpty()) uapiRaw else if (allowDefaultTestUapi) buildDefaultTestUapi() else return@synchronized failTunnelStart("no_active_config")
        stopStatsTicker()
        if (nativeTunnelActive || standbyDirectActive) {
            AwgCoreBridge.nativeTunnelStop()
            nativeTunnelActive = false
            standbyDirectActive = false
        }
        val previousTun = tunFd
        connectingStartedMs = System.currentTimeMillis()
        lastRebindMs = connectingStartedMs
        VpnUiState.setState(VpnConnectionState.CONNECTING, activeCountryCode = countryCode.ifEmpty { null })
        AwgTileService.syncState(this, true)
        registerPhysicalNetworkCallback()
        val cm = getSystemService(ConnectivityManager::class.java)
        val (physNet, netHandle) = resolvePhysicalNetwork(cm)
        val rootKeyBytes = assets.open("root.key").use { it.readBytes() }
        if (prepare(this) != null) return@synchronized failTunnelStart("vpn_prepare_required")
        if (!privateDnsAllowsTunnel()) return@synchronized failTunnelStart("private_dns_required")
        tunnelEstablishing = true
        try {
        val rrc = ResolverRuntime.start(filesDir, rootKeyBytes, tlsBundle, disableIpv6, compactCache, netHandle, protector = socketProtector)
        if (rrc != 0) {
            Log.e(TAG, "tunnel_start resolver failed rc=$rrc")
            return@synchronized failTunnelStart("resolver_failed_$rrc")
        }
        val uiStore = SubCtrlHandler.sharedUiStore(this)
        val geoBinder = SubCtrlHandler.sharedGeoBinder(this)
        if (!uiStore.isFakeGpsEnabled()) {
            runCatching { geoBinder.unbind() }
        } else if (countryCode.isNotBlank()) {
            val geoCfg = SubCtrlHandler.loadGeoConfig(this)
            val place = SubCtrlHandler.resolveGeoPlace(this, countryCode)
            if (place != null) {
                if (geoBinder.activeStatus()?.place?.id != place.id) {
                    val bound = runCatching { geoBinder.bindForPlace(place, geoCfg) }.getOrNull()
                    if (bound == null || !bound.applied) {
                        val reason = bound?.reason ?: "exception"
                        if (reason == "mock_location_denied") {
                            runCatching { geoBinder.unbind() }
                            uiStore.setFakeGpsEnabled(false)
                            Log.w(TAG, "fake_gps_mock_denied_degrading country=$countryCode")
                        } else {
                            return@synchronized failTunnelStart("geo_bind_failed:$reason")
                        }
                    }
                }
            } else {
                runCatching { geoBinder.unbind() }
                Log.w(TAG, "geo_place_missing country=${countryCode.trim()} skipping fake gps binding")
            }
        }
        val effDns = tunnelDns.ifBlank { iface.dns }
        val routes = RoutesStore.load(this)
        val builder = Builder()
            .setSession("awg-tunnel")
            .setMtu(iface.mtu)
            .addAddress(iface.addressV4, 32)
            .addAddress("fd00::1", 128)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addRoute(iface.localDnsV4, 32)
            .addDnsServer(iface.localDnsV4)
            .setBlocking(false)
        when (routes.appMode) {
            AppRouteMode.BYPASS_SELECTED -> if (!isLockdownEnabled) {
                routes.selectedApps.forEach { pkg ->
                    if (pkg != packageName) runCatching { builder.addDisallowedApplication(pkg) }
                }
            } else {
                Log.w(TAG, "lockdown_enabled_skip_disallowed_apps")
            }
            AppRouteMode.ONLY_SELECTED -> {
                routes.selectedApps.forEach { pkg ->
                    if (pkg != packageName) runCatching { builder.addAllowedApplication(pkg) }
                }
                runCatching { builder.addAllowedApplication(packageName) }
            }
            AppRouteMode.ALL_VPN -> Unit
        }
        val pfd: ParcelFileDescriptor = builder.establish() ?: return@synchronized failTunnelStart("tun_establish_failed")
        if (physNet != null) runCatching { setUnderlyingNetworks(arrayOf(physNet)) }
        val detached = try {
            ensureNativeFilterAndPolicyInitialized(splitMode = splitMode, tunnelActive = true, tunnelDns = effDns, iface = iface)
            pfd.detachFd()
        } catch (t: Throwable) {
            runCatching { pfd.close() }
            throw t
        }
        val trc = AwgCoreBridge.nativeTunnelStart(detached, uapi, netHandle, splitMode)
        if (trc != 0) {
            Log.e(TAG, "nativeTunnelStart failed rc=$trc net_handle=$netHandle")
            return@synchronized failTunnelStart("tunnel_start_failed_$trc")
        }
        tunFd = pfd
        killSwitchTunnel = false
        waitingForNetwork = false
        recoveryState = TunnelRecoveryLogic.onTunnelSessionStarted(recoveryState, preserveRecovery)
        runCatching { previousTun?.close() }
        nativeTunnelActive = true
        lastTunnelSnapshot = PauseSnapshot(uapi, splitMode, tlsBundle, disableIpv6, countryCode, effDns, iface)
        clearPauseStateLocked()
        ResolverRuntime.setTunnelActive(true, netHandle)
        val sid = statsSessionId.incrementAndGet()
        startStatsTicker(if (expectedGen != -1) expectedGen else connectGen.get(), sid)
        Log.i(TAG, "tunnel_start rc=$trc net_handle=$netHandle mode=$splitMode")
        return@synchronized true
        } finally {
            tunnelEstablishing = false
        }
    }

    private fun startStandbyDirectSession(disableIpv6: Boolean, compactCache: Boolean): Boolean = synchronized(tunnelLock) {
        stopStatsTicker()
        if (nativeTunnelActive || standbyDirectActive) {
            AwgCoreBridge.nativeTunnelStop()
            nativeTunnelActive = false
            standbyDirectActive = false
        }
        val previousTun = tunFd
        if (prepare(this) != null) return@synchronized false
        registerPhysicalNetworkCallback()
        val cm = getSystemService(ConnectivityManager::class.java)
        val (physNet, netHandle) = resolvePhysicalNetwork(cm)
        val rootKeyBytes = assets.open("root.key").use { it.readBytes() }
        tunnelEstablishing = true
        var establishedPfd: ParcelFileDescriptor? = null
        var started = false
        try {
            val rrc = ResolverRuntime.start(
                filesDir, rootKeyBytes, "", disableIpv6, compactCache, netHandle,
                protector = socketProtector, tunnelActive = false,
            )
            if (rrc != 0) return@synchronized false
            val pfd = Builder()
                .setSession("awg-home-standby")
                .setMtu(1280)
                .addAddress("10.255.0.2", 32)
                .addAddress("fd00::1", 128)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addRoute("10.255.0.1", 32)
                .addDnsServer("10.255.0.1")
                .setBlocking(false)
                .establish() ?: return@synchronized false
            establishedPfd = pfd
            if (physNet != null) runCatching { setUnderlyingNetworks(arrayOf(physNet)) }
            ensureNativeFilterAndPolicyInitialized(splitMode = "direct", tunnelActive = false)
            val detached = pfd.detachFd()
            establishedPfd = null
            val rc = AwgCoreBridge.nativeTunnelStartStandby(detached, netHandle)
            if (rc != 0) {
                return@synchronized false
            }
            tunFd = pfd
            killSwitchTunnel = false
            nativeTunnelActive = false
            standbyDirectActive = true
            runCatching { previousTun?.close() }
            ResolverRuntime.setTunnelActive(false, netHandle)
            VpnUiState.setState(VpnConnectionState.DISCONNECTED)
            Log.i(TAG, "horizon_standby_direct active=true net_handle=$netHandle")
            started = true
            return@synchronized true
        } finally {
            tunnelEstablishing = false
            if (!started) {
                runCatching { establishedPfd?.close() }
                teardownTunnelLocked(
                    stopNative = true, bumpGen = false, state = VpnConnectionState.DISCONNECTED, enterKillSwitch = true,
                )
            }
        }
    }

    private fun handlePauseStart(ttlSec: Int, startId: Int, rr: ResultReceiver? = null): Int {
        cancelAutoReconnect()
        waitingForNetwork = false
        synchronized(tunnelLock) {
            connectGen.incrementAndGet()
            statsHandler.removeCallbacks(pauseResumeRunnable)
            if (nativeTunnelActive) {
                pauseSnapshot = lastTunnelSnapshot
            }
        }
        runCatching { AwgCoreBridge.nativePauseStartJson(ttlSec) }
        if (!startStandbyDirectSession(disableIpv6 = true, compactCache = isLowRamDevice())) {
            val keep = synchronized(tunnelLock) {
                clearPauseStateLocked()
                killSwitchTunnel || tunFd != null
            }
            rr?.send(1, Bundle())
            if (keep) {
                updateNotification("Kill switch active")
                return START_STICKY
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        statsHandler.postDelayed(pauseResumeRunnable, ttlSec.toLong() * 1000L)
        updateNotification("Paused (${ttlSec}s)")
        rr?.send(0, Bundle())
        return START_STICKY
    }

    private fun handlePauseResume(startId: Int, rr: ResultReceiver? = null): Int {
        val snap = synchronized(tunnelLock) {
            statsHandler.removeCallbacks(pauseResumeRunnable)
            val s = pauseSnapshot
            pauseSnapshot = null
            runCatching { AwgCoreBridge.nativePauseResumeJson() }
            s
        }
        if (snap != null) {
            val ok = startTunnelSession(
                snap.uapi,
                snap.splitMode,
                snap.tlsBundle,
                snap.disableIpv6,
                isLowRamDevice(),
                snap.countryCode,
                allowDefaultTestUapi = false,
                tunnelDns = snap.tunnelDns,
                iface = snap.iface,
            )
            if (ok) {
                updateNotification(getString(R.string.notif_tunnel_active))
                rr?.send(0, Bundle())
                return START_STICKY
            }
        }
        var keep = false
        synchronized(tunnelLock) {
            teardownTunnelLocked(
                stopNative = true, bumpGen = true, state = VpnConnectionState.DISCONNECTED, enterKillSwitch = true,
            )
            keep = killSwitchTunnel || tunFd != null
        }
        rr?.send(0, Bundle())
        if (!keep) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        updateNotification("Kill switch active")
        return START_STICKY
    }

    private fun stopTunnelSession(startId: Int): Int {
        setDesiredConnected(false)
        waitingForNetwork = false
        cancelAutoReconnect()
        var killActive = false
        synchronized(tunnelLock) {
            teardownTunnelLocked(
                stopNative = true, bumpGen = true, state = VpnConnectionState.DISCONNECTED, enterKillSwitch = true,
            )
            killActive = killSwitchTunnel
        }
        if (killActive) {
            updateNotification("Kill switch active")
            return START_STICKY
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf(startId)
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        Log.w(TAG, "vpn_revoked_by_system")
        setDesiredConnected(false)
        waitingForNetwork = false
        cancelAutoReconnect()
        synchronized(tunnelLock) {
            teardownTunnelLocked(stopNative = true, bumpGen = true, state = VpnConnectionState.DISCONNECTED)
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        super.onRevoke()
    }

    private fun runVpnAndFgsProbe(): Bundle {
        val out = Bundle().apply { putBoolean("fgs_special_use_ok", true) }
        val prep = prepare(this)
        out.putBoolean("vpn_prepare_null", prep == null)
        out.putInt("owner_uid_self", Process.myUid())
        if (prep != null) return out

        val b = Builder()
            .setSession("awg-probe")
            .addAddress("10.255.0.2", 30)
            .addAddress("fd00::1", 128)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDnsServer("10.255.0.1")
        val exclOk = if (Build.VERSION.SDK_INT >= 33) {
            b.excludeRoute(IpPrefix(InetAddress.getByName("192.0.2.0"), 24))
            true
        } else {
            false
        }
        out.putBoolean("exclude_route_ok", exclOk)

        val pfd = b.establish()
        if (pfd != null) {
            pfd.use {
                out.putBoolean("vpn_establish_ok", true)
                probeOwnerUid(out)
            }
        }
        return out
    }

    private fun probeOwnerUid(out: Bundle) {
        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            var uid = -1
            var tunUid = -1
            ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { srv ->
                Socket(InetAddress.getLoopbackAddress(), srv.localPort).use { cli ->
                    srv.accept().use {
                        java.net.DatagramSocket(InetSocketAddress(InetAddress.getByName("10.255.0.2"), 0)).use { ds ->
                            val remote = InetSocketAddress(InetAddress.getByName("198.51.100.1"), 443)
                            ds.connect(remote)
                            val local = InetSocketAddress(ds.localAddress, ds.localPort)
                            for (attempt in 0 until 15) {
                                if (uid < 0) {
                                    uid = cm.getConnectionOwnerUid(
                                        OsConstants.IPPROTO_TCP,
                                        cli.localSocketAddress as InetSocketAddress,
                                        cli.remoteSocketAddress as InetSocketAddress,
                                    )
                                }
                                if (tunUid < 0) {
                                    tunUid = cm.getConnectionOwnerUid(OsConstants.IPPROTO_UDP, local, remote)
                                }
                                if (uid >= 0 && tunUid >= 0) break
                                Thread.sleep(50L)
                            }
                        }
                    }
                }
            }
            out.putInt("owner_uid_vpn", uid)
            out.putInt("owner_uid_tun", tunUid)
        } catch (t: Throwable) {
            out.putInt("owner_uid_vpn", -1)
            out.putInt("owner_uid_tun", -1)
            out.putString("owner_uid_err", t.javaClass.simpleName + ":" + (t.message ?: ""))
        }
    }

    private fun runtimeKey(
        config: GatewayConfig,
        apiKey: String,
        serviceType: String,
        userCountryCode: String,
    ): String {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(config.toAbiJson().toByteArray(Charsets.UTF_8))
        md.update(0)
        md.update(apiKey.toByteArray(Charsets.UTF_8))
        val apiKeySha256 = md.digest().joinToString("") { "%02x".format(it) }
        return "$apiKeySha256|$serviceType|$userCountryCode"
    }

    private fun subscriptionClientFor(
        gwStore: GatewayConfigStore,
        gwConfig: GatewayConfig,
        apiKey: String,
        netHandle: Long,
        uiStore: SubscriptionUiStore,
    ): SubscriptionRuntime {
        val installationUuid = uiStore.installationUuid()
        val serviceType = uiStore.serviceType()
        val userCountryCode = uiStore.userCountryCode()
        val key = runtimeKey(gwConfig, apiKey, serviceType, userCountryCode)
        synchronized(subLock) {
            if (destroyed) throw IllegalStateException("service_destroyed")
            val existing = subRuntime
            if (existing != null && subRuntimeKey == key) {
                AwgCoreBridge.nativeSetProtectCallback(socketProtector)
                AwgCoreBridge.nativeOnNetworkChanged(netHandle)
                return existing
            }
            runCatching { existing?.close() }
            subRuntime = null
            subRuntimeKey = ""
            val transport = GatewayTransport.create(gwConfig, netHandle, socketProtector, gwStore)
            val created = try {
                val client = SubscriptionClient(
                    post = transport::post,
                    keyFactory = {
                        val privateKey = AwgCoreBridge.nativeX25519PrivateKey()
                            ?: throw IllegalStateException("X25519 generation failed")
                        val publicKey = AwgCoreBridge.nativeX25519PublicKey(privateKey)
                        if (publicKey == null) {
                            privateKey.fill(0)
                            throw IllegalStateException("X25519 public derivation failed")
                        }
                        X25519KeyPair(privateKey, publicKey)
                    },
                    auth = SubscriptionAuth(
                        apiKey = apiKey,
                        userCountryCode = userCountryCode,
                        serviceType = serviceType,
                    ),
                    installationUuid = installationUuid,
                    appLanguage = Locale.getDefault().language.ifBlank { "en" },
                    subscriptionEndDate = uiStore.subscriptionEndDate(),
                    subscriptionExpiredByServer = uiStore.subscriptionExpiredByServer(),
                    extractGatewayConfig = { r, k, d1, d2 -> AwgCoreBridge.nativeExtractGatewayConfig(r, k, d1, d2) },
                    decodeVpnUri = { u -> AwgCoreBridge.nativeDecodeVpnUri(u) },
                    buildPremiumV2VpnKey = { n, d, st, sp, uc, ak ->
                        AwgCoreBridge.nativeBuildPremiumV2VpnKey(n, d, st, sp, uc, ak)
                    },
                )
                SubscriptionRuntime(client, transport)
            } catch (t: Throwable) {
                runCatching { transport.close() }
                throw t
            }
            subRuntime = created
            subRuntimeKey = key
            return created
        }
    }

    private fun resolveTunnelUapi(rawConfig: String): String? {
        val trimmed = rawConfig.trimStart()
        if (trimmed.isEmpty()) return null
        if (trimmed.startsWith("[Interface]", ignoreCase = true) || trimmed.startsWith("{")) {
            return AwgCoreBridge.nativeProfileToUapi(rawConfig, "awg.conf")?.takeIf { it.isNotBlank() }
        }
        return VpnUiState.resolveUiUapi(rawConfig, AwgCoreBridge::nativeProfileToUapi)
            ?: rawConfig.takeIf { rawConfig.lineSequence().any { it.startsWith("private_key=") } }
    }

    private fun escJson(s: String): String = buildString(s.length + 8) {
        for (c in s) when (c) {
            '\\' -> append("\\\\")
            '"' -> append("\\\"")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> if (c.code < 0x20) append("\\u").append(c.code.toString(16).padStart(4, '0')) else append(c)
        }
    }

    private fun importGatewayBootstrap(gwStore: GatewayConfigStore, rawJson: String): GatewayOpOutcome {
        val clean = rawJson.removePrefix("\uFEFF").trim()
        val cfg = gwStore.importBootstrap(clean)
        synchronized(subLock) { runCatching { subRuntime?.close() }; subRuntime = null; subRuntimeKey = "" }
        gwStore.deleteSecret(GatewaySecretKind.PROXY_STATE)
        val json = "{\"ok\":true,\"cmd\":\"sub-import-gateway\",\"gateway_endpoint\":\"${escJson(cfg.gatewayEndpoint)}\"}"
        return GatewayOpOutcome(true, json)
    }

    private fun runSubKeyOp(
        intent: Intent,
        cmd: String,
        params: dev.awg.suite.ctrl.SubCtrlParams,
        gwStore: GatewayConfigStore,
        uiStore: SubscriptionUiStore,
        apiKey: String,
        extraBundle: Bundle,
    ): GatewayOpOutcome? {
        if (cmd == "sub-import-gateway") {
            val rawJson = (intent.getStringExtra("gateway_json") ?: intent.getStringExtra("key")).orEmpty().trim()
            if (rawJson.isBlank()) return GatewayOpOutcome(false, SubCtrlHandler.errorJson(cmd, "missing_gateway_config"), errorReason = "missing_gateway_config")
            return importGatewayBootstrap(gwStore, rawJson)
        }
        if (cmd == "sub-import-key") {
            val rawKey = intent.getStringExtra("key").orEmpty()
            if (rawKey.isBlank()) return GatewayOpOutcome(false, SubCtrlHandler.errorJson(cmd, "missing_key"), errorReason = "missing_key")
            if (GatewayConfig.isBootstrapJson(rawKey)) return importGatewayBootstrap(gwStore, rawKey)
            val offlineClient = SubscriptionClient(
                auth = SubscriptionAuth(userCountryCode = uiStore.userCountryCode(), serviceType = uiStore.serviceType()),
                decodeVpnUri = { u -> AwgCoreBridge.nativeDecodeVpnUri(u) },
            )
            val info = SubscriptionSwitchController(offlineClient, uiStore).importKey(rawKey)
            gwStore.putSecret(GatewaySecretKind.API_KEY, info.apiKey.toByteArray(Charsets.UTF_8))
            gwStore.putSubscriptionVpnKey(info.vpnKey)
            synchronized(subLock) { runCatching { subRuntime?.close() }; subRuntime = null; subRuntimeKey = "" }
            val json = "{\"ok\":true,\"cmd\":\"sub-import-key\",\"service_type\":\"${escJson(info.serviceType)}\"," +
                "\"service_protocol\":\"${escJson(info.serviceProtocol)}\",\"user_country_code\":\"${escJson(info.userCountryCode)}\"," +
                "\"vpn_key_saved\":${info.vpnKey.isNotEmpty()}}"
            return GatewayOpOutcome(true, json)
        }
        if (cmd == "sub-export-key") {
            if (apiKey.isBlank()) return GatewayOpOutcome(false, SubCtrlHandler.errorJson(cmd, "missing_subscription_key"), errorReason = "missing_subscription_key")
            val offlineClient = SubscriptionClient(
                auth = SubscriptionAuth(apiKey = apiKey, userCountryCode = uiStore.userCountryCode(), serviceType = uiStore.serviceType()),
                installationUuid = uiStore.installationUuid(),
                buildPremiumV2VpnKey = { n, d, st, sp, uc, ak -> AwgCoreBridge.nativeBuildPremiumV2VpnKey(n, d, st, sp, uc, ak) },
            )
            val reqName = intent.getStringExtra("name").orEmpty()
            val reqDesc = intent.getStringExtra("description").orEmpty()
            val storedKey = if (reqName.isBlank() && reqDesc.isBlank()) {
                runCatching { gwStore.getSubscriptionVpnKey() }.getOrNull() ?: uiStore.subscriptionVpnKey().orEmpty()
            } else ""
            val exported = storedKey.ifBlank {
                SubscriptionSwitchController(offlineClient, uiStore).exportV2Key(
                    apiKey = apiKey,
                    name = reqName.ifBlank { uiStore.subscriptionName() },
                    description = reqDesc.ifBlank { uiStore.subscriptionDescription() },
                    protocol = params.protocol,
                )
            }
            extraBundle.putString("vpn_key", exported)
            val json = "{\"ok\":true,\"cmd\":\"sub-export-key\",\"exported\":true,\"scheme\":\"vpn://\"," +
                "\"length\":${exported.length},\"service_type\":\"${escJson(uiStore.serviceType())}\"," +
                "\"user_country_code\":\"${escJson(uiStore.userCountryCode())}\"}"
            return GatewayOpOutcome(true, json)
        }
        return null
    }

    @Suppress("DEPRECATION")
    private fun getResultReceiverExtra(intent: Intent): ResultReceiver? =
        if (Build.VERSION.SDK_INT >= 33) {
            intent.getParcelableExtra(EXTRA_RESULT_RECEIVER, ResultReceiver::class.java)
        } else {
            intent.getParcelableExtra(EXTRA_RESULT_RECEIVER)
        }

    private fun handleSubOp(intent: Intent, startId: Int): Int {
        val rr = getResultReceiverExtra(intent)
        val cmd = intent.getStringExtra("sub_cmd").orEmpty()
        if (cmd == "sub-switch") { cancelAutoReconnect(); waitingForNetwork = false }
        val params = SubCtrlHandler.paramsFromIntent(intent)
        val splitMode = intent.getStringExtra(EXTRA_SPLIT_MODE) ?: "ru-bypass"
        val tlsBundle = intent.getStringExtra(EXTRA_TLS_BUNDLE) ?: ""
        val disableIpv6 = intent.getBooleanExtra(EXTRA_DISABLE_IPV6, true)
        val compactCache = resolveCompactCache(intent)
        val subGen = synchronized(tunnelLock) { connectGen.get() }
        activeOps.incrementAndGet()
        subOpExec.execute {
            val extraBundle = Bundle()
            val outcome = try {
                val gwStore = GatewayConfigStore.forContext(this)
                val uiStore = SubCtrlHandler.sharedUiStore(this)
                val apiKeyBytes = runCatching { gwStore.getSecret(GatewaySecretKind.API_KEY) }.getOrNull()
                val apiKey = try { apiKeyBytes?.toString(Charsets.UTF_8).orEmpty() } finally { apiKeyBytes?.fill(0) }
                runSubKeyOp(intent, cmd, params, gwStore, uiStore, apiKey, extraBundle) ?: run {
                    if (cmd == "sub-delete-subscription") {
                        captchaLeaseUntilMs = 0L
                        val gwConfig = runCatching { gwStore.loadBootstrap() }.getOrNull()
                        val savedIds = runCatching { ProfileImporter(FilesDirIpc.fromFilesDir(filesDir)).listSavedIds().toSet() }.getOrDefault(emptySet())
                        val activeCc = uiStore.activeCountryCode().orEmpty()
                        val activeIsSaved = activeCc.isNotEmpty() && activeCc in savedIds
                        if (!activeIsSaved) {
                            setDesiredConnected(false)
                            waitingForNetwork = false
                            cancelAutoReconnect()
                        }
                        if (apiKey.isNotBlank() && gwConfig != null && activeCc.isNotEmpty() && !activeIsSaved) {
                            runCatching {
                                val canReg = synchronized(tunnelLock) {
                                    if (destroyed) false else { registerPhysicalNetworkCallback(); true }
                                }
                                if (canReg) {
                                    val (_, nh) = resolvePhysicalNetwork(getSystemService(ConnectivityManager::class.java))
                                    subscriptionClientFor(gwStore, gwConfig, apiKey, nh, uiStore).client.revokeConfig(activeCc)
                                }
                            }
                        }
                        synchronized(subLock) { runCatching { subRuntime?.close() }; subRuntime = null; subRuntimeKey = "" }
                        synchronized(tunnelLock) {
                            if (!activeIsSaved && (nativeTunnelActive || standbyDirectActive || tunFd != null || VpnUiState.snapshot().state == VpnConnectionState.CONNECTING)) {
                                teardownTunnelLocked(
                                    stopNative = true, bumpGen = true, state = VpnConnectionState.DISCONNECTED, enterKillSwitch = true,
                                )
                            } else if (!activeIsSaved) {
                                connectGen.incrementAndGet()
                            }
                            gwStore.deleteSecret(GatewaySecretKind.API_KEY)
                            gwStore.deleteSecret(GatewaySecretKind.CACHED_CONFIG)
                            gwStore.deleteSecret(GatewaySecretKind.HEADER_PROTECTION_KEY)
                            gwStore.deleteSecret(GatewaySecretKind.PROXY_STATE)
                            gwStore.deleteSubscriptionVpnKey()
                        }
                        uiStore.clearSubscriptionState(savedIds)
                        return@run GatewayOpOutcome(true, "{\"ok\":true,\"cmd\":\"sub-delete-subscription\",\"deleted\":true}")
                    }
                    if (apiKey.isBlank()) {
                        return@run GatewayOpOutcome(false, SubCtrlHandler.errorJson(cmd, "missing_subscription_key"), errorReason = "missing_subscription_key")
                    }
                    val gwConfig = runCatching { gwStore.loadBootstrap() }.getOrNull()
                    if (gwConfig == null) {
                        GatewayOpOutcome(false, SubCtrlHandler.notConfiguredJson(this, cmd, params), errorReason = "gateway_not_configured")
                    } else {
                        val canReg = synchronized(tunnelLock) {
                            if (destroyed) false else { registerPhysicalNetworkCallback(); true }
                        }
                        if (!canReg) {
                            return@run GatewayOpOutcome(false, SubCtrlHandler.errorJson(cmd, "service_destroyed"), errorReason = "service_destroyed")
                        }
                        val cm = getSystemService(ConnectivityManager::class.java)
                        val (_, netHandle) = resolvePhysicalNetwork(cm)
                        val rt = subscriptionClientFor(gwStore, gwConfig, apiKey, netHandle, uiStore)
                        when (cmd) {
                            "sub-native-config" -> {
                                val code = params.country.trim().uppercase(Locale.ROOT)
                                val nativeConf = SubscriptionSwitchController(rt.client, uiStore).fetchNativeConfig(code, params.protocol)
                                extraBundle.putString("native_config", nativeConf)
                                GatewayOpOutcome(
                                    true,
                                    "{\"ok\":true,\"cmd\":\"sub-native-config\",\"country\":\"${escJson(code)}\"," +
                                        "\"protocol\":\"${escJson(params.protocol)}\",\"config_bytes\":${nativeConf.toByteArray(Charsets.UTF_8).size}}",
                                )
                            }
                            "sub-revoke-device" -> {
                                val uuid = intent.getStringExtra("uuid").orEmpty()
                                if (uuid.isBlank()) {
                                    GatewayOpOutcome(false, SubCtrlHandler.errorJson(cmd, "missing_uuid"), errorReason = "missing_uuid")
                                } else {
                                    val code = params.country.trim().uppercase(Locale.ROOT)
                                    val revoked = SubscriptionSwitchController(rt.client, uiStore).revokeExternalDevice(uuid, code)
                                    GatewayOpOutcome(
                                        revoked,
                                        "{\"ok\":$revoked,\"cmd\":\"sub-revoke-device\",\"country\":\"${escJson(code)}\",\"revoked\":$revoked}",
                                        errorReason = if (revoked) "" else "revoke_failed",
                                    )
                                }
                            }
                            "sub-get-info" -> {
                                val info = rt.client.fetchInfo()
                                extraBundle.putString("info_json", info.rawJson)
                                if (info.expiresAt.isNotEmpty()) uiStore.setSubscriptionEndDate(info.expiresAt)
                                if (info.subscriptionStatus.isNotEmpty()) {
                                    uiStore.setSubscriptionExpiredByServer(info.subscriptionStatus.equals("expired", ignoreCase = true))
                                }
                                GatewayOpOutcome(
                                    true,
                                    "{\"ok\":true,\"cmd\":\"sub-get-info\",\"status\":\"${escJson(info.subscriptionStatus)}\",\"expires_at\":\"${escJson(info.expiresAt)}\"}",
                                )
                            }
                            "sub-renewal-link" -> {
                                val url = rt.client.fetchRenewalLink()
                                extraBundle.putString("renewal_url", url)
                                GatewayOpOutcome(
                                    true,
                                    "{\"ok\":true,\"cmd\":\"sub-renewal-link\",\"renewal_url\":\"${escJson(url)}\"}",
                                )
                            }
                            "sub-reload-config" -> {
                                val code = params.country.trim().uppercase(Locale.ROOT)
                                if (!SubCtrlHandler.isValidCountryCode(code)) {
                                    GatewayOpOutcome(false, SubCtrlHandler.errorJson(cmd, "invalid_country_code"), errorReason = "invalid_country_code")
                                } else {
                                    val protocols = uiStore.loadServices().firstOrNull { it.code.equals(code, true) }?.protocols.orEmpty()
                                    val proto = params.protocol.ifBlank { uiStore.activeProtocol() ?: "awg" }
                                    when (val cfg = rt.client.fetchConfig(code, proto, isConnectEvent = false, availableProtocols = protocols)) {
                                        is dev.awg.suite.gateway.subscription.ConfigSuccess -> {
                                            val eff = cfg.rawConfig.ifBlank { cfg.uapiConfig }
                                            gwStore.putSecret(GatewaySecretKind.CACHED_CONFIG, eff.toByteArray(Charsets.UTF_8))
                                            uiStore.setActiveCountryCode(code)
                                            if (cfg.publicKeyExpiresAt.isNotBlank()) {
                                                uiStore.loadAccountInfo()?.let { info -> uiStore.saveAccountInfo(info.copy(publicKeyExpiresAt = cfg.publicKeyExpiresAt)) }
                                            }
                                            GatewayOpOutcome(true, "{\"ok\":true,\"cmd\":\"sub-reload-config\",\"country\":\"${escJson(code)}\",\"key_expires_at\":\"${escJson(cfg.publicKeyExpiresAt)}\"}")
                                        }
                                        is dev.awg.suite.gateway.subscription.ConfigCaptchaRequired -> GatewayOpOutcome(
                                            false, SubCtrlHandler.errorJson(cmd, "captcha_required"), captchaChallenge = cfg.challenge, errorReason = "captcha_required",
                                        )
                                        is dev.awg.suite.gateway.subscription.ConfigFailure -> GatewayOpOutcome(
                                            false, SubCtrlHandler.errorJson(cmd, cfg.message.ifEmpty { cfg.kind.name }), errorReason = cfg.message.ifEmpty { cfg.kind.name },
                                        )
                                        else -> GatewayOpOutcome(false, SubCtrlHandler.errorJson(cmd, "reload_failed"), errorReason = "reload_failed")
                                    }
                                }
                            }
                            "sub-revoke-native-config" -> {
                                val code = params.country.trim().uppercase(Locale.ROOT)
                                val revoked = rt.client.revokeNativeConfig(code, params.protocol)
                                GatewayOpOutcome(
                                    revoked,
                                    "{\"ok\":$revoked,\"cmd\":\"sub-revoke-native-config\",\"country\":\"${escJson(code)}\",\"protocol\":\"${escJson(params.protocol)}\",\"revoked\":$revoked}",
                                    errorReason = if (revoked) "" else "revoke_failed",
                                )
                            }
                            else -> {
                                SubCtrlHandler.executeGatewayOp(this, cmd, params, rt.client) { code, rawConfig ->
                                    val uapi = resolveTunnelUapi(rawConfig) ?: return@executeGatewayOp false
                                    if (prepare(this) != null) return@executeGatewayOp false
                                    val iface = extractInterfaceParams(rawConfig)
                                    synchronized(tunnelLock) {
                                        if (connectGen.get() != subGen || destroyed) return@synchronized false
                                        val started = runCatching {
                                            startTunnelSession(
                                                uapi, splitMode, tlsBundle, disableIpv6, compactCache,
                                                countryCode = code, allowDefaultTestUapi = false,
                                                tunnelDns = iface.dns, iface = iface, expectedGen = subGen,
                                            )
                                        }.getOrElse { failTunnelStart("tunnel_start_exception") }
                                        if (started) {
                                            cancelAutoReconnect()
                                            waitingForNetwork = false
                                            setDesiredConnected(true)
                                            runCatching { gwStore.putSecret(GatewaySecretKind.CACHED_CONFIG, rawConfig.toByteArray(Charsets.UTF_8)) }
                                        }
                                        started
                                    }
                                }.also { res ->
                                    if (cmd == "sub-revoke" && res.ok) {
                                        val savedIds = runCatching { ProfileImporter(FilesDirIpc.fromFilesDir(filesDir)).listSavedIds().toSet() }.getOrDefault(emptySet())
                                        val curCc = VpnUiState.snapshot().activeCountryCode.ifBlank { uiStore.activeCountryCode().orEmpty() }
                                        val reqCc = params.country.trim()
                                        val shouldStop = curCc !in savedIds && (reqCc.isEmpty() || curCc.equals(reqCc, ignoreCase = true))
                                        synchronized(tunnelLock) {
                                            if (shouldStop) {
                                                setDesiredConnected(false)
                                                waitingForNetwork = false
                                                cancelAutoReconnect()
                                            }
                                            if (shouldStop && (nativeTunnelActive || tunFd != null || VpnUiState.snapshot().state == VpnConnectionState.CONNECTING)) {
                                                teardownTunnelLocked(
                                                    stopNative = true, bumpGen = true, state = VpnConnectionState.DISCONNECTED, enterKillSwitch = true,
                                                )
                                            } else if (shouldStop) {
                                                connectGen.incrementAndGet()
                                            }
                                            runCatching { gwStore.deleteSecret(GatewaySecretKind.CACHED_CONFIG) }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (t: Throwable) {
                GatewayOpOutcome(false, SubCtrlHandler.errorJson(cmd, t.javaClass.simpleName), errorReason = t.message ?: t.javaClass.simpleName)
            }
            val bundle = Bundle(extraBundle).apply {
                putString("json", outcome.json)
                putBoolean("ok", outcome.ok)
                putString("reason", outcome.errorReason)
                outcome.captchaChallenge?.let { ch ->
                    putString("captcha_id", ch.id)
                    putString("captcha_image", ch.image)
                    putString("captcha_hint", ch.hint)
                }
            }
            if (outcome.captchaChallenge != null) {
                captchaLeaseUntilMs = System.currentTimeMillis() + 120_000L
                statsHandler.postDelayed({ if (!destroyed && !hasActiveRuntime()) { stopForeground(STOP_FOREGROUND_REMOVE); stopSelf(startId) } }, 121_000L)
            } else if (cmd == "sub-switch" && outcome.ok) {
                captchaLeaseUntilMs = 0L
            }
            activeOps.decrementAndGet()
            rr?.send(if (outcome.ok) 0 else 1, bundle)
            Handler(Looper.getMainLooper()).post {
                if (hasActiveRuntime()) {
                    if (nativeTunnelActive) updateNotification(getString(R.string.notif_tunnel_active))
                    else if (killSwitchTunnel) updateNotification("Kill switch active")
                } else {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf(startId)
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = super.onBind(intent)

    override fun onDestroy() {
        statsHandler.removeCallbacks(pauseResumeRunnable)
        cancelAutoReconnect()
        synchronized(tunnelLock) {
            destroyed = true
            val snap = VpnUiState.snapshot()
            val keepError = snap.state == VpnConnectionState.ERROR
            teardownTunnelLocked(
                stopNative = true, bumpGen = true,
                state = if (keepError) VpnConnectionState.ERROR else VpnConnectionState.DISCONNECTED,
                errorReason = if (keepError) snap.errorReason else "",
            )
        }
        synchronized(subLock) {
            runCatching { subRuntime?.close() }
            subRuntime = null
            subRuntimeKey = ""
        }
        runCatching { AwgCoreBridge.nativeSetProtectCallback(null) }
        stopForeground(STOP_FOREGROUND_REMOVE)
        uiSvcExec.shutdownNow()
        statsExec.shutdownNow()
        subOpExec.shutdownNow()
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        val mgr = getSystemService(NotificationManager::class.java)
        mgr.createNotificationChannel(NotificationChannel(CHANNEL_ID, "AWG Tunnel", NotificationManager.IMPORTANCE_LOW))
    }

    companion object {
        const val ACTION_API_PROBE = "dev.awg.suite.ACTION_API_PROBE"
        const val ACTION_GATEWAY_SELF_TEST = "dev.awg.suite.ACTION_GATEWAY_SELF_TEST"
        const val ACTION_M8_TRANSPORT_SELF_TEST = "dev.awg.suite.ACTION_M8_TRANSPORT_SELF_TEST"
        const val ACTION_M8_DOUBLE_VPN_SELF_TEST = "dev.awg.suite.ACTION_M8_DOUBLE_VPN_SELF_TEST"
        const val ACTION_TILE_TOGGLE = "dev.awg.suite.ACTION_TILE_TOGGLE"
        const val ACTION_RESOLVER_START = "dev.awg.suite.ACTION_RESOLVER_START"
        const val ACTION_RESOLVER_STOP = "dev.awg.suite.ACTION_RESOLVER_STOP"
        const val ACTION_TUNNEL_START = "dev.awg.suite.ACTION_TUNNEL_START"
        const val ACTION_TUNNEL_STOP = "dev.awg.suite.ACTION_TUNNEL_STOP"
        const val ACTION_HORIZON_STANDBY = "dev.awg.suite.ACTION_HORIZON_STANDBY"
        const val ACTION_PAUSE_START = "dev.awg.suite.ACTION_PAUSE_START"
        const val ACTION_PAUSE_RESUME = "dev.awg.suite.ACTION_PAUSE_RESUME"
        const val EXTRA_PAUSE_TTL_SEC = "ttl"
        const val ACTION_UI_CONNECT = "dev.awg.suite.ACTION_UI_CONNECT"
        const val ACTION_UI_DISCONNECT = "dev.awg.suite.ACTION_UI_DISCONNECT"
        const val ACTION_UI_SWITCH_COUNTRY = "dev.awg.suite.ACTION_UI_SWITCH_COUNTRY"
        const val ACTION_SUB_OP = "dev.awg.suite.ACTION_SUB_OP"
        const val ACTION_KILL_SWITCH_CHANGED = "dev.awg.suite.ACTION_KILL_SWITCH_CHANGED"
        const val EXTRA_RESULT_RECEIVER = "rr"
        const val EXTRA_TLS_BUNDLE = "tls_bundle"
        const val EXTRA_DISABLE_IPV6 = "disable_ipv6"
        const val EXTRA_COMPACT_CACHE = "compact_cache"
        const val EXTRA_COUNTRY = "country"
        const val EXTRA_MY_PROFILE_ID = "my_profile_id"
        const val EXTRA_UAPI = "uapi"
        const val EXTRA_SPLIT_MODE = "split_mode"
        const val EXTRA_TUNNEL_DNS = "tunnel_dns"
        private const val CHANNEL_ID = "awg_tunnel"
        private const val NOTIFICATION_ID = 1001
        private const val TAG = "AWGVPN"
        private const val TAG_CTRL = "AWGCTRL"
    }
}