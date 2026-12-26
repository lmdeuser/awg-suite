package dev.awg.suite.ctrl

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.ResultReceiver
import android.util.Log
import dev.awg.suite.AwgCoreBridge
import dev.awg.suite.AwgVpnService
import dev.awg.suite.VpnConnectionState
import dev.awg.suite.VpnUiState
import dev.awg.suite.dns.ResolverRuntime
import dev.awg.suite.gateway.GatewayConfigStore
import dev.awg.suite.gateway.GatewaySecretKind
import dev.awg.suite.gateway.GatewayConfigSelfTest
import dev.awg.suite.gateway.subscription.SubscriptionSelfTest
import dev.awg.suite.profile.ProfileSelfTest
import dev.awg.suite.ui.AuditContext
import dev.awg.suite.ui.FilterFeedUpdater
import dev.awg.suite.ui.NetworkAuditSuite
import dev.awg.suite.ui.RoutesStore
import dev.awg.suite.ui.SettingsStore
import dev.awg.suite.ui.UiFlowCoordinator
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.security.SecureRandom
import java.util.Locale
import java.util.TimeZone

class AwgCtrlReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context?, intent: Intent?) {
        if (intent?.action != ACTION_CTRL) return
        val cmd = intent.getStringExtra(EXTRA_CMD) ?: CMD_STATUS
        if (context != null && (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
            if (cmd == "policy-self-test") {
                if (!isOrderedBroadcast) return
                val replay = AwgCoreBridge.nativePolicyReplay()
                resultData = replay
                resultCode = if (replay.startsWith("FAIL") || replay == "unavailable") 1 else 29
                return
            }
            if (cmd == "profile-self-test") {
                if (!isOrderedBroadcast) return
                try {
                    ProfileSelfTest.run(intent.getStringExtra("matrix").orEmpty())
                    resultCode = 32
                } catch (failure: RuntimeException) {
                    Log.e(TAG, "T32 failed at " + failure.stackTrace.firstOrNull())
                    resultCode = 1
                }
                return
            }
            if (cmd == CMD_GATEWAY_SELF_TEST) {
                try {
                    val secrets = GatewayConfigSelfTest.run(context.filesDir)
                    Log.i(TAG, "{\"ok\":true,\"cmd\":\"gateway-self-test\",\"secrets\":$secrets}")
                } catch (failure: RuntimeException) {
                    Log.i(TAG, "{\"ok\":false,\"cmd\":\"gateway-self-test\",\"error\":\"${failure.javaClass.simpleName}\"}")
                }
                return
            }
            if (cmd == CMD_GATEWAY_TRANSPORT_SELF_TEST) {
                context.startForegroundService(
                    Intent(context, AwgVpnService::class.java).apply { action = AwgVpnService.ACTION_GATEWAY_SELF_TEST },
                )
                return
            }
            if (cmd == CMD_M8_TRANSPORT_SELF_TEST) {
                context.startForegroundService(
                    Intent(context, AwgVpnService::class.java).apply { action = AwgVpnService.ACTION_M8_TRANSPORT_SELF_TEST },
                )
                return
            }
            if (cmd == CMD_M8_DOUBLE_VPN_SELF_TEST) {
                context.startForegroundService(
                    Intent(context, AwgVpnService::class.java).apply { action = AwgVpnService.ACTION_M8_DOUBLE_VPN_SELF_TEST },
                )
                return
            }
            if (cmd == CMD_M9_HTTPS_CA_STATUS) {
                val pending = goAsync()
                val appCtx = context.applicationContext ?: context
                val doReset = intent.getBooleanExtra("reset", false)
                Thread {
                    try {
                        val dir = dev.awg.suite.ui.HttpsFilterStore.caDir(appCtx).absolutePath
                        if (doReset) {
                            val ok = AwgCoreBridge.nativeHttpsCaReset(dir)
                            Log.i(TAG, "{\"cmd\":\"m9-https-ca-status\",\"ok\":$ok,\"reset\":true}")
                        } else {
                            val raw = AwgCoreBridge.nativeHttpsCaEnsureJson(dir).replace("\r", "").replace("\n", "")
                            val st = dev.awg.suite.ui.HttpsFilterStore.parseCaStatusJson(raw)
                            val bApp = SettingsStore.parseObjectSafe(
                                AwgCoreBridge.nativeHttpsPolicyEvaluateJson(true, "org.mozilla.firefox,ru.sberbankmobile", "ru.sberbankmobile", "news.example.com"),
                            )["intercept"] == false
                            val bDom = SettingsStore.parseObjectSafe(
                                AwgCoreBridge.nativeHttpsPolicyEvaluateJson(true, "org.mozilla.firefox", "org.mozilla.firefox", "online.sberbank.ru"),
                            )["intercept"] == false
                            val optOk = SettingsStore.parseObjectSafe(
                                AwgCoreBridge.nativeHttpsPolicyEvaluateJson(true, "org.mozilla.firefox", "org.mozilla.firefox", "news.example.com"),
                            )["intercept"] == true
                            val allOk = st.ok && st.exists && st.fingerprintSha256.length == 64 && bApp && bDom && optOk
                            Log.i(
                                TAG,
                                "{\"cmd\":\"m9-https-ca-status\",\"ok\":$allOk,\"exists\":${st.exists}," +
                                    "\"fingerprint_sha256\":\"${st.fingerprintSha256}\"," +
                                    "\"banking_app_bypass\":$bApp,\"banking_domain_bypass\":$bDom,\"opt_in_intercept\":$optOk}",
                            )
                        }
                    } catch (t: Throwable) {
                        Log.i(TAG, "{\"cmd\":\"m9-https-ca-status\",\"ok\":false,\"error\":\"${t.javaClass.simpleName}\"}")
                    } finally {
                        pending.finish()
                    }
                }.start()
                return
            }
            if (cmd == CMD_M9_HTTPS_MITM_SELF_TEST) {
                val pending = goAsync()
                val appCtx = context.applicationContext ?: context
                Thread {
                    try {
                        val dir = dev.awg.suite.ui.HttpsFilterStore.caDir(appCtx).absolutePath
                        val raw = AwgCoreBridge.nativeHttpsMitmSelfTestJson(dir).replace("\r", "").replace("\n", "")
                        val line = if (raw.startsWith("{")) "{\"cmd\":\"m9-https-mitm-self-test\"," + raw.substring(1) else "{\"cmd\":\"m9-https-mitm-self-test\",\"ok\":false}"
                        Log.i(TAG, line)
                    } catch (t: Throwable) {
                        Log.i(TAG, "{\"cmd\":\"m9-https-mitm-self-test\",\"ok\":false,\"error\":\"${t.javaClass.simpleName}\"}")
                    } finally {
                        pending.finish()
                    }
                }.start()
                return
            }
            if (cmd == CMD_SUBSCRIPTION_SELF_TEST) {
                try {
                    val tests = SubscriptionSelfTest.run()
                    Log.i(TAG, "{\"ok\":true,\"cmd\":\"subscription-self-test\",\"tests\":$tests,\"x25519\":true}")
                } catch (failure: RuntimeException) {
                    Log.i(TAG, "{\"ok\":false,\"cmd\":\"subscription-self-test\",\"error\":\"${failure.javaClass.simpleName}\"}")
                }
                return
            }
            if (cmd == CMD_RESOLVER_START) {
                context.startForegroundService(
                    Intent(context, AwgVpnService::class.java).apply {
                        action = AwgVpnService.ACTION_RESOLVER_START
                        if (intent.hasExtra("compact_cache")) {
                            putExtra(AwgVpnService.EXTRA_COMPACT_CACHE, intent.getBooleanExtra("compact_cache", false))
                        }
                        putExtra(AwgVpnService.EXTRA_DISABLE_IPV6, intent.getBooleanExtra("disable_ipv6", true))
                        putExtra(AwgVpnService.EXTRA_TLS_BUNDLE, intent.getStringExtra("tls_bundle") ?: "")
                    },
                )
                Log.i(TAG, "{\"ok\":true,\"cmd\":\"resolver-start\"}")
                return
            }
            if (cmd == CMD_RESOLVER_STOP) {
                context.startForegroundService(
                    Intent(context, AwgVpnService::class.java).apply { action = AwgVpnService.ACTION_RESOLVER_STOP },
                )
                Log.i(TAG, "{\"ok\":true,\"cmd\":\"resolver-stop\"}")
                return
            }
            if (cmd == CMD_TUNNEL_START) {
                context.startForegroundService(
                    Intent(context, AwgVpnService::class.java).apply {
                        action = AwgVpnService.ACTION_TUNNEL_START
                        putExtra(AwgVpnService.EXTRA_UAPI, intent.getStringExtra("uapi") ?: "")
                        putExtra(AwgVpnService.EXTRA_SPLIT_MODE, intent.getStringExtra("split_mode") ?: "ru-bypass")
                        if (intent.hasExtra("compact_cache")) {
                            putExtra(AwgVpnService.EXTRA_COMPACT_CACHE, intent.getBooleanExtra("compact_cache", false))
                        }
                        putExtra(AwgVpnService.EXTRA_DISABLE_IPV6, intent.getBooleanExtra("disable_ipv6", true))
                        putExtra(AwgVpnService.EXTRA_TLS_BUNDLE, intent.getStringExtra("tls_bundle") ?: "")
                    },
                )
                Log.i(TAG, "{\"ok\":true,\"cmd\":\"tunnel-start\"}")
                return
            }
            if (cmd == CMD_TUNNEL_STOP) {
                context.startForegroundService(
                    Intent(context, AwgVpnService::class.java).apply { action = AwgVpnService.ACTION_TUNNEL_STOP },
                )
                Log.i(TAG, "{\"ok\":true,\"cmd\":\"tunnel-stop\"}")
                return
            }
            if (cmd == CMD_NETSTACK_STATS) {
                val raw = AwgCoreBridge.nativeNetstackStatsJson().replace("\r", "").replace("\n", "")
                val line = if (raw.startsWith("{")) "{\"cmd\":\"netstack-stats\"," + raw.substring(1) else "{\"cmd\":\"netstack-stats\",\"active\":false}"
                Log.i(TAG, line)
                return
            }
            if (cmd == CMD_DNS_PROBE) {
            val pending = goAsync()
            Thread {
                try {
                    val qname = intent.getStringExtra("qname") ?: "cloudflare.com"
                    val qtype = intent.getIntExtra("qtype", 1)
                    val bundle = intent.getStringExtra("bundle") ?: ""
                    val hostPort = intent.getStringExtra("host_port") ?: ""
                    val disableIpv6 = intent.getBooleanExtra("disable_ipv6", true)
                    val compact = intent.getBooleanExtra("compact", false)
                    val cm = context.getSystemService(ConnectivityManager::class.java)
                    val active = ResolverRuntime.activeNetHandle()
                    val netHandle = if (active != 0L) active else (cm?.activeNetwork?.networkHandle ?: 0L)
                    val rootKeyBytes = context.assets.open("root.key").use { it.readBytes() }
                    val raw = ResolverRuntime.queryForTest(
                        context.filesDir, rootKeyBytes, qname, qtype, netHandle, bundle, hostPort, disableIpv6, compact,
                    )
                    val line = if (raw.startsWith("{")) "{\"cmd\":\"dns-probe\"," + raw.substring(1) else "{\"cmd\":\"dns-probe\",\"ok\":false}"
                    Log.i(TAG, line)
                } catch (t: Throwable) {
                    Log.i(TAG, "{\"cmd\":\"dns-probe\",\"ok\":false,\"error\":\"${t.javaClass.simpleName}\"}")
                } finally {
                    pending.finish()
                }
            }.start()
            return
            }
            if (cmd == CMD_AWG_SEND_PAYLOAD) {
                val pending = goAsync()
                Thread {
                    var udpSock: DatagramSocket? = null
                    try {
                        val proto = intent.getStringExtra("protocol") ?: "udp"
                        val ip = intent.getStringExtra("ip") ?: "127.0.0.1"
                        var port = intent.getIntExtra("port", 0)
                        val timeoutMs = intent.getIntExtra("timeout_ms", 1500)
                        val payload = intent.getStringExtra("payload") ?: "<b 0x50494e47>"
                        val expected = intent.getStringExtra("expected") ?: "PONG"
                        val localUdp = intent.getBooleanExtra("local_udp_echo", false)
                        val netHandle = intent.getLongExtra("net_handle", ResolverRuntime.activeNetHandle())
                        if (localUdp && proto.equals("udp", ignoreCase = true)) {
                            val ds = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
                            ds.soTimeout = timeoutMs.coerceIn(200, 5000)
                            udpSock = ds
                            port = ds.localPort
                            Thread {
                                runCatching {
                                    val buf = ByteArray(4096)
                                    val pkt = DatagramPacket(buf, buf.size)
                                    ds.receive(pkt)
                                    val rep = expected.toByteArray(Charsets.UTF_8)
                                    ds.send(DatagramPacket(rep, rep.size, pkt.address, pkt.port))
                                }
                            }.start()
                        }
                        val spec = "protocol=$proto\nip=$ip\nport=$port\ntimeout_ms=$timeoutMs\npayload=$payload\nexpected=$expected\n"
                        val raw = AwgCoreBridge.nativeAwgProbeSendPayload(spec, netHandle).replace("\r", "").replace("\n", "")
                        val line = if (raw.startsWith("{")) "{\"cmd\":\"awg-send-payload\"," + raw.substring(1) else "{\"cmd\":\"awg-send-payload\",\"ok\":false}"
                        Log.i(TAG, line)
                    } catch (t: Throwable) {
                        Log.i(TAG, "{\"cmd\":\"awg-send-payload\",\"ok\":false,\"error\":\"${t.javaClass.simpleName}\"}")
                    } finally {
                        runCatching { udpSock?.close() }
                        pending.finish()
                    }
                }.start()
                return
            }
            if (cmd == CMD_AWG_WATCHDOG_TEST) {
                val pending = goAsync()
                Thread {
                    try {
                        val rng = SecureRandom()
                        val k1 = ByteArray(32).also { rng.nextBytes(it) }.joinToString("") { "%02x".format(it) }
                        val k2 = ByteArray(32).also { rng.nextBytes(it) }.joinToString("") { "%02x".format(it) }
                        val raw = AwgCoreBridge.nativeAwgWatchdogSelfTest(k1, k2).replace("\r", "").replace("\n", "")
                        val line = if (raw.startsWith("{")) "{\"cmd\":\"awg-watchdog-test\"," + raw.substring(1) else "{\"cmd\":\"awg-watchdog-test\",\"ok\":false}"
                        Log.i(TAG, line)
                    } catch (t: Throwable) {
                        Log.i(TAG, "{\"cmd\":\"awg-watchdog-test\",\"ok\":false,\"error\":\"${t.javaClass.simpleName}\"}")
                    } finally {
                        pending.finish()
                    }
                }.start()
                return
            }
            if (cmd == CMD_EXPLAIN) {
                val target = intent.getStringExtra("target")?.trim().orEmpty()
                if (target.isEmpty()) {
                    Log.i(TAG, "{\"ok\":false,\"cmd\":\"explain\",\"error\":\"missing_target\"}")
                } else {
                    val port = intent.getIntExtra("port", 443)
                    val proto = intent.getIntExtra("proto", 6)
                    val uid = intent.getIntExtra("uid", -1)
                    val line = AwgCoreBridge.nativeCtrlExplainJson(target, port, proto, uid).replace("\r", "").replace("\n", "")
                    Log.i(TAG, line)
                }
                return
            }
            if (cmd == CMD_AUDIT) {
                FilterFeedUpdater.ensureRuCidrsLoaded(context)
                val snap = ResolverRuntime.snapshot()
                val ns = SettingsStore.parseObjectSafe(AwgCoreBridge.nativeNetstackStatsJson())
                val tunActive = ns["active"] == true || snap.tunnelActive
                val rootKey = File(context.filesDir, "state/root.key")
                val rkWritable = rootKey.isFile && rootKey.canWrite()
                val resolverOk = !tunActive || snap.initialized
                val line = AwgCoreBridge.nativeCtrlAuditJson(resolverOk, rkWritable).replace("\r", "").replace("\n", "")
                Log.i(TAG, line)
                return
            }
            if (cmd == CMD_ADBLOCK_PROBE) {
                val pending = goAsync()
                val appCtx = context.applicationContext ?: context
                val blocked = intent.getStringExtra("blocked")?.trim().orEmpty().ifEmpty { "doubleclick.net" }
                val control = intent.getStringExtra("control")?.trim().orEmpty().ifEmpty { "example.com" }
                val verdict = intent.getStringExtra("verdict")?.trim().orEmpty().ifEmpty { "always_null" }
                Thread {
                    try {
                        val prot = dev.awg.suite.ui.ProtectionStore.load(appCtx)
                        FilterFeedUpdater.ensureFilterConfigured(appCtx, prot, force = true)
                        val cm = appCtx.getSystemService(ConnectivityManager::class.java)
                        val active = ResolverRuntime.activeNetHandle()
                        val nh = if (active != 0L) active else {
                            cm?.allNetworks?.firstOrNull { net ->
                                val caps = cm.getNetworkCapabilities(net)
                                caps != null &&
                                    caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                                    caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                            }?.networkHandle ?: 0L
                        }
                        val raw = AwgCoreBridge.nativeAdblockProbeJson(blocked, control, verdict, nh)
                            .replace("\r", "").replace("\n", "")
                        val line = if (raw.startsWith("{")) "{\"cmd\":\"adblock-probe\"," + raw.substring(1) else "{\"cmd\":\"adblock-probe\",\"ok\":false}"
                        Log.i(TAG, line)
                    } catch (t: Throwable) {
                        Log.i(TAG, "{\"cmd\":\"adblock-probe\",\"ok\":false,\"error\":\"${t.javaClass.simpleName}\"}")
                    } finally {
                        pending.finish()
                    }
                }.start()
                return
            }
            if (cmd == CMD_RU_REFRESH) {
                val pending = goAsync()
                val appCtx = context.applicationContext ?: context
                val url = intent.getStringExtra("url")?.trim().orEmpty()
                Thread {
                    try {
                        val cm = appCtx.getSystemService(ConnectivityManager::class.java)
                        val raw = if (url.isNotEmpty()) {
                            FilterFeedUpdater.refreshRuFeed(appCtx, cm?.activeNetwork, url = url)
                        } else {
                            FilterFeedUpdater.refreshRuFeed(appCtx, cm?.activeNetwork)
                        }.replace("\r", "").replace("\n", "")
                        val line = if (raw.startsWith("{")) "{\"cmd\":\"ru-refresh\"," + raw.substring(1) else "{\"cmd\":\"ru-refresh\",\"ok\":false}"
                        Log.i(TAG, line)
                    } catch (t: Throwable) {
                        Log.i(TAG, "{\"cmd\":\"ru-refresh\",\"ok\":false,\"error\":\"${t.javaClass.simpleName}\"}")
                    } finally {
                        pending.finish()
                    }
                }.start()
                return
            }
            if (cmd == CMD_RU_ROLLBACK) {
                val pending = goAsync()
                val appCtx = context.applicationContext ?: context
                val expSha = intent.getStringExtra("expected_sha256")?.trim().orEmpty()
                Thread {
                    try {
                        val raw = FilterFeedUpdater.rollbackRuFeed(appCtx, expSha).replace("\r", "").replace("\n", "")
                        val line = if (raw.startsWith("{")) "{\"cmd\":\"ru-rollback\"," + raw.substring(1) else "{\"cmd\":\"ru-rollback\",\"ok\":false}"
                        Log.i(TAG, line)
                    } catch (t: Throwable) {
                        Log.i(TAG, "{\"cmd\":\"ru-rollback\",\"ok\":false,\"error\":\"${t.javaClass.simpleName}\"}")
                    } finally {
                        pending.finish()
                    }
                }.start()
                return
            }
            if (cmd == CMD_PAUSE) {
                val pending = goAsync()
                val appCtx = context.applicationContext ?: context
                val ttl = intent.getIntExtra("ttl", 300).coerceIn(10, 86400)
                Thread {
                    try {
                        val latch = java.util.concurrent.CountDownLatch(1)
                        val rr = object : ResultReceiver(Handler(Looper.getMainLooper())) {
                            override fun onReceiveResult(resultCode: Int, resultData: Bundle?) {
                                latch.countDown()
                            }
                        }
                        appCtx.startForegroundService(
                            Intent(appCtx, AwgVpnService::class.java).apply {
                                action = AwgVpnService.ACTION_PAUSE_START
                                putExtra(AwgVpnService.EXTRA_PAUSE_TTL_SEC, ttl)
                                putExtra(AwgVpnService.EXTRA_RESULT_RECEIVER, rr)
                            },
                        )
                        latch.await(10L, java.util.concurrent.TimeUnit.SECONDS)
                        val ps = SettingsStore.parseObjectSafe(AwgCoreBridge.nativePauseStatusJson())
                        val ns = SettingsStore.parseObjectSafe(AwgCoreBridge.nativeNetstackStatsJson())
                        val paused = ps["paused"] == true
                        val rem = (ps["remaining_sec"] as? Number)?.toLong() ?: 0L
                        val sdir = ns["standby_direct"] == true
                        val tunActive = ns["active"] == true
                        Log.i(TAG, "{\"cmd\":\"pause\",\"ok\":${paused && sdir},\"paused\":$paused,\"remaining_sec\":$rem,\"standby_direct\":$sdir,\"tunnel_active\":$tunActive}")
                    } catch (t: Throwable) {
                        Log.i(TAG, "{\"cmd\":\"pause\",\"ok\":false,\"error\":\"${t.javaClass.simpleName}\"}")
                    } finally {
                        pending.finish()
                    }
                }.start()
                return
            }
            if (cmd == CMD_RESUME) {
                val pending = goAsync()
                val appCtx = context.applicationContext ?: context
                Thread {
                    try {
                        val latch = java.util.concurrent.CountDownLatch(1)
                        val rr = object : ResultReceiver(Handler(Looper.getMainLooper())) {
                            override fun onReceiveResult(resultCode: Int, resultData: Bundle?) {
                                latch.countDown()
                            }
                        }
                        appCtx.startForegroundService(
                            Intent(appCtx, AwgVpnService::class.java).apply {
                                action = AwgVpnService.ACTION_PAUSE_RESUME
                                putExtra(AwgVpnService.EXTRA_RESULT_RECEIVER, rr)
                            },
                        )
                        latch.await(10L, java.util.concurrent.TimeUnit.SECONDS)
                        val ps = SettingsStore.parseObjectSafe(AwgCoreBridge.nativePauseStatusJson())
                        val ns = SettingsStore.parseObjectSafe(AwgCoreBridge.nativeNetstackStatsJson())
                        val paused = ps["paused"] == true
                        val sdir = ns["standby_direct"] == true
                        val tunActive = ns["active"] == true
                        Log.i(TAG, "{\"cmd\":\"resume\",\"ok\":${!paused && !sdir},\"paused\":$paused,\"standby_direct\":$sdir,\"tunnel_active\":$tunActive}")
                    } catch (t: Throwable) {
                        Log.i(TAG, "{\"cmd\":\"resume\",\"ok\":false,\"error\":\"${t.javaClass.simpleName}\"}")
                    } finally {
                        pending.finish()
                    }
                }.start()
                return
            }
            if (cmd == CMD_FIREWALL_SET) {
                val pkg = intent.getStringExtra("package")?.trim().orEmpty()
                val act = intent.getStringExtra("action")?.trim().orEmpty().ifEmpty { "allow" }
                val wifi = intent.getBooleanExtra("wifi", true)
                val cell = intent.getBooleanExtra("cellular", true)
                val normAct = dev.awg.suite.ui.FirewallStore.normalizeAction(act)
                if (!dev.awg.suite.ui.FirewallStore.isValidPackageName(pkg) || normAct == null) {
                    Log.i(TAG, "{\"cmd\":\"firewall-set\",\"ok\":false,\"error\":\"invalid_firewall_rule\"}")
                } else {
                    val entries = dev.awg.suite.ui.FirewallStore.upsert(
                        context, dev.awg.suite.ui.AppFirewallEntry(pkg, normAct, wifi, cell),
                    )
                    val applied = dev.awg.suite.ui.FirewallStore.applyToNative(context)
                    val tr = dev.awg.suite.ui.FirewallStore.detectPhysicalTransport(context)
                    Log.i(TAG, "{\"cmd\":\"firewall-set\",\"ok\":${applied >= 0},\"rules\":${entries.size},\"applied\":$applied,\"transport\":\"$tr\"}")
                }
                return
            }
            if (cmd == CMD_FIREWALL_STATUS) {
                val entries = dev.awg.suite.ui.FirewallStore.load(context)
                val tr = dev.awg.suite.ui.FirewallStore.detectPhysicalTransport(context)
                Log.i(TAG, "{\"cmd\":\"firewall-status\",\"ok\":true,\"rules\":${entries.size},\"transport\":\"$tr\"}")
                return
            }
            if (cmd == CMD_TETHER_MODE) {
                val pending = goAsync()
                val appCtx = context.applicationContext ?: context
                val rawMode = intent.getStringExtra("mode")?.trim().orEmpty()
                Thread {
                    try {
                        val saved = dev.awg.suite.tether.TetherRuntime.saveMode(appCtx, rawMode)
                        if (saved == null) {
                            Log.i(TAG, "{\"cmd\":\"tether-mode\",\"ok\":false,\"error\":\"invalid_tether_mode\"}")
                        } else {
                            val ns = SettingsStore.parseObjectSafe(AwgCoreBridge.nativeNetstackStatsJson())
                            val tunActive = ns["active"] == true || ResolverRuntime.snapshot().tunnelActive
                            val raw = dev.awg.suite.tether.TetherRuntime.evaluate(appCtx, tunActive).replace("\r", "").replace("\n", "")
                            val line = if (raw.startsWith("{")) "{\"cmd\":\"tether-mode\"," + raw.substring(1) else "{\"cmd\":\"tether-mode\",\"ok\":false}"
                            Log.i(TAG, line)
                        }
                    } catch (t: Throwable) {
                        Log.i(TAG, "{\"cmd\":\"tether-mode\",\"ok\":false,\"error\":\"${t.javaClass.simpleName}\"}")
                    } finally {
                        pending.finish()
                    }
                }.start()
                return
            }
            if (cmd == CMD_TETHER_STATUS) {
                val pending = goAsync()
                val appCtx = context.applicationContext ?: context
                val dumpsysFile = intent.getStringExtra("dumpsys_file")?.trim().orEmpty()
                val ipFile = intent.getStringExtra("ip_file")?.trim().orEmpty()
                val hasKs = intent.hasExtra("kill_switch")
                val ksVal = if (hasKs) intent.getBooleanExtra("kill_switch", false) else null
                Thread {
                    try {
                        val ns = SettingsStore.parseObjectSafe(AwgCoreBridge.nativeNetstackStatsJson())
                        val tunActive = ns["active"] == true || ResolverRuntime.snapshot().tunnelActive
                        val dText = dev.awg.suite.tether.TetherRuntime.readBoundedFilesDirSnapshot(appCtx, dumpsysFile)
                        val iText = dev.awg.suite.tether.TetherRuntime.readBoundedFilesDirSnapshot(appCtx, ipFile)
                        val raw = dev.awg.suite.tether.TetherRuntime.evaluate(
                            appCtx, tunActive, dumpsysOverride = dText, ipJsonOverride = iText, killSwitchOverride = ksVal,
                        ).replace("\r", "").replace("\n", "")
                        val line = if (raw.startsWith("{")) "{\"cmd\":\"tether-status\"," + raw.substring(1) else "{\"cmd\":\"tether-status\",\"ok\":false}"
                        Log.i(TAG, line)
                    } catch (t: Throwable) {
                        Log.i(TAG, "{\"cmd\":\"tether-status\",\"ok\":false,\"error\":\"${t.javaClass.simpleName}\"}")
                    } finally {
                        pending.finish()
                    }
                }.start()
                return
            }
            if (cmd == CMD_HORIZON_PROBE) {
                val pending = goAsync()
                val appCtx = context.applicationContext ?: context
                val autoHome = intent.getBooleanExtra("auto_home_horizon", true)
                val applyStandby = intent.getBooleanExtra("apply_standby", false)
                val timeoutMs = intent.getIntExtra("timeout_ms", 3000)
                Thread {
                    try {
                        val raw = dev.awg.suite.horizon.HorizonRuntime.evaluateLive(appCtx, autoHome, timeoutMs)
                            .replace("\r", "").replace("\n", "")
                        val obj = SettingsStore.parseObjectSafe(raw)
                        if (applyStandby && obj["standby_home_gateway"] == true) {
                            appCtx.startForegroundService(
                                Intent(appCtx, AwgVpnService::class.java).apply {
                                    action = AwgVpnService.ACTION_HORIZON_STANDBY
                                },
                            )
                            repeat(20) {
                                val st = SettingsStore.parseObjectSafe(AwgCoreBridge.nativeNetstackStatsJson())
                                if (st["standby_direct"] == true) return@repeat
                                Thread.sleep(150L)
                            }
                        } else if (applyStandby && obj["standby_home_gateway"] != true) {
                            val curSt = SettingsStore.parseObjectSafe(AwgCoreBridge.nativeNetstackStatsJson())
                            if (curSt["standby_direct"] == true) {
                                appCtx.startForegroundService(
                                    Intent(appCtx, AwgVpnService::class.java).apply {
                                        action = AwgVpnService.ACTION_TUNNEL_STOP
                                    },
                                )
                                repeat(20) {
                                    val st = SettingsStore.parseObjectSafe(AwgCoreBridge.nativeNetstackStatsJson())
                                    if (st["standby_direct"] != true) return@repeat
                                    Thread.sleep(150L)
                                }
                            }
                        }
                        val ns = SettingsStore.parseObjectSafe(AwgCoreBridge.nativeNetstackStatsJson())
                        val tunActive = ns["active"] == true
                        val standbyDirect = ns["standby_direct"] == true
                        val line = if (raw.startsWith("{") && raw.endsWith("}")) {
                            "{\"cmd\":\"horizon-probe\"," + raw.substring(1, raw.length - 1) +
                                ",\"tunnel_active\":$tunActive,\"standby_direct\":$standbyDirect}"
                        } else {
                            "{\"cmd\":\"horizon-probe\",\"trusted\":false,\"standby_home_gateway\":false,\"tunnel_active\":$tunActive,\"standby_direct\":$standbyDirect}"
                        }
                        Log.i(TAG, line)
                    } catch (t: Throwable) {
                        Log.i(TAG, "{\"cmd\":\"horizon-probe\",\"trusted\":false,\"error\":\"${t.javaClass.simpleName}\"}")
                    } finally {
                        pending.finish()
                    }
                }.start()
                return
            }
            if (cmd == CMD_NET_AUDIT) {
                val pending = goAsync()
                val appCtx = context.applicationContext ?: context
                val reqId = intent.getStringExtra("req_id")?.filter { it.isLetterOrDigit() }?.take(32).orEmpty().ifEmpty { "0" }
                Thread {
                    try {
                        val json = NetworkAuditSuite.runLiveAudit(buildCtrlAuditContext(appCtx)).toCompactJson()
                        emitAuditChunks(reqId, json)
                    } catch (t: Throwable) {
                        emitAuditChunks(reqId, "{\"ok\":false,\"cmd\":\"net-audit\",\"error\":\"${t.javaClass.simpleName}\"}")
                    } finally {
                        pending.finish()
                    }
                }.start()
                return
            }
            if (cmd == CMD_SUB_STATUS || cmd == CMD_GEO) {
                Log.i(TAG, SubCtrlHandler.handle(context, cmd, SubCtrlHandler.paramsFromIntent(intent)))
                return
            }
            if (cmd == CMD_SUB_REFRESH || cmd == CMD_SUB_SWITCH || cmd == CMD_SUB_REVOKE ||
                cmd == CMD_SUB_IMPORT_KEY || cmd == CMD_SUB_EXPORT_KEY ||
                cmd == CMD_SUB_NATIVE_CONFIG || cmd == CMD_SUB_REVOKE_DEVICE
            ) {
                delegateSubToVpnService(context, cmd, intent)
                return
            }
        }
        val status = when (cmd) {
            CMD_STATUS -> ResolverRuntime.currentCtrlStatus(context)
            else -> CtrlStatus.unknownCommand(cmd)
        }
        Log.i(TAG, status.toJsonLine())
    }

    private fun emitAuditChunks(reqId: String, json: String) {
        val maxBytes = 2400
        val chunks = ArrayList<String>()
        val sb = StringBuilder()
        var bytes = 0
        var idx = 0
        while (idx < json.length) {
            val cp = json.codePointAt(idx)
            val charCount = Character.charCount(cp)
            val cpBytes = when {
                cp <= 0x7F -> 1
                cp <= 0x7FF -> 2
                cp <= 0xFFFF -> 3
                else -> 4
            }
            if (bytes + cpBytes > maxBytes && sb.isNotEmpty()) {
                chunks += sb.toString(); sb.setLength(0); bytes = 0
            }
            sb.append(json, idx, idx + charCount); bytes += cpBytes; idx += charCount
        }
        if (sb.isNotEmpty() || chunks.isEmpty()) chunks += sb.toString()
        val total = chunks.size
        chunks.forEachIndexed { i, slice -> Log.i(TAG, "NETAUDIT_CHUNK $reqId ${i + 1}/$total $slice") }
    }

    private fun buildCtrlAuditContext(ctx: Context): AuditContext {
        val snap = VpnUiState.snapshot()
        val uiStore = SubCtrlHandler.sharedUiStore(ctx)
        val activeCode = snap.activeCountryCode.ifBlank { uiStore.activeCountryCode().orEmpty() }
        val statusObj = SettingsStore.parseObjectSafe(runCatching { SubCtrlHandler.handle(ctx, "sub-status") }.getOrDefault("{}"))
        val gwStore = GatewayConfigStore.forContext(ctx)
        val epHost = runCatching {
            if (!gwStore.hasSecret(GatewaySecretKind.CACHED_CONFIG)) "" else {
                val b = gwStore.getSecret(GatewaySecretKind.CACHED_CONFIG) ?: return@runCatching ""
                val raw = try { b.toString(Charsets.UTF_8) } finally { b.fill(0) }
                val uapi = AwgCoreBridge.nativeProfileToUapi(raw, "").orEmpty()
                val ep = uapi.lineSequence().firstOrNull { it.startsWith("endpoint=") }?.substringAfter('=')?.trim().orEmpty()
                if (ep.startsWith("[")) ep.substringAfter('[').substringBefore(']') else ep.substringBeforeLast(':')
            }
        }.getOrDefault("")
        val tz = TimeZone.getDefault()
        val pdns = runCatching { android.provider.Settings.Global.getString(ctx.contentResolver, "private_dns_mode")?.trim()?.lowercase(Locale.ROOT).orEmpty() }.getOrDefault("")
        return AuditContext(
            vpnActive = snap.state == VpnConnectionState.CONNECTED, activeCode = activeCode, activeEndpointIp = epHost.trim(),
            ruBypass = RoutesStore.load(ctx).ruBypass,
            fakeGpsActive = statusObj["geo_active"] == true, fakeGpsPlaceId = (statusObj["geo_place_id"] as? String).orEmpty(),
            tzId = tz.id, utcOffsetHours = tz.getOffset(System.currentTimeMillis()) / 3600000.0,
            localeTag = Locale.getDefault().toLanguageTag(), privateDnsMode = pdns,
            policyExplain = { t, p, pr, u -> AwgCoreBridge.nativePolicyExplain(t, p, pr, u) },
            profileAudit = { UiFlowCoordinator.auditSavedProfiles(ctx.filesDir, activeCode) },
        )
    }

    private fun delegateSubToVpnService(context: Context, cmd: String, intent: Intent) {
        val appCtx = context.applicationContext ?: context
        val params = SubCtrlHandler.paramsFromIntent(intent)
        val pending = goAsync()
        Thread {
            try {
                Log.i(TAG, SubCtrlHandler.handle(appCtx, cmd, params))
            } catch (t: Throwable) {
                Log.i(TAG, "{\"ok\":false,\"cmd\":\"$cmd\",\"error\":\"${t.javaClass.simpleName}\"}")
            } finally {
                pending.finish()
            }
        }.start()
    }

    companion object {
        const val ACTION_CTRL = "dev.awg.suite.ctrl"
        const val EXTRA_CMD = "cmd"
        const val CMD_STATUS = "status"
        const val CMD_DNS_PROBE = "dns-probe"
        const val CMD_GATEWAY_SELF_TEST = "gateway-self-test"
        const val CMD_GATEWAY_TRANSPORT_SELF_TEST = "gateway-transport-self-test"
        const val CMD_M8_TRANSPORT_SELF_TEST = "m8-transport-self-test"
        const val CMD_M8_DOUBLE_VPN_SELF_TEST = "m8-double-vpn-self-test"
        const val CMD_M9_HTTPS_CA_STATUS = "m9-https-ca-status"
        const val CMD_M9_HTTPS_MITM_SELF_TEST = "m9-https-mitm-self-test"
        const val CMD_SUBSCRIPTION_SELF_TEST = "subscription-self-test"
        const val CMD_RESOLVER_START = "resolver-start"
        const val CMD_RESOLVER_STOP = "resolver-stop"
        const val CMD_AWG_SEND_PAYLOAD = "awg-send-payload"
        const val CMD_AWG_WATCHDOG_TEST = "awg-watchdog-test"
        const val CMD_TUNNEL_START = "tunnel-start"
        const val CMD_TUNNEL_STOP = "tunnel-stop"
        const val CMD_NETSTACK_STATS = "netstack-stats"
        const val CMD_EXPLAIN = "explain"
        const val CMD_AUDIT = "audit"
        const val CMD_RU_REFRESH = "ru-refresh"
        const val CMD_RU_ROLLBACK = "ru-rollback"
        const val CMD_ADBLOCK_PROBE = "adblock-probe"
        const val CMD_PAUSE = "pause"
        const val CMD_RESUME = "resume"
        const val CMD_FIREWALL_SET = "firewall-set"
        const val CMD_FIREWALL_STATUS = "firewall-status"
        const val CMD_TETHER_MODE = "tether-mode"
        const val CMD_TETHER_STATUS = "tether-status"
        const val CMD_HORIZON_PROBE = "horizon-probe"
        const val CMD_NET_AUDIT = "net-audit"
        const val CMD_SUB_STATUS = "sub-status"
        const val CMD_SUB_REFRESH = "sub-refresh"
        const val CMD_SUB_SWITCH = "sub-switch"
        const val CMD_SUB_REVOKE = "sub-revoke"
        const val CMD_SUB_IMPORT_KEY = "sub-import-key"
        const val CMD_SUB_EXPORT_KEY = "sub-export-key"
        const val CMD_SUB_NATIVE_CONFIG = "sub-native-config"
        const val CMD_SUB_REVOKE_DEVICE = "sub-revoke-device"
        const val CMD_GEO = "geo"
        const val TAG = "AWGCTRL"
    }
}
