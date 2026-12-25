package dev.awg.suite.ctrl

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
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
import dev.awg.suite.storage.FilesDirIpc
import dev.awg.suite.ui.AuditContext
import dev.awg.suite.ui.NetworkAuditSuite
import dev.awg.suite.ui.RoutesStore
import dev.awg.suite.ui.SettingsStore
import dev.awg.suite.ui.UiFlowCoordinator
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
            CMD_STATUS -> ResolverRuntime.currentCtrlStatus()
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
        val gwStore = GatewayConfigStore(FilesDirIpc.fromFilesDir(ctx.filesDir))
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
        const val CMD_SUBSCRIPTION_SELF_TEST = "subscription-self-test"
        const val CMD_RESOLVER_START = "resolver-start"
        const val CMD_RESOLVER_STOP = "resolver-stop"
        const val CMD_AWG_SEND_PAYLOAD = "awg-send-payload"
        const val CMD_AWG_WATCHDOG_TEST = "awg-watchdog-test"
        const val CMD_TUNNEL_START = "tunnel-start"
        const val CMD_TUNNEL_STOP = "tunnel-stop"
        const val CMD_NETSTACK_STATS = "netstack-stats"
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
