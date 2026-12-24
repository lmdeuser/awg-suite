package dev.awg.suite.ui

import dev.awg.suite.AwgCoreBridge
import dev.awg.suite.VpnConnectionState
import dev.awg.suite.VpnUiState
import dev.awg.suite.gateway.subscription.ServerItem
import dev.awg.suite.gateway.subscription.SubscriptionJson
import dev.awg.suite.gateway.subscription.SubscriptionUiStore
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

object LatencyProber {
    private val exec = Executors.newSingleThreadExecutor()
    private val busy = AtomicBoolean(false)
    @Volatile private var lastEndpointProbeMs = 0L
    @Volatile private var lastAnchorProbeMs = 0L

    // Verified regional unicast hosts (never anycast 1.1.1.1/8.8.8.8).
    private val COUNTRY_ANCHORS = mapOf(
        "DE" to ("www.hetzner.com" to 443),
        "NL" to ("www.surf.nl" to 443),
        "FI" to ("www.funet.fi" to 443),
        "SE" to ("www.sunet.se" to 443),
        "PL" to ("www.icm.edu.pl" to 443),
        "FR" to ("www.ovhcloud.com" to 443),
        "GB" to ("www.linx.net" to 443),
        "US" to ("www.mit.edu" to 443),
        "CA" to ("www.utoronto.ca" to 443),
        "CH" to ("www.switch.ch" to 443),
        "AT" to ("www.aco.net" to 443),
        "CZ" to ("www.cesnet.cz" to 443),
        "ES" to ("www.rediris.es" to 443),
        "IT" to ("www.garr.it" to 443),
        "NO" to ("www.sikt.no" to 443),
        "DK" to ("www.deic.dk" to 443),
        "BE" to ("www.belnet.be" to 443),
        "IE" to ("www.heanet.ie" to 443),
        "PT" to ("www.fccn.pt" to 443),
        "HU" to ("www.bme.hu" to 443),
        "RO" to ("www.roedu.net" to 443),
        "BG" to ("www.uni-sofia.bg" to 443),
        "LT" to ("www.litnet.lt" to 443),
        "LV" to ("www.lu.lv" to 443),
        "EE" to ("www.eenet.ee" to 443),
        "SK" to ("www.sanet.sk" to 443),
        "TR" to ("www.ulakbim.gov.tr" to 443),
        "KZ" to ("www.kaznu.kz" to 443),
        "GE" to ("www.tsu.ge" to 443),
        "AM" to ("www.ysu.am" to 443),
        "AZ" to ("www.bsu.edu.az" to 443),
        "AE" to ("www.etisalat.ae" to 443),
        "IL" to ("www.iucc.ac.il" to 443),
        "SG" to ("www.nus.edu.sg" to 443),
        "JP" to ("www.u-tokyo.ac.jp" to 443),
        "KR" to ("www.kaist.ac.kr" to 443),
        "HK" to ("www.hku.hk" to 443),
        "IN" to ("www.iitb.ac.in" to 443),
        "BR" to ("www.rnp.br" to 443),
        "AU" to ("www.aarnet.edu.au" to 443),
        "UA" to ("www.uran.ua" to 443),
        "MD" to ("www.renam.md" to 443),
        "RS" to ("www.amres.ac.rs" to 443),
        "RU" to ("www.msu.ru" to 443),
    )

    fun extractEndpointHost(rawConfig: String): Pair<String, Int>? {
        val line = rawConfig.lineSequence().map { it.trim() }
            .firstOrNull { it.startsWith("Endpoint", ignoreCase = true) && '=' in it } ?: return null
        val ep = line.substringAfter('=').trim()
        if (ep.isEmpty() || ep.startsWith("[")) return null
        val col = ep.lastIndexOf(':')
        val host = if (col > 0) ep.substring(0, col).trim() else ep
        if (host.isEmpty()) return null
        val port = if (col > 0) ep.substring(col + 1).trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: 443 else 443
        return host to (if (port > 1024) 443 else port)
    }

    fun probeAsync(
        uiStore: SubscriptionUiStore,
        servers: List<ServerItem>,
        configSupplier: () -> Map<String, String>,
        netHandle: Long,
        force: Boolean = false,
        allowCountryAnchors: Boolean = true,
        onUpdated: (Map<String, Int>) -> Unit,
    ) {
        val now = System.currentTimeMillis()
        val lastMs = if (allowCountryAnchors) lastAnchorProbeMs else lastEndpointProbeMs
        if (!force && lastMs > 0L && now - lastMs < 45_000L) return
        if (!busy.compareAndSet(false, true)) return
        exec.execute {
            try {
                val myRawConfigs = runCatching(configSupplier).getOrDefault(emptyMap())
                val inTunnel = VpnUiState.snapshot().state == VpnConnectionState.CONNECTED
                val targets = ArrayList<Map<String, Any>>()
                for (s in servers) {
                    val raw = myRawConfigs[s.code]
                    val pair = if (!raw.isNullOrBlank()) extractEndpointHost(raw) else null
                    val iso2 = s.code.trim().substringBefore('-').substringBefore('_').uppercase(Locale.ROOT)
                    val ep = pair ?: (if (allowCountryAnchors) COUNTRY_ANCHORS[iso2] else null) ?: continue
                    targets.add(mapOf("id" to s.code, "host" to ep.first, "port" to ep.second, "in_tunnel" to inTunnel))
                }
                if (targets.isEmpty()) return@execute
                val merged = LinkedHashMap<String, Int>()
                for (chunk in targets.chunked(24)) {
                    val jsonReq = SubscriptionJson.stringify(chunk)
                    val rawResp = runCatching { AwgCoreBridge.nativeProbeLatenciesJson(jsonReq, netHandle) }.getOrDefault("")
                    val obj = SettingsStore.parseObjectSafe(rawResp)
                    val res = obj["results"] as? Map<*, *> ?: continue
                    for ((k, v) in res) {
                        val id = k?.toString()?.takeIf { it.isNotEmpty() } ?: continue
                        val ms = (v as? Number)?.toInt()?.takeIf { it in 0..9999 } ?: continue
                        merged[id] = ms
                    }
                }
                if (merged.isNotEmpty()) {
                    val doneMs = System.currentTimeMillis()
                    if (allowCountryAnchors) lastAnchorProbeMs = doneMs else lastEndpointProbeMs = doneMs
                    uiStore.updateLatencies(merged)
                    onUpdated(merged)
                }
            } finally {
                busy.set(false)
            }
        }
    }
}
