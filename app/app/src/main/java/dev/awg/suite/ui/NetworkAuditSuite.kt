package dev.awg.suite.ui

import dev.awg.suite.gateway.subscription.SubscriptionJson
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.URL
import java.net.UnknownHostException
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit

object NetworkAuditSuite {
    val UNSUPPORTED_CLAUDE_COUNTRIES = NetworkAuditRules.UNSUPPORTED_CLAUDE_COUNTRIES
    private const val TIMEOUT_MS = 2800
    private const val MAX_BODY = 16384
    private const val DEFAULT_BUDGET_MS = 7200L
    private val rng = SecureRandom()

    fun parseCdnTrace(raw: String) = NetworkAuditRules.parseCdnTrace(raw)
    fun parseEdnsJson(raw: String) = NetworkAuditRules.parseEdnsJson(raw)
    fun isAllowedEdnsRedirect(raw: String) = NetworkAuditRules.isAllowedEdnsRedirect(raw)
    fun parseYandexInternetIp(raw: String) = NetworkAuditRules.parseYandexInternetIp(raw)
    fun parseIpWhoIsJson(raw: String) = NetworkAuditRules.parseIpWhoIsJson(raw)
    fun parseIpInfoJson(raw: String) = NetworkAuditRules.parseIpInfoJson(raw)
    fun isGeoRussian(text: String) = NetworkAuditRules.isGeoRussian(text)
    fun evaluateDnsLeak(vpnActive: Boolean, exitCountry: String, edns: EdnsInfo) = NetworkAuditRules.evaluateDnsLeak(vpnActive, exitCountry, edns)
    fun countryLikelyMatchesTz(countryCode: String, tzId: String, utcOffsetHours: Double) = NetworkAuditRules.countryLikelyMatchesTz(countryCode, tzId, utcOffsetHours)
    fun evaluateClaudeReadiness(
        claudeLoc: String, apiHttpCode: Int, apiBody: String, dnsLeak: Boolean,
        tzId: String, utcOffsetHours: Double, fakeGpsActive: Boolean, fakeGpsPlaceId: String, localeTag: String,
    ) = NetworkAuditRules.evaluateClaudeReadiness(claudeLoc, apiHttpCode, apiBody, dnsLeak, tzId, utcOffsetHours, fakeGpsActive, fakeGpsPlaceId, localeTag)

    private data class HttpRes(val code: Int, val body: String, val ms: Long, val err: String = "", val location: String = "")
    private fun httpGet(url: String, headers: Map<String, String> = emptyMap(), maxBody: Int = MAX_BODY): HttpRes {
        val t0 = System.nanoTime()
        return try {
            val conn = (URL(url).openConnection() as HttpURLConnection).apply {
                connectTimeout = TIMEOUT_MS; readTimeout = TIMEOUT_MS; instanceFollowRedirects = false
                requestMethod = "GET"; setRequestProperty("User-Agent", "AWG-Suite-Audit/1.0")
                headers.forEach { (k, v) -> setRequestProperty(k, v) }
            }
            try {
                val code = conn.responseCode
                val ins = if (code >= 400) conn.errorStream else conn.inputStream
                val body = ins?.use { s ->
                    val out = ByteArrayOutputStream(); val buf = ByteArray(4096)
                    while (out.size() < maxBody) { val n = s.read(buf, 0, minOf(buf.size, maxBody - out.size())); if (n <= 0) break; out.write(buf, 0, n) }
                    out.toString("UTF-8")
                }.orEmpty()
                HttpRes(code, body, (System.nanoTime() - t0) / 1_000_000L, "", conn.getHeaderField("Location").orEmpty().trim())
            } finally { conn.disconnect() }
        } catch (t: Exception) { HttpRes(-1, "", (System.nanoTime() - t0) / 1_000_000L, t.javaClass.simpleName) }
    }

    private fun tcpProbe(ip: String, port: Int, timeoutMs: Int): ProbeOutcome = try {
        Socket().use { s -> s.connect(InetSocketAddress(InetAddress.getByName(ip), port), timeoutMs); ProbeOutcome.OPEN }
    } catch (_: NoRouteToHostException) { ProbeOutcome.UNREACHABLE }
    catch (_: SocketTimeoutException) { ProbeOutcome.TIMEOUT }
    catch (e: SocketException) {
        val m = e.message.orEmpty().uppercase(Locale.ROOT)
        when {
            m.contains("ECONNREFUSED") || m.contains("REFUSED") -> ProbeOutcome.REFUSED
            m.contains("ENETUNREACH") || m.contains("EHOSTUNREACH") || m.contains("UNREACHABLE") ||
                m.contains("NO ROUTE") || m.contains("EADDRNOTAVAIL") || m.contains("EAFNOSUPPORT") ||
                m.contains("EACCES") || m.contains("EPERM") -> ProbeOutcome.UNREACHABLE
            else -> ProbeOutcome.ERROR
        }
    } catch (_: Exception) { ProbeOutcome.ERROR }

    private fun randomHex(bytes: Int): String = ByteArray(bytes).also { rng.nextBytes(it) }.joinToString("") { "%02x".format(it) }
    private fun <T> awaitUntil(f: Future<T>, deadlineNs: Long, fallback: T): T {
        if (f.isDone) return try { f.get() } catch (_: Exception) { fallback }
        val remNs = deadlineNs - System.nanoTime()
        if (remNs <= 0L) { f.cancel(true); return fallback }
        return try { f.get((remNs / 1_000_000L).coerceAtLeast(1L), TimeUnit.MILLISECONDS) } catch (_: Exception) { f.cancel(true); fallback }
    }

    fun runLiveAudit(ctx: AuditContext, onProgress: (String) -> Unit = {}, budgetMs: Long = DEFAULT_BUDGET_MS, onRegisterCancel: ((() -> Unit) -> Unit)? = null): AuditReport {
        if (!ctx.vpnActive) {
            val item = AuditItem(
                "audit_skipped", "Network Audit", AuditStatus.WARN,
                "VPN is not connected; network probes skipped to avoid leaking the real IP",
            )
            return AuditReport(
                System.currentTimeMillis(), ctx.vpnActive, ctx.activeCode, ctx.ruBypass,
                ClaudeReadiness(0, AuditStatus.WARN, "VPN is not connected; probes skipped", listOf("Connect VPN before running the audit")),
                listOf(AuditSection("egress", "Egress & Split-Tunnel", listOf(item))),
            )
        }
        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budgetMs)
        val pool = Executors.newFixedThreadPool(8)
        val cancelLock = Any()
        var cancelled = false
        val allFutures = ArrayList<Future<*>>()
        fun <T> submit(task: () -> T): Future<T> = synchronized(cancelLock) {
            if (cancelled) java.util.concurrent.CompletableFuture<T>().also { it.cancel(true) }
            else pool.submit<T> { task() }.also { allFutures += it }
        }
        onRegisterCancel?.invoke {
            synchronized(cancelLock) { cancelled = true; allFutures.forEach { it.cancel(true) }; pool.shutdownNow() }
        }
        try {
            onProgress("Probing egress, DNS leaks, and AI endpoints...")
            val fCf = submit { httpGet("https://1.1.1.1/cdn-cgi/trace") }
            val fGeo = submit {
                val r = httpGet("https://ipwho.is/")
                if (r.code == 200) parseIpWhoIsJson(r.body) else parseIpInfoJson(httpGet("https://ipinfo.io/json").body)
            }
            val fRu = submit {
                val api = httpGet("https://ipv4-internet.yandex.net/api/v0/ip")
                val apiRaw = api.body.trim().trim('"')
                if (api.code == 200 && NetworkAuditRules.isPublicEchoIp(apiRaw)) api
                else {
                    val page = httpGet("https://yandex.com/internet", maxBody = 262144)
                    val ip = NetworkAuditRules.parseYandexInternetIp(page.body)
                    if (ip.isNotEmpty()) HttpRes(200, "\"$ip\"", page.ms) else api
                }
            }
            val fOzon = submit { httpGet("https://www.ozon.ru/") }
            val fEdns = submit {
                val first = httpGet("https://edns.ip-api.com/json")
                val location = first.location
                val second = when {
                    location.isNotEmpty() && NetworkAuditRules.isAllowedEdnsRedirect(location) -> httpGet(location)
                    first.code == 200 -> first
                    else -> HttpRes(-1, "", first.ms)
                }
                parseEdnsJson(second.body)
            }
            val fClaude = submit { httpGet("https://claude.ai/cdn-cgi/trace") }
            val fAnthApi = submit { httpGet("https://api.anthropic.com/v1/models", mapOf("anthropic-version" to "2023-06-01")) }
            val fGpt = submit { httpGet("https://chatgpt.com/cdn-cgi/trace") }
            val fGemini = submit { httpGet("https://gemini.google.com/") }
            val fIpv6 = submit { tcpProbe("2606:4700:4700::1111", 443, 1400) }
            val fDoh = submit { tcpProbe("1.1.1.1", 443, 1400) }
            val fDohEx = submit { runCatching { ctx.policyExplain("1.1.1.1", 443, 6, -1) }.getOrDefault("{}") }
            val fAdEx = submit { runCatching { ctx.policyExplain("doubleclick.net", 443, 6, -1) }.getOrDefault("{}") }
            val fProfiles = submit<List<AuditItem>?> { runCatching { ctx.profileAudit() }.getOrNull() }
            val fAd = submit {
                try {
                    val addrs = InetAddress.getAllByName("doubleclick.net").mapNotNull { it.hostAddress }
                    val joined = addrs.joinToString(",")
                    when {
                        addrs.isEmpty() -> "lookup_failed"
                        addrs.all { it == "0.0.0.0" || it == "127.0.0.1" || it == "::" } -> "sinkhole:$joined"
                        addrs.any { it == "0.0.0.0" || it == "127.0.0.1" || it == "::" } -> "mixed:$joined"
                        else -> "public:$joined"
                    }
                } catch (_: UnknownHostException) { "lookup_failed" }
                catch (_: Exception) { "error" }
            }

            val cf = parseCdnTrace(awaitUntil(fCf, deadlineNs, HttpRes(-1, "", 0, "timeout")).body)
            val geo = awaitUntil(fGeo, deadlineNs, IpGeoInfo())
            val exitIp = listOf(geo.ip.trim(), cf.ip.trim()).firstOrNull { NetworkAuditRules.isValidIpLiteral(it) }.orEmpty()
            val exitCc = geo.countryCode.ifBlank { cf.loc }
            val ruRes = awaitUntil(fRu, deadlineNs, HttpRes(-1, "", 0, "timeout"))
            val ruRaw = ruRes.body.trim().trim('"')
            val ruIp = if (ruRes.code == 200 && NetworkAuditRules.isPublicEchoIp(ruRaw)) ruRaw else ""
            val ozon = awaitUntil(fOzon, deadlineNs, HttpRes(-1, "", 0, "timeout"))
            val edns = awaitUntil(fEdns, deadlineNs, EdnsInfo())
            val clRes = awaitUntil(fClaude, deadlineNs, HttpRes(-1, "", 0, "timeout"))
            val clParsed = if (clRes.code == 200) parseCdnTrace(clRes.body) else TraceInfo()
            val clLoc = clParsed.loc.takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } }.orEmpty()
            val anth = awaitUntil(fAnthApi, deadlineNs, HttpRes(-1, "", 0, "timeout"))
            val gptRes = awaitUntil(fGpt, deadlineNs, HttpRes(-1, "", 0, "timeout"))
            val gptTrace = if (gptRes.code == 200) parseCdnTrace(gptRes.body) else TraceInfo()
            val gem = awaitUntil(fGemini, deadlineNs, HttpRes(-1, "", 0, "timeout"))
            val v6Out = awaitUntil(fIpv6, deadlineNs, ProbeOutcome.TIMEOUT)
            val dohOut = awaitUntil(fDoh, deadlineNs, ProbeOutcome.TIMEOUT)
            val dohExObj = runCatching { SubscriptionJson.parseObject(awaitUntil(fDohEx, deadlineNs, "{}")) }.getOrDefault(emptyMap())
            val adExObj = runCatching { SubscriptionJson.parseObject(awaitUntil(fAdEx, deadlineNs, "{}")) }.getOrDefault(emptyMap())
            val adRes = awaitUntil(fAd, deadlineNs, "timeout")
            val shItems = awaitUntil(fProfiles, deadlineNs, null)
                ?: listOf(AuditItem("prof_audit", "Profile Audit", AuditStatus.WARN, "Timed out or failed"))

            val egressItems = ArrayList<AuditItem>()
            egressItems += AuditItem("exit_ip", "Foreign Exit", if (exitIp.isNotBlank()) AuditStatus.PASS else AuditStatus.FAIL,
                if (exitIp.isNotBlank()) "$exitIp [$exitCc ${geo.city}] AS${geo.asn} ${geo.isp}".trim() else "Unreachable")
            if (NetworkAuditRules.isValidIpLiteral(ctx.activeEndpointIp) && exitIp.isNotBlank()) {
                val same = NetworkAuditRules.normalizeIpForCompare(ctx.activeEndpointIp) == NetworkAuditRules.normalizeIpForCompare(exitIp)
                egressItems += AuditItem("double_vpn", "Entry vs Exit", AuditStatus.INFO,
                    if (!same) "Double-VPN/hop: entry=${ctx.activeEndpointIp} exit=$exitIp" else "Direct exit: $exitIp")
            }
            val splitMatch = ruIp.isNotBlank() && exitIp.isNotBlank() &&
                NetworkAuditRules.normalizeIpForCompare(ruIp) != NetworkAuditRules.normalizeIpForCompare(exitIp)
            egressItems += AuditItem("ru_split", "RU Split-Tunnel", if (!ctx.ruBypass) AuditStatus.INFO else if (splitMatch) AuditStatus.PASS else AuditStatus.WARN,
                if (ruIp.isNotBlank()) "ru_ip=$ruIp (ozon=${ozon.code} ${ozon.ms}ms)" else "yandex invalid/http=${ruRes.code} (ozon=${ozon.code})")

            val dnsItem = evaluateDnsLeak(ctx.vpnActive, exitCc, edns)
            val policyBlocksDoh = dohExObj["direction"] == "block" && dohExObj["rule"] == "client_doh_block"
            val fAction = (adExObj["filter_action"] as? String).orEmpty().lowercase(Locale.ROOT)
            val adStatus = when {
                adRes.startsWith("sinkhole:") -> AuditStatus.PASS
                adRes.startsWith("mixed:") || adRes.startsWith("public:") -> AuditStatus.WARN
                else -> AuditStatus.WARN
            }
            val leakItems = listOf(
                NetworkAuditRules.evaluatePrivateDns(ctx.privateDnsMode, ctx.vpnActive),
                dnsItem,
                AuditItem("doh_block", "Client DoH :443 Guard", when {
                    !ctx.vpnActive -> AuditStatus.INFO
                    dohOut == ProbeOutcome.OPEN -> AuditStatus.FAIL
                    policyBlocksDoh && (dohOut == ProbeOutcome.UNREACHABLE || dohOut == ProbeOutcome.REFUSED) -> AuditStatus.PASS
                    else -> AuditStatus.WARN
                }, when {
                    dohOut == ProbeOutcome.OPEN -> "LEAK: 1.1.1.1:443 TCP reachable"
                    policyBlocksDoh && (dohOut == ProbeOutcome.UNREACHABLE || dohOut == ProbeOutcome.REFUSED) -> "Blocked by policy (1.1.1.1:443 $dohOut)"
                    else -> "1.1.1.1:443 outcome=$dohOut policy=${dohExObj["rule"] ?: "none"}"
                }),
                AuditItem("adguard_canary", "AdGuard Canary", adStatus, "doubleclick.net -> $adRes (filter=${fAction.ifBlank { "none" }})"),
                AuditItem("ipv6_leak", "IPv6 Fail-Closed", when {
                    !ctx.vpnActive -> AuditStatus.INFO
                    v6Out == ProbeOutcome.OPEN -> AuditStatus.FAIL
                    v6Out == ProbeOutcome.UNREACHABLE || v6Out == ProbeOutcome.TIMEOUT -> AuditStatus.PASS
                    else -> AuditStatus.WARN
                }, when (v6Out) {
                    ProbeOutcome.OPEN -> "LEAK: IPv6 direct path open"
                    ProbeOutcome.UNREACHABLE -> "Blocked/unreachable (no IPv6 route)"
                    ProbeOutcome.REFUSED -> "TCP refused (inconclusive)"
                    ProbeOutcome.TIMEOUT -> "Dropped in tunnel (fail-closed)"
                    ProbeOutcome.ERROR -> "Socket error (inconclusive)"
                }),
            )
            val claude = evaluateClaudeReadiness(clLoc, anth.code, anth.body, dnsItem.status == AuditStatus.FAIL,
                ctx.tzId, ctx.utcOffsetHours, ctx.fakeGpsActive, ctx.fakeGpsPlaceId, ctx.localeTag)
            val aiItems = listOf(
                AuditItem("claude_web", "claude.ai trace", if (clLoc.isNotEmpty() && clLoc !in UNSUPPORTED_CLAUDE_COUNTRIES) AuditStatus.PASS else AuditStatus.FAIL,
                    if (clLoc.isNotEmpty()) "loc=$clLoc colo=${clParsed.colo} ${clParsed.tls} warp=${clParsed.warp}" else "Unreachable (http=${clRes.code})"),
                AuditItem("claude_api", "api.anthropic.com", when {
                    (anth.code == 401 && anth.body.contains("authentication_error", true)) ||
                        (anth.code == 200 && NetworkAuditRules.isValidAnthropicModels200(anth.body)) -> AuditStatus.PASS
                    anth.code == 403 || anth.code == 401 || anth.code == 404 || anth.code == 200 -> AuditStatus.WARN
                    else -> AuditStatus.FAIL
                },
                    "HTTP ${anth.code} (${anth.ms}ms)${if (anth.err.isNotEmpty()) " ${anth.err}" else ""}"),
                AuditItem("chatgpt", "chatgpt.com trace", if (gptTrace.loc.isNotBlank() && gptTrace.loc !in UNSUPPORTED_CLAUDE_COUNTRIES) AuditStatus.PASS else AuditStatus.WARN,
                    if (gptTrace.loc.isNotBlank()) "loc=${gptTrace.loc} colo=${gptTrace.colo}" else "Unreachable (http=${gptRes.code})"),
                AuditItem("gemini", "gemini.google.com", if (gem.code in 200..399) AuditStatus.PASS else AuditStatus.WARN, "HTTP ${gem.code} (${gem.ms}ms)"),
            )
            val sections = buildList {
                add(AuditSection("egress", "Egress & Split-Tunnel", egressItems))
                add(AuditSection("leaks", "DNS / DoH / IPv6 Leaks", leakItems))
                add(AuditSection("ai", "Claude Code & AI Readiness", aiItems))
                if (shItems.isNotEmpty()) add(AuditSection("selfhosted", "Self-Hosted & Saved Profiles", shItems))
            }
            return AuditReport(System.currentTimeMillis(), ctx.vpnActive, ctx.activeCode, ctx.ruBypass, claude, sections)
        } finally { pool.shutdownNow() }
    }
}
