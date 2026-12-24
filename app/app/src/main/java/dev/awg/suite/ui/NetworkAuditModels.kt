package dev.awg.suite.ui

import dev.awg.suite.gateway.subscription.SubscriptionJson
import java.util.Locale

enum class AuditStatus { PASS, WARN, FAIL, INFO }
enum class ProbeOutcome { OPEN, UNREACHABLE, REFUSED, TIMEOUT, ERROR }
data class AuditItem(val key: String, val label: String, val status: AuditStatus, val detail: String)
data class AuditSection(val id: String, val title: String, val items: List<AuditItem>)
data class TraceInfo(val ip: String = "", val loc: String = "", val colo: String = "", val tls: String = "", val http: String = "", val warp: String = "")
data class EdnsInfo(val ip: String = "", val geo: String = "")
data class IpGeoInfo(val ip: String = "", val countryCode: String = "", val country: String = "", val city: String = "", val asn: String = "", val isp: String = "")
data class ClaudeReadiness(val score: Int, val status: AuditStatus, val summary: String, val tips: List<String>)
data class AuditContext(
    val vpnActive: Boolean,
    val activeCode: String,
    val activeEndpointIp: String,
    val ruBypass: Boolean,
    val fakeGpsActive: Boolean,
    val fakeGpsPlaceId: String,
    val tzId: String,
    val utcOffsetHours: Double,
    val localeTag: String,
    val privateDnsMode: String = "",
    val policyExplain: (String, Int, Int, Int) -> String = { _, _, _, _ -> "{}" },
    val profileAudit: () -> List<AuditItem> = { emptyList() },
)
data class AuditReport(
    val timestampMs: Long,
    val vpnActive: Boolean,
    val activeCode: String,
    val ruBypass: Boolean,
    val claude: ClaudeReadiness,
    val sections: List<AuditSection>,
) {
    fun overallStatus(): AuditStatus {
        val all = sections.flatMap { it.items }
        return when {
            all.any { it.status == AuditStatus.FAIL } || claude.status == AuditStatus.FAIL -> AuditStatus.FAIL
            all.any { it.status == AuditStatus.WARN } || claude.status == AuditStatus.WARN -> AuditStatus.WARN
            else -> AuditStatus.PASS
        }
    }
    fun plainTextReport(): String = buildString {
        appendLine("AWG Suite Network / Leak / AI Audit")
        appendLine("vpn_active=$vpnActive active=$activeCode ru_bypass=$ruBypass")
        appendLine("Claude Code Readiness: ${claude.score}/100 [${claude.status}] - ${claude.summary}")
        claude.tips.forEach { appendLine("  - $it") }
        sections.forEach { s ->
            appendLine("\n== ${s.title} ==")
            s.items.forEach { appendLine("[${it.status}] ${it.label}: ${it.detail}") }
        }
    }
    fun toCompactJson(): String {
        val itemsJson = sections.joinToString(",") { s ->
            val rows = s.items.joinToString(",") { i -> "{\"key\":\"${esc(i.key)}\",\"status\":\"${i.status}\",\"detail\":\"${esc(i.detail)}\"}" }
            "{\"id\":\"${esc(s.id)}\",\"items\":[$rows]}"
        }
        return "{\"ok\":true,\"cmd\":\"net-audit\",\"status\":\"${overallStatus()}\",\"vpn_active\":$vpnActive," +
            "\"active\":\"${esc(activeCode)}\",\"ru_bypass\":$ruBypass,\"claude_score\":${claude.score}," +
            "\"claude_status\":\"${claude.status}\",\"claude_summary\":\"${esc(claude.summary)}\",\"sections\":[$itemsJson]}"
    }
    private fun esc(s: String): String = buildString(s.length + 8) {
        for (c in s) when (c) {
            '\\' -> append("\\\\"); '"' -> append("\\\""); '\b' -> append("\\b"); '\u000C' -> append("\\f")
            '\n' -> append(" "); '\r' -> Unit; '\t' -> append("\\t")
            else -> if (c.code < 0x20) append("\\u").append(c.code.toString(16).padStart(4, '0')) else append(c)
        }
    }
}

object NetworkAuditRules {
    val UNSUPPORTED_CLAUDE_COUNTRIES = setOf("RU", "BY", "CN", "HK", "IR", "KP", "SY", "CU")

    fun parseCdnTrace(raw: String): TraceInfo {
        val m = HashMap<String, String>()
        raw.lineSequence().forEach { ln -> val eq = ln.indexOf('='); if (eq > 0) m[ln.substring(0, eq).trim()] = ln.substring(eq + 1).trim() }
        return TraceInfo(m["ip"].orEmpty(), m["loc"].orEmpty().uppercase(Locale.ROOT), m["colo"].orEmpty(), m["tls"].orEmpty(), m["http"].orEmpty(), m["warp"].orEmpty())
    }
    fun parseEdnsJson(raw: String): EdnsInfo {
        val dns = (runCatching { SubscriptionJson.parseObject(raw) }.getOrDefault(emptyMap())["dns"] as? Map<*, *>) ?: return EdnsInfo()
        return EdnsInfo((dns["ip"] as? String).orEmpty(), (dns["geo"] as? String).orEmpty())
    }
    fun isAllowedEdnsRedirect(raw: String): Boolean {
        val uri = runCatching { java.net.URI(raw.trim()) }.getOrNull() ?: return false
        if (uri.scheme?.lowercase(Locale.ROOT) !in setOf("http", "https")) return false
        val host = uri.host?.lowercase(Locale.ROOT) ?: return false
        return host == "edns.ip-api.com" || host.endsWith(".edns.ip-api.com")
    }
    fun parseYandexInternetIp(raw: String): String {
        val pattern = Regex("\"ip\"\\s*:\\s*\\{\\s*\"v4\"\\s*:\\s*\"([0-9.]+)\"|\"ipv4\"\\s*:\\s*\\{\\s*\"value\"\\s*:\\s*\"([0-9.]+)\"")
        val match = pattern.find(raw) ?: return ""
        val ip = (match.groupValues[1].ifEmpty { match.groupValues[2] }).trim()
        return if (isPublicEchoIp(ip)) ip else ""
    }
    fun parseIpWhoIsJson(raw: String): IpGeoInfo {
        val obj = runCatching { SubscriptionJson.parseObject(raw) }.getOrDefault(emptyMap())
        val conn = obj["connection"] as? Map<*, *>
        val asn = when (val v = conn?.get("asn")) { is Number -> v.toLong().toString(); is String -> v; else -> "" }
        return IpGeoInfo((obj["ip"] as? String).orEmpty(), (obj["country_code"] as? String).orEmpty().uppercase(Locale.ROOT), (obj["country"] as? String).orEmpty(), (obj["city"] as? String).orEmpty(), asn, (conn?.get("isp") as? String ?: conn?.get("org") as? String).orEmpty())
    }
    fun parseIpInfoJson(raw: String): IpGeoInfo {
        val obj = runCatching { SubscriptionJson.parseObject(raw) }.getOrDefault(emptyMap())
        return IpGeoInfo((obj["ip"] as? String).orEmpty(), (obj["country"] as? String).orEmpty().uppercase(Locale.ROOT), city = (obj["city"] as? String).orEmpty(), isp = (obj["org"] as? String).orEmpty())
    }
    fun isValidIpLiteral(s: String): Boolean {
        val v = s.trim()
        if (v.isEmpty() || v.length > 45) return false
        if ('.' in v && ':' !in v) {
            val parts = v.split('.'); if (parts.size != 4) return false
            return parts.all { p -> p.isNotEmpty() && p.all { it in '0'..'9' } && (p.length == 1 || p[0] != '0') && (p.toIntOrNull() in 0..255) }
        }
        if (':' !in v || v.contains(":::") || !v.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }) return false
        val body = if ('.' in v) {
            val lastColon = v.lastIndexOf(':')
            val tail = v.substring(lastColon + 1)
            val octs = tail.split('.')
            if (octs.size != 4 || !octs.all { p -> p.isNotEmpty() && p.all { it in '0'..'9' } && (p.length == 1 || p[0] != '0') && (p.toIntOrNull() in 0..255) }) return false
            v.substring(0, lastColon + 1) + "0:0"
        } else v
        if ('.' in body) return false
        if ((body.startsWith(':') && !body.startsWith("::")) || (body.endsWith(':') && !body.endsWith("::"))) return false
        val sides = body.split("::")
        if (sides.size > 2) return false
        fun parseSide(part: String): List<String>? {
            if (part.isEmpty()) return emptyList()
            val g = part.split(':')
            return if (g.all { it.length in 1..4 }) g else null
        }
        val left = parseSide(sides[0]) ?: return false
        if (sides.size == 1) return left.size == 8
        val right = parseSide(sides[1]) ?: return false
        return left.size + right.size in 0..7
    }
    private fun isPublicV4(b0: Int, b1: Int, b2: Int): Boolean {
        if (b0 == 0 || b0 == 10 || b0 == 127 || b0 >= 224) return false
        if (b0 == 100 && b1 in 64..127) return false
        if (b0 == 169 && b1 == 254) return false
        if (b0 == 172 && b1 in 16..31) return false
        if (b0 == 192 && b1 == 0 && (b2 == 0 || b2 == 2)) return false
        if (b0 == 192 && b1 == 88 && b2 == 99) return false
        if (b0 == 192 && b1 == 168) return false
        if (b0 == 198 && (b1 and 0xFE) == 18) return false
        if (b0 == 198 && b1 == 51 && b2 == 100) return false
        if (b0 == 203 && b1 == 0 && b2 == 113) return false
        return true
    }

    /** True only for a globally routable address; rejects loopback, private, CGNAT, RFC 2544, TEST-NET, link-local, ULA, multicast, and non-GUA IPv6. */
    fun isPublicEchoIp(s: String): Boolean {
        val v = s.trim()
        if (!isValidIpLiteral(v)) return false
        val raw = runCatching { java.net.InetAddress.getByName(v).address }.getOrNull() ?: return false
        val mapped = raw.size == 16 && (0..9).all { raw[it].toInt() == 0 } &&
            raw[10] == 0xFF.toByte() && raw[11] == 0xFF.toByte()
        val u = (if (mapped) raw.copyOfRange(12, 16) else raw).map { it.toInt() and 0xFF }
        if (u.size == 4) return isPublicV4(u[0], u[1], u[2])
        if ((u[0] and 0xE0) != 0x20) return false
        if (u[0] == 0x20 && u[1] == 0x01 && u[2] == 0x0D && u[3] == 0xB8) return false
        if (u[0] == 0x20 && u[1] == 0x01 && u[2] == 0x00 && u[3] == 0x02 && u[4] == 0x00 && u[5] == 0x00) return false
        if (u[0] == 0x20 && u[1] == 0x02) return isPublicV4(u[2], u[3], u[4])
        return true
    }
    fun normalizeIpForCompare(s: String): String {
        val v = s.trim().lowercase(Locale.ROOT)
        if (!isValidIpLiteral(v)) return v
        return runCatching {
            val bytes = java.net.InetAddress.getByName(v).address
            if (bytes.size == 16 && (0..9).all { bytes[it].toInt() == 0 } && bytes[10] == 0xFF.toByte() && bytes[11] == 0xFF.toByte()) {
                "${bytes[12].toInt() and 0xFF}.${bytes[13].toInt() and 0xFF}.${bytes[14].toInt() and 0xFF}.${bytes[15].toInt() and 0xFF}"
            } else {
                java.net.InetAddress.getByAddress(bytes).hostAddress.orEmpty().lowercase(Locale.ROOT)
            }
        }.getOrDefault(v)
    }
    fun isValidAnthropicModels200(body: String): Boolean {
        val obj = runCatching { SubscriptionJson.parseObject(body) }.getOrNull() ?: return false
        return obj["data"] is List<*>
    }
    fun evaluatePrivateDns(mode: String, vpnActive: Boolean = true): AuditItem = when (mode.trim().lowercase(Locale.ROOT)) {
        "off" -> if (vpnActive) AuditItem("private_dns", "Android Private DNS", AuditStatus.PASS, "off (compliant; VPN DNS active)")
        else AuditItem("private_dns", "Android Private DNS", AuditStatus.INFO, "off (compliant; VPN disconnected)")
        "hostname" -> AuditItem("private_dns", "Android Private DNS", AuditStatus.FAIL, "hostname bypasses local AdGuard filter & Split-DNS")
        else -> AuditItem("private_dns", "Android Private DNS", AuditStatus.WARN, "${mode.ifBlank { "opportunistic" }} (set to Off in Android Settings)")
    }
    fun isGeoRussian(text: String): Boolean {
        val s = text.trim().uppercase(Locale.ROOT)
        return s == "RU" || s.startsWith("RUSSIA") || s.contains("MTS") || s.contains("ROSTELECOM") || s.contains("MEGAFON") || s.contains("BEELINE") || s.contains("YANDEX")
    }
    fun evaluateDnsLeak(vpnActive: Boolean, exitCountry: String, edns: EdnsInfo): AuditItem {
        if (edns.ip.isBlank() && edns.geo.isBlank()) return AuditItem("dns_edns", "EDNS DNS Leak", AuditStatus.WARN, "Probe unreachable")
        val detail = "${edns.ip} (${edns.geo.ifBlank { "unknown" }})"
        return if (vpnActive && !exitCountry.equals("RU", true) && isGeoRussian(edns.geo)) AuditItem("dns_edns", "EDNS DNS Leak", AuditStatus.FAIL, "LEAK: RU resolver $detail")
        else AuditItem("dns_edns", "EDNS DNS Leak", AuditStatus.PASS, detail)
    }
    fun countryLikelyMatchesTz(countryCode: String, tzId: String, utcOffsetHours: Double): Boolean {
        val cc = countryCode.uppercase(Locale.ROOT); val tz = tzId.uppercase(Locale.ROOT)
        return when (cc) {
            "RU" -> utcOffsetHours in 2.0..12.0 || tz.contains("MOSCOW")
            "DE", "FR", "NL", "PL", "ES", "IT", "AT", "CH", "CZ", "SE", "NO", "DK", "BE", "HU", "HR", "RS", "SK", "LU" -> utcOffsetHours in 0.0..2.5
            "FI", "EE", "LV", "LT", "RO", "BG", "GR", "UA", "MD", "TR", "IL", "CY" -> utcOffsetHours in 1.5..3.5
            "GB", "IE", "PT", "IS" -> utcOffsetHours in -1.0..1.5
            "US", "CA" -> utcOffsetHours in -10.0..-3.0
            "JP", "KR" -> utcOffsetHours in 8.0..10.0
            "SG", "MY", "TW" -> utcOffsetHours in 7.0..9.0
            "AU" -> utcOffsetHours in 8.0..11.5
            "AM", "GE", "AZ" -> utcOffsetHours in 3.5..5.0
            else -> true
        }
    }
    fun evaluateClaudeReadiness(
        claudeLoc: String, apiHttpCode: Int, apiBody: String, dnsLeak: Boolean,
        tzId: String, utcOffsetHours: Double, fakeGpsActive: Boolean, fakeGpsPlaceId: String, localeTag: String,
    ): ClaudeReadiness {
        val tips = ArrayList<String>(); val loc = claudeLoc.trim().uppercase(Locale.ROOT); var score = 100
        if (loc.isEmpty()) { score -= 30; tips += "claude.ai trace unreachable" }
        else if (loc in UNSUPPORTED_CLAUDE_COUNTRIES) { score -= 75; tips += "Exit country $loc is unsupported by Anthropic" }
        val apiAuthClean = apiHttpCode == 401 && apiBody.contains("authentication_error", true)
        val api200Json = apiHttpCode == 200 && isValidAnthropicModels200(apiBody)
        val apiOk = apiAuthClean || api200Json
        when {
            apiOk || apiHttpCode == 404 -> Unit
            apiHttpCode == 403 -> { score -= 30; tips += "api.anthropic.com returned HTTP 403 (WAF/datacenter IP flag)" }
            apiHttpCode <= 0 -> { score -= 25; tips += "api.anthropic.com unreachable" }
            else -> { score -= 10; tips += "api.anthropic.com HTTP $apiHttpCode" }
        }
        if (dnsLeak) { score -= 25; tips += "RU DNS resolver leak detected" }
        if (!fakeGpsActive) { score -= 10; tips += "Fake GPS is disabled" }
        if (loc.isNotEmpty() && !countryLikelyMatchesTz(loc, tzId, utcOffsetHours)) { score -= 15; tips += "Device TZ ($tzId) mismatches exit $loc" }
        if (fakeGpsActive && fakeGpsPlaceId.isNotBlank() && loc.isNotEmpty() && !fakeGpsPlaceId.startsWith(loc.lowercase(Locale.ROOT))) { score -= 10; tips += "Fake GPS ($fakeGpsPlaceId) mismatches exit $loc" }
        if (loc.isNotEmpty() && loc !in UNSUPPORTED_CLAUDE_COUNTRIES && localeTag.lowercase(Locale.ROOT).startsWith("ru")) { score -= 5; tips += "App/system locale is $localeTag while exit is $loc" }
        val finalScore = score.coerceIn(0, 100)
        val status = when {
            loc in UNSUPPORTED_CLAUDE_COUNTRIES || finalScore < 40 -> AuditStatus.FAIL
            finalScore < 80 || apiHttpCode == 403 || dnsLeak || loc.isEmpty() || !apiOk -> AuditStatus.WARN
            else -> AuditStatus.PASS
        }
        val summary = when (status) {
            AuditStatus.PASS -> "Ready (exit=${loc.ifBlank { "?" }}, api=$apiHttpCode)"
            AuditStatus.WARN -> "Usable with warnings (exit=${loc.ifBlank { "?" }}, api=$apiHttpCode)"
            else -> "Blocked or high risk (exit=${loc.ifBlank { "?" }}, api=$apiHttpCode)"
        }
        return ClaudeReadiness(finalScore, status, summary, tips)
    }
}
