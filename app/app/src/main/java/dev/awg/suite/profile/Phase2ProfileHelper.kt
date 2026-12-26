package dev.awg.suite.profile

import dev.awg.suite.AwgCoreBridge
import dev.awg.suite.gateway.subscription.SubscriptionJson
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI
import java.util.Locale

enum class Phase2ImportKind {
    VLESS,
    SHADOWSOCKS,
    TROJAN,
    XRAY_JSON,
    SUBSCRIPTION_URL,
    AWG,
}

data class Phase2ParsedSummary(
    val ok: Boolean,
    val protocol: String = "",
    val label: String = "",
    val host: String = "",
    val port: Int = 0,
    val security: String = "",
    val error: String = "",
)

object Phase2ProfileHelper {
    private val STRICT_IPV4_RE = Regex("^(0|[1-9]\\d{0,2})\\.(0|[1-9]\\d{0,2})\\.(0|[1-9]\\d{0,2})\\.(0|[1-9]\\d{0,2})$")
    private val HEX_LABEL_RE = Regex("^0x[0-9a-f]+$")

    fun detectKind(raw: String): Phase2ImportKind {
        val t = raw.trim()
        val low = t.lowercase(Locale.ROOT)
        return when {
            low.startsWith("vless://") -> Phase2ImportKind.VLESS
            low.startsWith("ss://") -> Phase2ImportKind.SHADOWSOCKS
            low.startsWith("trojan://") -> Phase2ImportKind.TROJAN
            low.startsWith("https://") -> Phase2ImportKind.SUBSCRIPTION_URL
            t.startsWith("{") && t.contains("\"outbounds\"") -> Phase2ImportKind.XRAY_JSON
            else -> Phase2ImportKind.AWG
        }
    }

    private fun isBlockedIpv6Literal(host: String): Boolean {
        val bytes = runCatching { (InetAddress.getByName("[$host]") as? Inet6Address)?.address }.getOrNull() ?: return true
        if (bytes.size != 16) return true
        val b0 = bytes[0].toInt() and 0xFF
        val b1 = bytes[1].toInt() and 0xFF
        val zero12 = (0 until 12).all { bytes[it].toInt() == 0 }
        val v4Map = (0 until 10).all { bytes[it].toInt() == 0 } && (bytes[10].toInt() and 0xFF) == 0xFF && (bytes[11].toInt() and 0xFF) == 0xFF
        val siit = (0 until 8).all { bytes[it].toInt() == 0 } && (bytes[8].toInt() and 0xFF) == 0xFF && (bytes[9].toInt() and 0xFF) == 0xFF && bytes[10].toInt() == 0 && bytes[11].toInt() == 0
        val nat64 = b0 == 0x00 && b1 == 0x64 && (bytes[2].toInt() and 0xFF) == 0xFF && (bytes[3].toInt() and 0xFF) == 0x9B && (4 until 12).all { bytes[it].toInt() == 0 }
        val discard = b0 == 0x01 && (1 until 8).all { bytes[it].toInt() == 0 }
        if (zero12 || v4Map || siit || nat64 || discard) return true
        if ((b0 and 0xFE) == 0xFC) return true
        if (b0 == 0xFE && (b1 and 0xC0) == 0x80) return true
        if (b0 == 0xFE && (b1 and 0xC0) == 0xC0) return true
        return b0 == 0xFF
    }

    fun isSafeSubscriptionUrl(rawUrl: String): Boolean {
        val t = rawUrl.trim()
        if (t.length !in 12..2048 || t.any { it.code < 0x20 || it.code == 0x7F || it == ' ' || it == '\t' }) {
            return false
        }
        val uri = runCatching { URI(t) }.getOrNull() ?: return false
        if (!"https".equals(uri.scheme, ignoreCase = true) || uri.userInfo != null) return false
        if (uri.port == 0 || uri.port > 65535) return false
        val rawHost = uri.host?.lowercase(Locale.ROOT) ?: return false
        val host = if (rawHost.startsWith("[") && rawHost.endsWith("]")) rawHost.substring(1, rawHost.length - 1) else rawHost
        if (host.isEmpty() || host.length > 253 || host.startsWith(".") || host.endsWith(".")) return false
        if (host == "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
            return false
        }
        if (':' in host) return !isBlockedIpv6Literal(host)
        val m = STRICT_IPV4_RE.matchEntire(host)
        if (m != null) {
            val parts = (1..4).map { m.groupValues[it].toIntOrNull() ?: return false }
            if (parts.any { it !in 0..255 }) return false
            val (a, b) = parts[0] to parts[1]
            if (a == 0 || a == 10 || a == 127 || a >= 224) return false
            if (a == 100 && b in 64..127) return false
            if (a == 169 && b == 254) return false
            if (a == 172 && b in 16..31) return false
            if (a == 192 && b == 168) return false
            return true
        }
        val labels = host.split('.')
        if (labels.size < 2) return false
        for (lbl in labels) {
            if (lbl.isEmpty() || lbl.length > 63 || lbl.startsWith("-") || lbl.endsWith("-")) return false
            if (!lbl.all { it in 'a'..'z' || it in '0'..'9' || it == '-' }) return false
        }
        val last = labels.last()
        if (last.all { it in '0'..'9' } || HEX_LABEL_RE.matches(last)) return false
        return true
    }

    fun parseProfileNative(
        raw: String,
        nativeParse: (String) -> String = AwgCoreBridge::nativeParsePhase2ProfileJson,
    ): Phase2ParsedSummary {
        val js = runCatching { nativeParse(raw) }.getOrNull().orEmpty()
        val obj = runCatching { SubscriptionJson.parseObject(js) }.getOrNull()
            ?: return Phase2ParsedSummary(ok = false, error = "parse_failed")
        val ok = SubscriptionJson.boolean(obj, "ok", false)
        return Phase2ParsedSummary(
            ok = ok,
            protocol = SubscriptionJson.string(obj, "protocol"),
            label = SubscriptionJson.string(obj, "label"),
            host = SubscriptionJson.string(obj, "host"),
            port = SubscriptionJson.int(obj, "port", 0),
            security = SubscriptionJson.string(obj, "security"),
            error = SubscriptionJson.string(obj, "error"),
        )
    }
}
