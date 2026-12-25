package dev.awg.suite

import dev.awg.suite.gateway.subscription.SubscriptionJson

data class IfaceParams(
    val dns: String = "",
    val addressV4: String = "10.255.0.2",
    val mtu: Int = 1280,
    val sendPayloadJson: String = "",
) {
    val localDnsV4: String get() = TunnelAddressing.localDnsFor(addressV4)
}

/** Address plan for the tun0 interface. */
object TunnelAddressing {
    /** Tunnel-local DNS address intercepted by the native resolver. */
    const val DEFAULT_LOCAL_DNS = "10.255.0.1"

    /** Used instead when the tunnel address itself sits in 10.255.0.0/24. */
    const val ALT_LOCAL_DNS = "10.254.0.1"

    fun localDnsFor(addressV4: String): String =
        if (addressV4.trim().startsWith("10.255.0.")) ALT_LOCAL_DNS else DEFAULT_LOCAL_DNS

    fun isValidIpv4(ip: String): Boolean {
        val parts = ip.trim().split('.')
        return parts.size == 4 && parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all(Char::isDigit) && (p.toIntOrNull() ?: -1) in 0..255 }
    }

    private fun stripInlineComment(value: String): String {
        val semi = value.indexOf(';').let { if (it < 0) value.length else it }
        var hash = value.length
        var idx = value.indexOf('#')
        while (idx >= 0) {
            if (idx == 0 || value[idx - 1].isWhitespace()) { hash = idx; break }
            idx = value.indexOf('#', idx + 1)
        }
        return value.substring(0, minOf(semi, hash)).trim()
    }

    fun extractInterfaceParams(rawConfig: String, decodeVpnUri: (String) -> String? = { null }): IfaceParams {
        var text = rawConfig.trim()
        if (text.startsWith("vpn://", ignoreCase = true) ||
            (text.isNotEmpty() && !text.startsWith("{") && !text.startsWith("[") && !text.contains("[Interface]", ignoreCase = true))
        ) {
            runCatching { decodeVpnUri(text) }.getOrNull()?.takeIf { it.isNotBlank() }?.let { text = it.trim() }
        }
        var dns = ""; var addr = "10.255.0.2"; var mtu = 1280; var spJson = ""
        if (text.startsWith("{")) {
            val root = runCatching { SubscriptionJson.parseObject(text) }.getOrNull()
            if (root != null) {
                val obj = unwrapBackupServer(root)
                (obj["send_payload"] as? List<*>)?.takeIf { it.isNotEmpty() }?.let { spJson = SubscriptionJson.stringify(it) }
                val d1Top = (obj["dns1"] as? String).orEmpty().trim()
                val d2Top = (obj["dns2"] as? String).orEmpty().trim()
                if (d1Top.isNotEmpty()) dns = listOf(d1Top, d2Top).filter { it.isNotEmpty() }.joinToString(", ")
                val defCt = (obj["defaultContainer"] as? String).orEmpty().trim()
                val containers = (obj["containers"] as? List<*>)?.mapNotNull { it as? Map<*, *> }.orEmpty()
                val chosenCt = (if (defCt.isNotEmpty()) containers.firstOrNull { (it["container"] as? String)?.trim() == defCt } else null)
                    ?: containers.firstOrNull { it["awg"] is Map<*, *> || it["wireguard"] is Map<*, *> }
                val awgObj = ((chosenCt?.get("awg") as? Map<*, *>) ?: (chosenCt?.get("wireguard") as? Map<*, *>))
                val lastRaw = awgObj?.get("last_config")
                val lastMap = when (lastRaw) {
                    is Map<*, *> -> lastRaw
                    is String -> if (lastRaw.trimStart().startsWith("{")) runCatching { SubscriptionJson.parseObject(lastRaw) }.getOrNull() else null
                    else -> null
                } ?: obj.takeIf { it.containsKey("config") }
                if (lastMap != null) {
                    if (spJson.isEmpty()) (lastMap["send_payload"] as? List<*>)?.takeIf { it.isNotEmpty() }?.let { spJson = SubscriptionJson.stringify(it) }
                    (lastMap["client_ip"] as? String)?.substringBefore('/')?.trim()?.takeIf(::isValidIpv4)?.let { addr = it }
                    lastMap["mtu"]?.toString()?.toIntOrNull()?.takeIf { it in 576..9000 }?.let { mtu = it }
                    if (dns.isEmpty()) {
                        val d1 = (lastMap["dns1"] as? String).orEmpty().trim()
                        val d2 = (lastMap["dns2"] as? String).orEmpty().trim()
                        if (d1.isNotEmpty()) dns = listOf(d1, d2).filter { it.isNotEmpty() }.joinToString(", ")
                    }
                    (lastMap["config"] as? String)?.takeIf { it.isNotBlank() }?.let { text = it }
                } else if (lastRaw is String && lastRaw.isNotBlank()) {
                    text = lastRaw
                }
            }
        }
        var inIface = false
        for (line in text.lineSequence()) {
            val t = line.trim()
            if (t.isEmpty() || t.startsWith(";")) continue
            if (t.startsWith("#")) {
                val body = t.removePrefix("#").trim()
                val eq = body.indexOf('=')
                if (eq > 0 && body.substring(0, eq).trim().equals("SendPayload", true)) {
                    val v = body.substring(eq + 1).trim()
                    if (v.startsWith("[")) spJson = v
                }
                continue
            }
            if (t.startsWith("[") && t.endsWith("]")) { inIface = t.equals("[Interface]", ignoreCase = true); continue }
            if (inIface) {
                val eq = t.indexOf('=')
                if (eq > 0) {
                    val k = t.substring(0, eq).trim(); val v = stripInlineComment(t.substring(eq + 1))
                    when {
                        k.equals("DNS", true) && v.isNotEmpty() -> dns = v
                        k.equals("Address", true) -> v.split(',').map { it.trim().substringBefore('/') }.firstOrNull(::isValidIpv4)?.let { addr = it }
                        k.equals("MTU", true) -> v.toIntOrNull()?.takeIf { it in 576..9000 }?.let { mtu = it }
                    }
                }
            }
        }
        return IfaceParams(dns = dns, addressV4 = addr, mtu = mtu, sendPayloadJson = spJson)
    }

    private fun unwrapBackupServer(root: Map<String, Any?>): Map<*, *> {
        val servers = root["Servers"] as? Map<*, *>
        val list = ((servers?.get("serversList") ?: root["Servers/serversList"] ?: root["serversList"]) as? List<*>)
            ?.mapNotNull { it as? Map<*, *> }.orEmpty()
        if (list.isEmpty()) return root
        val idx = ((servers?.get("defaultServerIndex") ?: root["Servers/defaultServerIndex"] ?: root["defaultServerIndex"]) as? Number)?.toInt() ?: 0
        return list.getOrElse(idx) { list.first() }
    }
}
