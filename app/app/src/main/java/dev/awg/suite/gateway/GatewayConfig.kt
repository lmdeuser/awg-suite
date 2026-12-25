package dev.awg.suite.gateway

import java.net.URI
import java.util.Base64

data class GatewayConfig(
    val gatewayEndpoint: String,
    val publicKeyPem: String,
    val s3PrimaryEndpoints: List<String>,
    val s3FallbackEndpoints: List<String>,
    val sandbox: Boolean,
    val requestTimeoutMs: Int = 12000,
    val proxyRequestTimeoutMs: Int = requestTimeoutMs,
    val proxyStorageTimeoutMs: Int = 3000,
    val proxyHealthTimeoutMs: Int = 1000,
) {
    fun toAbiJson(): String = buildString {
        append("{\"gateway_endpoint\":").append(gatewayEndpoint.jsonString())
        append(",\"public_key_pem\":").append(publicKeyPem.jsonString())
        append(",\"s3_primary_endpoints\":").append(s3PrimaryEndpoints.jsonArrayString())
        append(",\"s3_fallback_endpoints\":").append(s3FallbackEndpoints.jsonArrayString())
        append(",\"is_dev_environment\":").append(sandbox)
        append(",\"request_timeout_msecs\":").append(requestTimeoutMs)
        append(",\"proxy_request_timeout_msecs\":").append(proxyRequestTimeoutMs)
        append(",\"proxy_storage_timeout_msecs\":").append(proxyStorageTimeoutMs)
        append(",\"proxy_health_timeout_msecs\":").append(proxyHealthTimeoutMs).append('}')
    }

    companion object {
        private const val MAX_JSON_BYTES = 64 * 1024
        private const val MAX_ENDPOINTS = 32
        private val FIELDS = setOf(
            "gateway_endpoint", "public_key_pem", "s3_primary_endpoints", "s3_fallback_endpoints",
            "sandbox", "is_dev_environment", "request_timeout_msecs", "proxy_request_timeout_msecs",
            "proxy_storage_timeout_msecs", "proxy_health_timeout_msecs",
        )

        fun isBootstrapJson(raw: String): Boolean {
            val trimmed = raw.removePrefix("\uFEFF").trim()
            return trimmed.startsWith("{") && runCatching { parse(trimmed) }.isSuccess
        }

        fun parse(json: String): GatewayConfig {
            val clean = json.removePrefix("\uFEFF")
            require(clean.toByteArray().size <= MAX_JSON_BYTES) { "Gateway config exceeds 64 KiB" }
            val values = FlatJsonObject(clean).parse()
            require(values.keys.all { it in FIELDS }) { "Unknown Gateway config field" }
            require(!( "sandbox" in values && "is_dev_environment" in values)) { "Ambiguous sandbox flag" }
            val sandbox = (values["sandbox"] ?: values["is_dev_environment"] ?: false) as? Boolean
                ?: throw IllegalArgumentException("sandbox must be boolean")
            val endpoint = requiredString(values, "gateway_endpoint")
            validateEndpoint(endpoint)
            val primary = stringList(values["s3_primary_endpoints"], "s3_primary_endpoints")
            val fallback = stringList(values["s3_fallback_endpoints"], "s3_fallback_endpoints")
            (primary + fallback).forEach { validateEndpoint(it) }
            val requestTimeout = timeout(values, "request_timeout_msecs", 12000)
            return GatewayConfig(
                gatewayEndpoint = endpoint,
                publicKeyPem = validatePem(requiredString(values, "public_key_pem")),
                s3PrimaryEndpoints = primary,
                s3FallbackEndpoints = fallback,
                sandbox = sandbox,
                requestTimeoutMs = requestTimeout,
                proxyRequestTimeoutMs = timeout(values, "proxy_request_timeout_msecs", requestTimeout),
                proxyStorageTimeoutMs = timeout(values, "proxy_storage_timeout_msecs", 3000),
                proxyHealthTimeoutMs = timeout(values, "proxy_health_timeout_msecs", 1000),
            )
        }

        private fun requiredString(values: Map<String, Any>, name: String): String =
            values[name] as? String ?: throw IllegalArgumentException("$name must be a string")

        private fun stringList(value: Any?, name: String): List<String> {
            if (value == null) return emptyList()
            val list = value as? List<*> ?: throw IllegalArgumentException("$name must be an array")
            require(list.size <= MAX_ENDPOINTS && list.all { it is String }) { "$name must contain strings" }
            @Suppress("UNCHECKED_CAST")
            return (list as List<String>).distinct()
        }

        private fun timeout(values: Map<String, Any>, name: String, default: Int): Int {
            val value = values[name] ?: return default
            require(value is Int && value in 1..120000) { "$name is outside 1..120000 ms" }
            return value
        }

        private fun validateEndpoint(value: String) {
            require(value.length <= 2048 && value.isNotBlank()) { "Invalid endpoint length" }
            val uri = runCatching { URI(value) }.getOrElse {
                throw IllegalArgumentException("Invalid endpoint URI", it)
            }
            require(uri.userInfo == null && uri.query == null && uri.fragment == null) { "Endpoint has forbidden components" }
            require(uri.port == -1 || uri.port in 1..65535) { "Invalid endpoint port" }
            val host = uri.host?.removePrefix("[")?.removeSuffix("]") ?: throw IllegalArgumentException("Endpoint host missing")
            require(host.isNotBlank()) { "Endpoint host missing" }
            require(uri.scheme?.lowercase() in setOf("http", "https")) { "Endpoint must use HTTP or HTTPS" }
        }

        private fun validatePem(value: String): String {
            val begin = "-----BEGIN PUBLIC KEY-----"
            val end = "-----END PUBLIC KEY-----"
            val trimmed = value.trim()
            require(trimmed.startsWith(begin) && trimmed.endsWith(end) && value.length <= 16384) { "Invalid public key PEM" }
            val body = trimmed.removePrefix(begin).removeSuffix(end).filterNot(Char::isWhitespace)
            require(body.isNotEmpty() && runCatching { Base64.getDecoder().decode(body).isNotEmpty() }.getOrElse { false }) {
                "Invalid public key Base64"
            }
            return value
        }
    }
}

private class FlatJsonObject(private val input: String) {
    private var pos = 0

    fun parse(): Map<String, Any> {
        val result = linkedMapOf<String, Any>()
        ws(); expect('{'); ws()
        if (take('}')) return result
        do {
            val key = string(); ws(); expect(':'); ws()
            require(result.put(key, value()) == null) { "Duplicate field: $key" }
            ws()
        } while (take(',').also { ws() })
        expect('}'); ws(); require(pos == input.length) { "Trailing JSON input" }
        return result
    }

    private fun value(): Any = when {
        take('"') -> { pos--; string() }
        take('[') -> array()
        take('t') -> { literal("true"); true }
        take('f') -> { literal("false"); false }
        else -> number()
    }

    private fun array(): List<String> {
        val result = mutableListOf<String>()
        ws(); if (take(']')) return result
        do {
            result += string(); ws()
        } while (take(',').also { ws() })
        expect(']'); return result
    }

    private fun string(): String {
        expect('"')
        val out = StringBuilder()
        while (pos < input.length) {
            val ch = input[pos++]
            when {
                ch == '"' -> return out.toString()
                ch == '\\' -> escape(out)
                ch.code < 0x20 || ch.isLowSurrogate() -> throw IllegalArgumentException("Invalid JSON string character")
                ch.isHighSurrogate() -> {
                    val low = input.getOrElse(pos) { throw IllegalArgumentException("Unpaired high surrogate") }
                    require(low.isLowSurrogate()) { "Invalid low surrogate" }
                    out.append(ch).append(low)
                    pos++
                }
                else -> out.append(ch)
            }
        }
        throw IllegalArgumentException("Unterminated JSON string")
    }

    private fun escape(out: StringBuilder) {
        when (val escaped = input.getOrElse(pos++) { throw IllegalArgumentException("Invalid escape") }) {
            '"', '\\', '/' -> out.append(escaped)
            'b' -> out.append('\b'); 'f' -> out.append('\u000c'); 'n' -> out.append('\n')
            'r' -> out.append('\r'); 't' -> out.append('\t')
            'u' -> {
                val high = hex4()
                if (high in 0xD800..0xDBFF) {
                    require(input.startsWith("\\u", pos)) { "Unpaired high surrogate" }
                    pos += 2
                    val low = hex4()
                    require(low in 0xDC00..0xDFFF) { "Invalid low surrogate" }
                    out.appendCodePoint((high - 0xD800) * 0x400 + low - 0xDC00 + 0x10000)
                } else {
                    require(high !in 0xDC00..0xDFFF) { "Unpaired low surrogate" }
                    out.append(high.toChar())
                }
            }
            else -> throw IllegalArgumentException("Invalid JSON escape")
        }
    }

    private fun hex4(): Int {
        require(pos + 4 <= input.length) { "Short Unicode escape" }
        val digits = input.substring(pos, pos + 4)
        require(digits.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) { "Invalid Unicode escape" }
        val value = digits.toInt(16)
        pos += 4
        return value
    }

    private fun number(): Int {
        val start = pos
        if (take('-')) require(pos < input.length) { "Invalid number" }
        if (take('0')) require(!input.getOrElse(pos) { ' ' }.isDigit()) { "Leading zero" }
        else require(input.getOrElse(pos++) { ' ' }.isDigit()) { "Expected JSON value" }
        while (input.getOrElse(pos) { ' ' }.isDigit()) pos++
        return input.substring(start, pos).toIntOrNull() ?: throw IllegalArgumentException("Invalid integer")
    }

    private fun literal(text: String) { require(input.startsWith(text.substring(1), pos)) { "Invalid literal" }; pos += text.length - 1 }
    private fun ws() { while (pos < input.length && input[pos] in " \t\r\n") pos++ }
    private fun expect(ch: Char) { require(take(ch)) { "Expected '$ch' at $pos" } }
    private fun take(ch: Char): Boolean = if (input.getOrElse(pos) { ' ' } == ch) { pos++; true } else false
}


private fun List<String>.jsonArrayString(): String = joinToString(",", "[", "]") { it.jsonString() }

private fun String.jsonString(): String = buildString(length + 2) {
    append('"')
    this@jsonString.forEach { ch ->
        when (ch) {
            '"' -> append("\\\"")
            '\\' -> append("\\\\")
            '\b' -> append("\\b")
            '\u000c' -> append("\\f")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> if (ch.code < 0x20) append("\\u").append(ch.code.toString(16).padStart(4, '0')) else append(ch)
        }
    }
    append('"')
}
