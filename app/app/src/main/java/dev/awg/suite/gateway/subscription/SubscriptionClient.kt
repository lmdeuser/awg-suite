package dev.awg.suite.gateway.subscription

import dev.awg.suite.AwgCoreBridge
import java.io.Closeable
import java.time.Instant
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.util.UUID

class SubscriptionClient(
    private val post: (endpoint: String, payload: String, options: String) -> String = { _, _, _ ->
        throw IllegalStateException("Gateway transport is not configured")
    },
    private val keyFactory: () -> X25519KeyPair = { throw IllegalStateException("X25519 backend is not configured") },
    private val nowEpochSec: () -> Long = { System.currentTimeMillis() / 1000L },
    private val auth: SubscriptionAuth = SubscriptionAuth(),
    private val installationUuid: String = "",
    private val appLanguage: String = "en",
    private val subscriptionEndDate: String = "",
    private val subscriptionExpiredByServer: Boolean = false,
    private val extractGatewayConfig: (String, String, String, String) -> String? = { r, p, d1, d2 ->
        AwgCoreBridge.nativeExtractGatewayConfig(r, p, d1, d2)
    },
    private val decodeVpnUri: (String) -> String? = { input -> AwgCoreBridge.nativeDecodeVpnUri(input) },
    private val buildPremiumV2VpnKey: (String, String, String, String, String, String) -> String? = { n, d, st, sp, cc, ak ->
        AwgCoreBridge.nativeBuildPremiumV2VpnKey(n, d, st, sp, cc, ak)
    },
) : Closeable {
    private data class PendingConfig(
        val privateKey: ByteArray,
        val publicKey: String,
        val country: String,
        val protocol: String,
        var captchaId: String = "",
    )

    private var pending: PendingConfig? = null
    private val resolvedUuid = installationUuid.ifBlank { UUID.randomUUID().toString() }

    fun fetchServices(): List<SubscriptionCountry> {
        val root = postObject("v1/services", baseRequest())
        return parseCountriesArray(servicesArray(root), filterSupportedProtocols = true)
    }

    fun fetchAccountInfo(): SubscriptionAccountInfo {
        val root = postObject("v1/account_info", accountMetadataRequest())
        val active = SubscriptionJson.int(root, "active_device_count")
        val max = SubscriptionJson.int(root, "max_device_count")
        require(active >= 0 && max >= 1) { "Invalid device quota" }
        val hasCountries = root["available_countries"] is List<*> || root["services"] is List<*> || (root["api_config"] as? Map<*, *>)?.get("available_countries") is List<*>
        val countries = if (hasCountries) {
            runCatching { parseCountriesArray(servicesArray(root), filterSupportedProtocols = true) }.getOrDefault(emptyList())
        } else emptyList()
        val issued = parseIssuedConfigs(root["issued_configs"])
        val subObj = root["subscription"] as? Map<*, *>
        @Suppress("UNCHECKED_CAST")
        val subDesc = SubscriptionJson.string(root, "subscription_description").ifBlank {
            subObj?.let { SubscriptionJson.string(it as Map<String, Any?>, "description") }.orEmpty()
        }
        val support = parseSupportInfo(root["support_info"])
        return SubscriptionAccountInfo(
            activeDevices = active,
            maxDevices = max,
            publicKeyExpiresAt = expiration(root, "public_key", "public_key_expires_at"),
            subscriptionEndDate = subscriptionEndDateFrom(root),
            subscriptionExpiredByServer = SubscriptionJson.boolean(
                root,
                "subscription_expired_by_server",
                SubscriptionJson.boolean(root, "subscription_expired", false),
            ),
            isInAppPurchase = SubscriptionJson.boolean(root, "is_in_app_purchase", false),
            isRenewalAvailable = SubscriptionJson.boolean(root, "is_renewal_available", false),
            subscriptionDescription = subDesc,
            availableCountries = countries,
            issuedConfigs = issued,
            supportInfo = support,
            hasCountriesField = hasCountries,
        )
    }

    fun fetchInfo(): SubscriptionGatewayInfo {
        val (rawBody, body) = postObjectWithRaw("v1/get_info", accountMetadataRequest())
        val expiresAt = listOf(
            expiration(body, "subscription", "end_date"),
            expiration(body, "public_key", "public_key_expires_at"),
            SubscriptionJson.string(body, "expires_at"),
            SubscriptionJson.string(body, "end_date"),
            SubscriptionJson.string(body, "subscription_end_date"),
        ).firstOrNull { it.isNotEmpty() }.orEmpty()
        val expiredByServer = SubscriptionJson.boolean(
            body,
            "subscription_expired_by_server",
            SubscriptionJson.boolean(body, "subscription_expired", false),
        )
        val status = SubscriptionJson.string(body, "subscription_status").ifEmpty {
            if (expiresAt.isNotEmpty()) subscriptionStatus(expiresAt, expiredByServer) else ""
        }
        return SubscriptionGatewayInfo(rawJson = rawBody, expiresAt = expiresAt, subscriptionStatus = status)
    }

    fun fetchRenewalLink(): String {
        val body = postObject("v1/renewal_link", accountMetadataRequest())
        return SubscriptionJson.string(body, "renewal_url").ifEmpty { SubscriptionJson.string(body, "url") }
    }

    private fun normalizeGatewayProtocol(protocol: String): String {
        val p = protocol.trim().lowercase(java.util.Locale.ROOT)
        return when {
            p.isEmpty() || p == "awg" || p.startsWith("awg") || p.startsWith("amnezia-awg") -> "awg"
            p == "wg" || p == "wireguard" || p.startsWith("amnezia-wireguard") -> "wg"
            else -> p
        }
    }

    @Synchronized
    fun fetchConfig(
        country: String,
        protocol: String,
        captcha: CaptchaSolution? = null,
        isConnectEvent: Boolean = false,
        availableProtocols: List<String> = emptyList(),
    ): ConfigResult {
        val normProto = normalizeGatewayProtocol(protocol)
        val effectiveProtocol = if (availableProtocols.isNotEmpty() && normProto !in availableProtocols) {
            normalizeGatewayProtocol(availableProtocols.first())
        } else {
            normProto
        }
        val current = if (captcha == null) {
            clearPending()
            val keys = keyFactory()
            PendingConfig(keys.privateKey, keys.publicKey, country, effectiveProtocol)
        } else {
            val saved = pending ?: return ConfigFailure(ConfigErrorKind.STALE_CAPTCHA)
            if (saved.captchaId != captcha.captchaId || saved.country != country || saved.protocol != effectiveProtocol) {
                return ConfigFailure(ConfigErrorKind.STALE_CAPTCHA)
            }
            saved
        }
        pending = current
        try {
            val request = baseRequest().apply {
                put("server_country_code", country)
                put("service_protocol", effectiveProtocol)
                put("public_key", current.publicKey)
                if (isConnectEvent) put("is_connect_event", true)
                if (captcha != null) {
                    put("captcha_id", captcha.captchaId)
                    put("captcha_solution", normalizeCaptcha(captcha.answer))
                }
            }
            val (code, rawBody, body) = postResultWithRaw("v1/config", request)
            if (code != 0) {
                clearPending()
                return ConfigFailure(ConfigErrorKind.TRANSPORT)
            }
            val status = SubscriptionJson.int(body, "http_status", 200)
            if (status == 402) {
                val id = SubscriptionJson.string(body, "captcha_id")
                val image = SubscriptionJson.string(body, "captcha_image")
                val validCaptcha = id.length in 1..128 && runCatching { decodeCaptchaImage(image) }.isSuccess
                if (validCaptcha) {
                    current.captchaId = id
                    pending = current
                    return ConfigCaptchaRequired(CaptchaChallenge(id, image, SubscriptionJson.string(body, "hint")))
                }
            }
            if (status >= 400) {
                clearPending()
                return configError(status, body)
            }
            val value = body["config"] ?: body["vpn_key"]
            val raw = when (value) {
                is String -> value
                is Map<*, *> -> SubscriptionJson.stringify(value)
                else -> {
                    clearPending()
                    return ConfigFailure(ConfigErrorKind.PARSE)
                }
            }
            val dns1 = SubscriptionJson.string(body, "dns1")
            val dns2 = SubscriptionJson.string(body, "dns2")
            val expiresAt = expiration(body, "public_key", "public_key_expires_at")
            val privB64 = current.privateKey.decodeToString()
            val result = extractSuccessConfig(value, raw, rawBody, body, privB64, dns1, dns2, expiresAt)
            clearPending()
            return result
        } catch (_: RuntimeException) {
            clearPending()
            return ConfigFailure(ConfigErrorKind.PARSE)
        }
    }

    fun fetchNativeConfig(country: String, protocol: String, publicKey: String = ""): String {
        val generated = publicKey.isEmpty()
        val keys = if (generated) keyFactory() else null
        try {
            val request = baseRequest().apply {
                put("server_country_code", country)
                put("service_protocol", normalizeGatewayProtocol(protocol))
                put("public_key", keys?.publicKey ?: publicKey)
            }
            val body = postObject("v1/native_config", request)
            val raw = SubscriptionJson.string(body, "config", SubscriptionJson.string(body, "native_config"))
            val dns1 = SubscriptionJson.string(body, "dns1")
            val dns2 = SubscriptionJson.string(body, "dns2")
            var out = raw
                .replace("\${PRIMARY_DNS}", dns1)
                .replace("$" + "PRIMARY_DNS", dns1)
                .replace("\${SECONDARY_DNS}", dns2)
                .replace("$" + "SECONDARY_DNS", dns2)
            if (generated) {
                val priv = keys!!.privateKey.decodeToString()
                out = out.replace("\${WIREGUARD_CLIENT_PRIVATE_KEY}", priv)
                    .replace("$" + "WIREGUARD_CLIENT_PRIVATE_KEY", priv)
            }
            return out
        } finally {
            keys?.privateKey?.fill(0)
        }
    }

    fun revokeConfig(country: String): Boolean =
        checkRevokeResponse(postResult("v1/revoke_config", baseRequest().apply { put("server_country_code", country) }))

    fun deactivateExternalDevice(uuid: String, countryCode: String): Boolean {
        require(uuid.isNotBlank()) { "installation_uuid must not be empty" }
        val request = baseRequest().apply {
            put("installation_uuid", uuid)
            if (countryCode.isNotBlank()) put("server_country_code", countryCode)
        }
        return checkRevokeResponse(postResult("v1/revoke_config", request))
    }

    fun revokeNativeConfig(countryCode: String, protocol: String = "awg"): Boolean {
        val request = baseRequest().apply {
            if (countryCode.isNotBlank()) put("server_country_code", countryCode)
            if (protocol.isNotBlank()) put("service_protocol", normalizeGatewayProtocol(protocol))
        }
        return checkRevokeResponse(postResult("v1/revoke_native_config", request))
    }

    fun importPremiumKey(input: String): SubscriptionKeyInfo {
        val trimmed = input.trim()
        require(trimmed.isNotEmpty()) { "Premium key must not be empty" }
        val jsonText = when {
            trimmed.startsWith("vpn://", ignoreCase = true) ->
                decodeVpnUri(trimmed) ?: throw IllegalArgumentException("Failed to decode vpn:// key")
            trimmed.startsWith("{") -> trimmed
            else -> return SubscriptionKeyInfo(
                name = "",
                description = "",
                serviceType = auth.serviceType.ifBlank { DEFAULT_SERVICE_TYPE },
                serviceProtocol = "awg",
                userCountryCode = auth.userCountryCode,
                apiKey = trimmed,
                vpnKey = "",
            )
        }
        val root = SubscriptionJson.parseObject(jsonText)
        val version = SubscriptionJson.int(root, "config_version")
        require(version == 2) { "Unsupported config_version: $version" }
        val authData = SubscriptionJson.objectAt(root, "auth_data")
        val apiKey = SubscriptionJson.string(authData, "api_key")
        require(apiKey.isNotBlank()) { "Missing auth_data.api_key" }
        @Suppress("UNCHECKED_CAST")
        val apiConfig = (root["api_config"] as? Map<String, Any?>) ?: emptyMap()
        return SubscriptionKeyInfo(
            name = SubscriptionJson.string(root, "name"),
            description = SubscriptionJson.string(root, "description"),
            serviceType = SubscriptionJson.string(apiConfig, "service_type").ifBlank { DEFAULT_SERVICE_TYPE },
            serviceProtocol = SubscriptionJson.string(apiConfig, "service_protocol").ifBlank { "awg" },
            userCountryCode = SubscriptionJson.string(apiConfig, "user_country_code"),
            apiKey = apiKey,
            vpnKey = if (trimmed.startsWith("vpn://", ignoreCase = true)) trimmed else "",
        )
    }

    fun exportPremiumV2Key(
        name: String = "",
        description: String = "",
        serviceType: String = auth.serviceType,
        serviceProtocol: String = "awg",
        userCountryCode: String = auth.userCountryCode,
        apiKey: String = auth.apiKey,
    ): String {
        require(apiKey.isNotBlank()) { "api_key must not be empty" }
        return buildPremiumV2VpnKey(name, description, serviceType, serviceProtocol, userCountryCode, apiKey)
            ?: throw IllegalStateException("Failed to build premium v2 vpn key")
    }

    fun renewConfigIfNeeded(country: String, protocol: String, expiresAt: String, now: Long): ConfigResult =
        if (isKeyExpiringSoon(expiresAt, now)) fetchConfig(country, protocol) else ConfigNotNeeded

    fun isKeyExpiringSoon(expiresAt: String, now: Long = nowEpochSec()): Boolean {
        val epoch = parseIsoEpochSec(expiresAt) ?: return false
        return now + 3600L >= epoch
    }

    private fun baseRequest() = linkedMapOf<String, Any?>(
        "os_version" to "android",
        "app_version" to CLI_VERSION,
        "cli_name" to "AmneziaVPN",
        "app_language" to appLanguage.ifBlank { "en" },
        "installation_uuid" to resolvedUuid,
    ).apply {
        if (auth.apiKey.isNotEmpty()) put("auth_data", mapOf("api_key" to auth.apiKey))
        if (auth.userCountryCode.isNotEmpty()) put("user_country_code", auth.userCountryCode)
        if (auth.serviceType.isNotEmpty()) put("service_type", auth.serviceType)
    }

    private fun accountMetadataRequest() = baseRequest().apply {
        put("cli_version", CLI_VERSION)
        put("subscription_status", subscriptionStatus())
    }

    private fun postObject(endpoint: String, request: Map<String, Any?>): Map<String, Any?> =
        postObjectWithRaw(endpoint, request).second

    private fun postObjectWithRaw(endpoint: String, request: Map<String, Any?>): Pair<String, Map<String, Any?>> {
        val (code, rawBody, body) = postResultWithRaw(endpoint, request)
        check(code == 0) { "Gateway transport error $code" }
        val status = SubscriptionJson.int(body, "http_status", 200)
        check(status < 400) { "Gateway HTTP error $status" }
        return rawBody to body
    }

    private fun postResult(endpoint: String, request: Map<String, Any?>): Pair<Int, Map<String, Any?>> {
        val (code, _, body) = postResultWithRaw(endpoint, request)
        return code to body
    }

    private fun postResultWithRaw(endpoint: String, request: Map<String, Any?>): Triple<Int, String, Map<String, Any?>> {
        val options = SubscriptionJson.stringify(mapOf(
            "service_type" to auth.serviceType,
            "user_country_code" to auth.userCountryCode,
        ))
        val raw = post(endpoint, SubscriptionJson.stringify(request), options)
        val result = SubscriptionJson.parseObject(raw)
        val code = SubscriptionJson.int(result, "code")
        if (code != 0) return Triple(code, "", emptyMap())
        val rawBody = SubscriptionJson.string(result, "body")
        return Triple(code, rawBody, SubscriptionJson.parseObject(rawBody))
    }

    @Synchronized
    override fun close() = clearPending()

    private fun configError(status: Int, body: Map<String, Any?>): ConfigFailure {
        val message = listOf("message", "error", "detail", "error_message").firstNotNullOfOrNull { key ->
            SubscriptionJson.string(body, key).ifEmpty { null }
        }.orEmpty()
        val retry = SubscriptionJson.int(body, "retry_after", SubscriptionJson.int(body, "retry_after_sec"))
        return when (status) {
            402 -> ConfigFailure(ConfigErrorKind.SUBSCRIPTION_EXPIRED, message = message)
            429 -> ConfigFailure(ConfigErrorKind.RATE_LIMITED, retry, message)
            422 -> if (SubscriptionJson.boolean(body, "subscription_expired") || message.contains("expired", true) || message == EXPIRED_MESSAGE || SubscriptionJson.string(body, "code").contains("expired", true)) {
                ConfigFailure(ConfigErrorKind.SUBSCRIPTION_EXPIRED, message = message)
            } else ConfigFailure(ConfigErrorKind.VALIDATION, message = message)
            501 -> ConfigFailure(ConfigErrorKind.UPDATE_REQUIRED, message = message)
            else -> ConfigFailure(ConfigErrorKind.VALIDATION, message = message)
        }
    }

    private fun clearPending() {
        pending?.privateKey?.fill(0)
        pending = null
    }

    private fun parseCountriesArray(raw: List<Any?>, filterSupportedProtocols: Boolean): List<SubscriptionCountry> {
        val seen = mutableSetOf<String>()
        val out = mutableListOf<SubscriptionCountry>()
        for (item in raw) {
            val obj = item as? Map<*, *> ?: throw IllegalArgumentException("Country must be an object")
            @Suppress("UNCHECKED_CAST")
            val country = obj as Map<String, Any?>
            val code = SubscriptionJson.string(country, "server_country_code").trim()
            val name = SubscriptionJson.string(country, "server_country_name").ifBlank { code }
            val l10n = SubscriptionJson.string(country, "server_country_code_l10n").trim()
            val rawProtocols = SubscriptionJson.arrayAt(country, "available_protocols").map {
                it as? String ?: throw IllegalArgumentException("Protocol must be a string")
            }.distinct()
            val protocols = if (filterSupportedProtocols) {
                rawProtocols.filter { it.equals("awg", true) || it.equals("wg", true) }
            } else rawProtocols
            if (filterSupportedProtocols) {
                if (code.isBlank() || protocols.isEmpty() || !seen.add(code)) continue
            } else {
                require(code.isNotBlank() && protocols.isNotEmpty() && seen.add(code)) { "Invalid or duplicate country" }
            }
            out += SubscriptionCountry(code, name, protocols, l10n)
        }
        return out
    }

    @Suppress("UNCHECKED_CAST")
    private fun parseIssuedConfigs(raw: Any?): List<IssuedConfigSlot> =
        (raw as? List<*>).orEmpty().mapNotNull { entry ->
            val m = entry as? Map<String, Any?> ?: return@mapNotNull null
            val uuid = SubscriptionJson.string(m, "installation_uuid").trim()
            val cc = SubscriptionJson.string(m, "server_country_code").trim()
            if (uuid.isEmpty() && cc.isEmpty()) null else IssuedConfigSlot(
                installationUuid = uuid,
                osVersion = SubscriptionJson.string(m, "os_version").trim(),
                serverCountryCode = cc,
                sourceType = SubscriptionJson.string(m, "source_type", "gateway_account").trim(),
                lastDownloaded = SubscriptionJson.string(m, "last_downloaded").trim(),
                workerLastUpdated = SubscriptionJson.string(m, "worker_last_updated").trim(),
            )
        }

    @Suppress("UNCHECKED_CAST")
    private fun parseSupportInfo(raw: Any?): SupportInfo {
        val m = raw as? Map<String, Any?> ?: return SupportInfo()
        return SupportInfo(
            telegram = SubscriptionJson.string(m, "telegram").trim(),
            email = SubscriptionJson.string(m, "email").trim(),
            billingEmail = SubscriptionJson.string(m, "billing_email").trim(),
            website = SubscriptionJson.string(m, "website").trim(),
        )
    }

    private fun expiration(root: Map<String, Any?>, nested: String, flat: String): String {
        val obj = root[nested] as? Map<*, *> ?: return SubscriptionJson.string(root, flat)
        @Suppress("UNCHECKED_CAST")
        return SubscriptionJson.string(obj as Map<String, Any?>, "expires_at")
    }

    private fun subscriptionEndDateFrom(root: Map<String, Any?>): String {
        val sub = root["subscription"] as? Map<*, *>
        if (sub != null) {
            @Suppress("UNCHECKED_CAST")
            val end = SubscriptionJson.string(sub as Map<String, Any?>, "end_date")
            if (end.isNotEmpty()) return end
        }
        return SubscriptionJson.string(root, "subscription_end_date", SubscriptionJson.string(root, "end_date"))
    }

    @Suppress("UNCHECKED_CAST")
    private fun servicesArray(root: Map<String, Any?>): List<Any?> {
        if (root["services"] is List<*>) {
            val svcList = SubscriptionJson.arrayAt(root, "services")
            if (svcList.isNotEmpty() && (svcList.first() as? Map<*, *>)?.containsKey("available_countries") == true) {
                val matched = svcList.mapNotNull { it as? Map<*, *> }.firstOrNull {
                    it["service_type"] == auth.serviceType
                } ?: (svcList.first() as Map<*, *>)
                return SubscriptionJson.arrayAt(matched as Map<String, Any?>, "available_countries")
            }
            return svcList
        }
        val api = (root["api_config"] as? Map<*, *>)?.let { it as Map<String, Any?> } ?: root
        return SubscriptionJson.arrayAt(api, "available_countries")
    }

    private fun subscriptionStatus(
        endDate: String = this.subscriptionEndDate,
        expiredByServer: Boolean = this.subscriptionExpiredByServer,
        now: Long = nowEpochSec(),
    ): String {
        if (expiredByServer) return "expired"
        val epoch = parseIsoEpochSec(endDate) ?: return "active"
        return when {
            epoch <= now -> "expired"
            epoch <= now + 7L * 86400L -> "expire_soon"
            else -> "active"
        }
    }

    private fun parseIsoEpochSec(raw: String): Long? {
        val text = raw.trim()
        if (text.isEmpty()) return null
        return runCatching { Instant.parse(text).epochSecond }.getOrNull()
            ?: runCatching { OffsetDateTime.parse(text).toEpochSecond() }.getOrNull()
            ?: runCatching { LocalDateTime.parse(text).toEpochSecond(ZoneOffset.UTC) }.getOrNull()
            ?: runCatching { LocalDate.parse(text).atStartOfDay(ZoneOffset.UTC).toEpochSecond() }.getOrNull()
    }

    private fun normalizeCaptcha(answer: String): String {
        val trimmed = answer.trim()
        if (trimmed.any { it.isLetter() }) return trimmed
        val digits = trimmed.filter { it.isDigit() }.map {
            if (it in '\uFF10'..'\uFF19') '0' + (it.code - 0xFF10) else it
        }.joinToString("")
        return digits.ifEmpty { trimmed }
    }

    private fun extractSuccessConfig(
        value: Any?,
        raw: String,
        rawBody: String,
        body: Map<String, Any?>,
        privB64: String,
        dns1: String,
        dns2: String,
        expiresAt: String,
    ): ConfigResult {
        val hasTopLevelTransport = body.containsKey("send_payload") ||
            body.containsKey("cascade_endpoint") ||
            body.containsKey("cascade_port")
        if (value is String && raw.trimStart().startsWith("[Interface]")) {
            if (hasTopLevelTransport || expiresAt.isBlank()) {
                val extractInput = if (body.containsKey("config")) rawBody else SubscriptionJson.stringify(body + ("config" to raw))
                val extractedRaw = runCatching { extractGatewayConfig(extractInput, privB64, dns1, dns2) }.getOrNull()
                if (extractedRaw != null) {
                    val ext = runCatching { SubscriptionJson.parseObject(extractedRaw) }.getOrNull()
                    if (ext != null && SubscriptionJson.boolean(ext, "ok", false)) {
                        return ConfigSuccess(
                            rawConfig = SubscriptionJson.string(ext, "raw_conf"),
                            publicKeyExpiresAt = expiresAt.ifBlank { SubscriptionJson.string(ext, "expires_at") },
                            uapiConfig = SubscriptionJson.string(ext, "uapi"),
                            dns1 = SubscriptionJson.string(ext, "dns1", dns1),
                            dns2 = SubscriptionJson.string(ext, "dns2", dns2),
                            hostName = SubscriptionJson.string(ext, "host_name"),
                            description = SubscriptionJson.string(ext, "description"),
                            serviceInfoJson = SubscriptionJson.string(ext, "service_info_json"),
                        )
                    }
                }
            }
            val substituted = raw
                .replace("\${WIREGUARD_CLIENT_PRIVATE_KEY}", privB64)
                .replace("$" + "WIREGUARD_CLIENT_PRIVATE_KEY", privB64)
                .replace("\${PRIMARY_DNS}", dns1)
                .replace("$" + "PRIMARY_DNS", dns1)
                .replace("\${SECONDARY_DNS}", dns2)
                .replace("$" + "SECONDARY_DNS", dns2)
            return ConfigSuccess(substituted, expiresAt, dns1 = dns1, dns2 = dns2)
        }
        val extractInput = if (body.containsKey("config")) rawBody else SubscriptionJson.stringify(body + ("config" to raw))
        val extractedRaw = extractGatewayConfig(extractInput, privB64, dns1, dns2) ?: return ConfigFailure(ConfigErrorKind.PARSE)
        val ext = SubscriptionJson.parseObject(extractedRaw)
        if (!SubscriptionJson.boolean(ext, "ok", false)) {
            return ConfigFailure(ConfigErrorKind.PARSE, message = SubscriptionJson.string(ext, "error"))
        }
        return ConfigSuccess(
            rawConfig = SubscriptionJson.string(ext, "raw_conf"),
            publicKeyExpiresAt = expiresAt.ifBlank { SubscriptionJson.string(ext, "expires_at") },
            uapiConfig = SubscriptionJson.string(ext, "uapi"),
            dns1 = SubscriptionJson.string(ext, "dns1", dns1),
            dns2 = SubscriptionJson.string(ext, "dns2", dns2),
            hostName = SubscriptionJson.string(ext, "host_name"),
            description = SubscriptionJson.string(ext, "description"),
            serviceInfoJson = SubscriptionJson.string(ext, "service_info_json"),
        )
    }

    private fun checkRevokeResponse(transport: Pair<Int, Map<String, Any?>>): Boolean {
        if (transport.first != 0) throw IllegalStateException("Gateway transport error")
        val body = transport.second
        if (SubscriptionJson.int(body, "http_status", 200) == 404) return true
        require(SubscriptionJson.boolean(body, "revoked", true)) { "Gateway declined revocation" }
        return true
    }

    companion object {
        private const val CLI_VERSION = "5.1.1.10"
        private const val DEFAULT_SERVICE_TYPE = "amnezia-premium"
        private const val EXPIRED_MESSAGE = "Failed to retrieve subscription information. Is it activated?"
    }
}
