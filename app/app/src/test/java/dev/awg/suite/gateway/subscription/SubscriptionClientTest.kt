package dev.awg.suite.gateway.subscription

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.Closeable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

class SubscriptionClientTest {
    private fun envelope(body: String, code: Int = 0): String =
        "{\"code\":$code,\"body\":${body.jsonString()}}"

    private fun String.jsonString(): String = buildString {
        append('"')
        this@jsonString.forEach { ch ->
            when (ch) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> append(ch)
            }
        }
        append('"')
    }

    private fun client(
        body: String,
        privateKey: ByteArray? = null,
        onPost: (String, String) -> Unit = { _, _ -> },
    ): SubscriptionClient {
        return SubscriptionClient(
            post = { endpoint, payload, _ ->
                onPost(endpoint, payload)
                envelope(body)
            },
            keyFactory = { X25519KeyPair(privateKey ?: "priv".encodeToByteArray(), "pub") },
            nowEpochSec = { 1_700_000_000L },
        )
    }

    @Test
    fun servicesAndQuotaUseReferenceShapes() {
        val countries = List(50) { index ->
            "{\"server_country_code\":\"c$index\",\"server_country_name\":\"Country $index\",\"available_protocols\":[\"awg\"]}"
        }.joinToString(",")
        val servicesBody = "{\"api_config\":{\"available_countries\":[$countries]}}"
        val accountBody = "{\"active_device_count\":7,\"max_device_count\":7," +
            "\"public_key\":{\"expires_at\":\"2023-11-14T22:13:20Z\"}}"
        val calls = mutableListOf<String>()
        val services = client(servicesBody) { endpoint, _ -> calls += endpoint }.fetchServices()
        assertEquals(50, services.size)
        assertEquals("c0", services.first().code)
        assertEquals(listOf("awg"), services.first().protocols)
        val account = client(accountBody) { endpoint, _ -> calls += endpoint }.fetchAccountInfo()
        assertEquals(7, account.activeDevices)
        assertEquals(7, account.maxDevices)
        assertEquals("2023-11-14T22:13:20Z", account.publicKeyExpiresAt)
        assertEquals(listOf("v1/services", "v1/account_info"), calls)
        val eight = client(accountBody.replace("\"max_device_count\":7", "\"max_device_count\":8")).fetchAccountInfo()
        assertEquals(8, eight.maxDevices)
        val fiveCountries = List(5) { index ->
            "{\"server_country_code\":\"s$index\",\"server_country_name\":\"Small $index\",\"available_protocols\":[\"wg\"]}"
        }.joinToString(",")
        assertEquals(5, client("{\"api_config\":{\"available_countries\":[$fiveCountries]}}").fetchServices().size)
    }

    @Test
    fun configSubstitutesLocalKeyAndDnsWithoutPersistingSecrets() {
        val config = "[Interface]\nPrivateKey = \${WIREGUARD_CLIENT_PRIVATE_KEY}\n" +
            "DNS = \${PRIMARY_DNS}, \${SECONDARY_DNS}\n"
        val body = "{\"dns1\":\"1.1.1.1\",\"dns2\":\"9.9.9.9\",\"config\":${config.jsonString()}," +
            "\"public_key\":{\"expires_at\":\"2023-11-14T22:13:20Z\"}}"
        var posted = ""
        val privateKey = "priv".encodeToByteArray()
        val result = client(body, privateKey) { _, payload -> posted = payload }.fetchConfig("de", "awg") as ConfigSuccess
        assertTrue(privateKey.all { it == 0.toByte() })
        assertTrue(posted.contains("\"public_key\":\"pub\""))
        assertTrue(result.rawConfig.contains("PrivateKey = priv"))
        assertTrue(result.rawConfig.contains("DNS = 1.1.1.1, 9.9.9.9"))
        assertFalse(result.rawConfig.contains("WIREGUARD_CLIENT_PRIVATE_KEY"))
        assertFalse(result.rawConfig.contains("PRIMARY_DNS"))
        assertEquals("2023-11-14T22:13:20Z", result.publicKeyExpiresAt)
    }

    @Test
    fun captchaContinuesSameRegistrationAndRejectsStaleChallenge() {
        val challenge = "{\"http_status\":402,\"captcha_id\":\"cap-1\",\"captcha_image\":\"<svg/>\"}"
        val config = "[Interface]\nPrivateKey = \${WIREGUARD_CLIENT_PRIVATE_KEY}\n"
        val success = "{\"config\":${config.jsonString()}}"
        var calls = 0
        val publicKeys = mutableListOf<String>()
        val privateKey = "priv".encodeToByteArray()
        val client = SubscriptionClient(
            post = { _, payload, _ ->
                calls++
                publicKeys += Regex("\\\"public_key\\\":\\\"([^\\\"]+)\\\"").find(payload)?.groupValues?.get(1).orEmpty()
                envelope(if (calls == 1) challenge else success)
            },
            keyFactory = { X25519KeyPair(privateKey, "pub") },
        )
        val pending = client.fetchConfig("de", "awg")
        assertEquals("cap-1", (pending as ConfigCaptchaRequired).challenge.id)
        assertTrue(privateKey.any { it != 0.toByte() })
        assertTrue(client.fetchConfig("de", "awg", CaptchaSolution("wrong", "1234")) is ConfigFailure)
        val done = client.fetchConfig("de", "awg", CaptchaSolution("cap-1", "1234")) as ConfigSuccess
        assertTrue(privateKey.all { it == 0.toByte() })
        assertTrue(done.rawConfig.contains("PrivateKey = priv"))
        assertEquals(listOf("pub", "pub"), publicKeys)
    }

    @Test
    fun mapsRateLimitExpiryUpdateAndRevocation() {
        val rate = client("{\"http_status\":429,\"retry_after\":30}").fetchConfig("de", "awg") as ConfigFailure
        assertEquals(ConfigErrorKind.RATE_LIMITED, rate.kind)
        assertEquals(30, rate.retryAfterSec)
        val expired = client("{\"http_status\":422,\"message\":\"subscription expired\"}").fetchConfig("de", "awg") as ConfigFailure
        assertEquals(ConfigErrorKind.SUBSCRIPTION_EXPIRED, expired.kind)
        val expiredFlag = client("{\"http_status\":422,\"subscription_expired\":true,\"error\":\"subscription expired\"}").fetchConfig("de", "awg") as ConfigFailure
        assertEquals(ConfigErrorKind.SUBSCRIPTION_EXPIRED, expiredFlag.kind)
        assertEquals("subscription expired", expiredFlag.message)
        val update = client("{\"http_status\":501,\"detail\":\"client version update is required\"}").fetchConfig("de", "awg") as ConfigFailure
        assertEquals(ConfigErrorKind.UPDATE_REQUIRED, update.kind)
        assertEquals("client version update is required", update.message)
        assertTrue(client("{\"http_status\":404,\"message\":\"No active configuration found for key\"}").revokeConfig("de"))
        assertTrue(runCatching { client("{\"revoked\":false}").revokeConfig("de") }.isFailure)
    }

    @Test
    fun terminalConfigParseFailuresWipePrivateKey() {
        listOf("{}", "{\"config\":42}").forEach { body ->
            val privateKey = "priv".encodeToByteArray()
            val result = client(body, privateKey).fetchConfig("de", "awg")
            assertEquals(ConfigErrorKind.PARSE, (result as ConfigFailure).kind)
            assertTrue(privateKey.all { it == 0.toByte() })
        }
    }

    @Test
    fun invalidCaptchaChallengeWipesPrivateKey() {
        listOf("not base64!", "<svg onload=\"alert(1)\"/>", "A".repeat(CAPTCHA_MAX_IMAGE_CHARS + 1)).forEach { image ->
            val privateKey = "priv".encodeToByteArray()
            val body = "{\"http_status\":402,\"captcha_id\":\"cap-1\",\"captcha_image\":${image.jsonString()}}"
            val result = client(body, privateKey).fetchConfig("de", "awg")
            assertTrue(result is ConfigFailure)
            assertTrue(privateKey.all { it == 0.toByte() })
        }
    }

    @Test
    fun transportErrorWithoutBodyReturnsTransportAndWipesPrivateKey() {
        val privateKey = "priv".encodeToByteArray()
        val client = SubscriptionClient(
            post = { _, _, _ -> "{\"code\":6}" },
            keyFactory = { X25519KeyPair(privateKey, "pub") },
        )
        val result = client.fetchConfig("de", "awg")
        assertEquals(ConfigErrorKind.TRANSPORT, (result as ConfigFailure).kind)
        assertTrue(privateKey.all { it == 0.toByte() })
    }

    @Test
    fun closeWipesLiveCaptchaChallenge() {
        val privateKey = "priv".encodeToByteArray()
        val client = SubscriptionClient(
            post = { _, _, _ -> envelope("{\"http_status\":402,\"captcha_id\":\"cap-1\",\"captcha_image\":\"<svg/>\"}") },
            keyFactory = { X25519KeyPair(privateKey, "pub") },
        )
        assertTrue(client.fetchConfig("de", "awg") is ConfigCaptchaRequired)
        client.close()
        assertTrue(privateKey.all { it == 0.toByte() })
        val stale = client.fetchConfig("de", "awg", CaptchaSolution("cap-1", "1234"))
        assertEquals(ConfigErrorKind.STALE_CAPTCHA, (stale as ConfigFailure).kind)
    }

    @Test
    fun runtimeCloseCancelsRequestAndWipesPrivateKey() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val privateKey = "priv".encodeToByteArray()
        val outcome = AtomicReference<ConfigResult>()
        val client = SubscriptionClient(
            post = { _, _, _ ->
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS)) { "request was not cancelled" }
                "{\"code\":1}"
            },
            keyFactory = { X25519KeyPair(privateKey, "pub") },
        )
        val runtime = SubscriptionRuntime(client, Closeable { release.countDown() })
        val worker = thread { outcome.set(client.fetchConfig("de", "awg")) }
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        runtime.close()
        worker.join(5000)
        assertFalse(worker.isAlive)
        assertEquals(ConfigErrorKind.TRANSPORT, (outcome.get() as ConfigFailure).kind)
        assertTrue(privateKey.all { it == 0.toByte() })
    }

    @Test
    fun nativeConfigAndRenewalFollowKeyLifecycle() {
        val raw = "[Interface]\nPrivateKey = \${WIREGUARD_CLIENT_PRIVATE_KEY}\nDNS = \$PRIMARY_DNS, \$SECONDARY_DNS\n"
        var sentProto = ""
        val nativeClient = SubscriptionClient(
            post = { ep, payload, _ ->
                sentProto = SubscriptionJson.string(SubscriptionJson.parseObject(payload), "service_protocol")
                val key = if (ep == "v1/config") "config" else "native_config"
                envelope("{\"format\":\"conf\",\"dns1\":\"1.1.1.1\",\"dns2\":\"1.0.0.1\",\"$key\":${raw.jsonString()}}")
            },
            keyFactory = { X25519KeyPair("priv".encodeToByteArray(), "pub") },
        )
        val native = nativeClient.fetchNativeConfig("de", "AWG 3.1")
        assertEquals("awg", sentProto)
        assertTrue(native.contains("PrivateKey = priv"))
        assertTrue(native.contains("DNS = 1.1.1.1, 1.0.0.1"))
        val bareSuccess = nativeClient.fetchConfig("de", "AWG 3.1") as ConfigSuccess
        assertTrue(bareSuccess.rawConfig.contains("DNS = 1.1.1.1, 1.0.0.1"))
        val now = 1_700_000_000L
        val boundary = SubscriptionClient(nowEpochSec = { now })
        assertTrue(boundary.isKeyExpiringSoon("2023-11-14T22:13:20Z", now - 3600))
        assertFalse(boundary.isKeyExpiringSoon("2023-11-14T22:13:20Z", now - 3601))
        assertFalse(boundary.isKeyExpiringSoon("invalid", now))
        val notNeeded = client("{}").renewConfigIfNeeded("de", "awg", "2023-11-14T22:13:20Z", now - 3601)
        assertEquals(ConfigNotNeeded, notNeeded)
        val renewed = client("{\"config\":${raw.jsonString()}}").renewConfigIfNeeded("de", "awg", "2023-11-14T22:13:20Z", now - 3600)
        assertTrue(renewed is ConfigSuccess)
        assertTrue(runCatching { client("{\"http_status\":400,\"x\":1,\"x\":2}").fetchAccountInfo() }.isFailure)
    }

    @Test
    fun parsesFloatingPointAndScientificNumbersAndRejectsMalformed() {
        val payload = "{\"price\":9.99,\"expires_ts\":1.7e9,\"active_device_count\":1,\"max_device_count\":7}"
        val parsed = SubscriptionJson.parseObject(payload)
        assertEquals(9.99, SubscriptionJson.double(parsed, "price"), 1e-9)
        assertEquals(1.7e9, SubscriptionJson.double(parsed, "expires_ts"), 1.0)
        assertEquals(1, SubscriptionJson.int(parsed, "active_device_count"))
        assertEquals(7, SubscriptionJson.intOrNull(parsed, "max_device_count"))
        assertEquals(null, SubscriptionJson.intOrNull(parsed, "missing"))
        val account = client(payload).fetchAccountInfo()
        assertEquals(1, account.activeDevices)
        assertEquals(7, account.maxDevices)
        val sciInt = SubscriptionJson.parseObject("{\"n\":1e2,\"neg\":-0.5e+1}")
        assertEquals(100, SubscriptionJson.int(sciInt, "n"))
        assertEquals(-5.0, (sciInt["neg"] as Number).toDouble(), 1e-9)
        listOf("{\"n\":01}", "{\"n\":1e}", "{\"n\":1e+}", "{\"n\":2.}", "{\"n\":-01}", "{\"n\":1e400}").forEach { bad ->
            assertTrue("Expected failure for $bad", runCatching { SubscriptionJson.parseObject(bad) }.isFailure)
        }
    }

    @Test
    fun sends51110MetadataParsesServicesAndFlexibleIsoDates() {
        val posted = mutableListOf<Triple<String, Map<String, Any?>, Map<String, Any?>>>()
        val servicesJson = "{\"services\":[{\"server_country_code\":\"DE\",\"server_country_name\":\"Germany\",\"available_protocols\":[\"awg\",\"wg\"]}]}"
        val accountJson = "{\"active_device_count\":2,\"max_device_count\":10,\"public_key\":{\"expires_at\":\"2030-01-01\"},\"subscription\":{\"end_date\":\"2030-01-01T12:00:00+02:00\"},\"is_in_app_purchase\":true}"
        val infoJson = "{\"subscription_status\":\"active\",\"expires_at\":\"2030-01-01T12:00:00.123Z\"}"
        val renewalJson = "{\"renewal_url\":\"https://pay.example/renew\"}"
        val configJson = "{\"config\":\"[Interface]\\nPrivateKey = \${WIREGUARD_CLIENT_PRIVATE_KEY}\"}"
        fun makeClient(endDate: String = "2035-01-01", expiredByServer: Boolean = false, cc: String = "US") = SubscriptionClient(
            post = { ep, payload, opts ->
                posted += Triple(ep, SubscriptionJson.parseObject(payload), SubscriptionJson.parseObject(opts))
                val body = when (ep) {
                    "v1/services" -> servicesJson
                    "v1/account_info" -> accountJson
                    "v1/get_info" -> infoJson
                    "v1/renewal_link" -> renewalJson
                    else -> configJson
                }
                envelope(body)
            },
            keyFactory = { X25519KeyPair("priv".encodeToByteArray(), "pub") },
            nowEpochSec = { 1_893_000_000L },
            auth = SubscriptionAuth(apiKey = "k-1", userCountryCode = cc, serviceType = "amnezia-premium"),
            installationUuid = "uuid-51110",
            appLanguage = "de",
            subscriptionEndDate = endDate,
            subscriptionExpiredByServer = expiredByServer,
        )
        val c = makeClient()
        assertEquals(listOf("DE"), c.fetchServices().map { it.code })
        val acc = c.fetchAccountInfo()
        assertEquals(10, acc.maxDevices)
        assertTrue(acc.isInAppPurchase)
        assertEquals("2030-01-01T12:00:00+02:00", acc.subscriptionEndDate)
        val info = c.fetchInfo()
        assertEquals("active", info.subscriptionStatus)
        assertEquals("2030-01-01T12:00:00.123Z", info.expiresAt)
        assertEquals("https://pay.example/renew", c.fetchRenewalLink())
        assertTrue(c.fetchConfig("DE", "awg") is ConfigSuccess)
        assertEquals(listOf("v1/services", "v1/account_info", "v1/get_info", "v1/renewal_link", "v1/config"), posted.map { it.first })
        posted.forEach { (ep, payload, opts) ->
            assertEquals("android", payload["os_version"])
            assertEquals("5.1.1.10", payload["app_version"])
            assertEquals("AmneziaVPN", payload["cli_name"])
            assertEquals("de", payload["app_language"])
            assertEquals("uuid-51110", payload["installation_uuid"])
            assertEquals("amnezia-premium", payload["service_type"])
            assertEquals("US", payload["user_country_code"])
            assertFalse("distribution must be omitted on $ep", payload.containsKey("distribution"))
            assertEquals("amnezia-premium", opts["service_type"])
            assertEquals("US", opts["user_country_code"])
            if (ep in setOf("v1/account_info", "v1/get_info", "v1/renewal_link")) {
                assertEquals("5.1.1.10", payload["cli_version"])
                assertEquals("active", payload["subscription_status"])
            }
        }
        makeClient(endDate = "2030-01-01T12:00:00+02:00", cc = "").fetchAccountInfo()
        assertEquals("expire_soon", posted.last().second["subscription_status"])
        assertFalse(posted.last().second.containsKey("user_country_code"))
        makeClient(endDate = "2029-12-25", expiredByServer = false).fetchRenewalLink()
        assertEquals("expired", posted.last().second["subscription_status"])
        makeClient(endDate = "2035-01-01T00:00:00.123Z", expiredByServer = true).fetchInfo()
        assertEquals("expired", posted.last().second["subscription_status"])
        assertTrue(c.isKeyExpiringSoon("2030-01-01", 1_893_452_400L))
        assertTrue(c.isKeyExpiringSoon("2030-01-01T12:00:00+02:00", 1_893_488_400L))
        assertFalse(c.isKeyExpiringSoon("2030-01-01T12:00:00.123Z", 1_893_495_599L))
    }

    @Test
    fun connectEventFallbackAndNativeExtractWipePrivateKey() {
        val postedPayloads = mutableListOf<Map<String, Any?>>()
        val privateKey = "priv-secret-bytes".encodeToByteArray()
        var capturedResp = ""
        val extractedJson = "{\"ok\":true,\"raw_conf\":\"[Interface]\\nPrivateKey = priv-secret-bytes\",\"uapi\":\"private_key=00\",\"dns1\":\"1.1.1.1\",\"dns2\":\"8.8.8.8\",\"host_name\":\"vpn.example\",\"description\":\"Germany\",\"service_info_json\":\"{\\\"tier\\\":\\\"pro\\\"}\"}"
        val client = SubscriptionClient(
            post = { _, payload, _ ->
                postedPayloads += SubscriptionJson.parseObject(payload)
                envelope("{\"dns1\":\"1.1.1.1\",\"dns2\":\"8.8.8.8\",\"config\":\"vpn://encoded\",\"public_key\":{\"expires_at\":\"2030-01-01\"}}")
            },
            keyFactory = { X25519KeyPair(privateKey, "pub") },
            extractGatewayConfig = { resp, priv, d1, d2 ->
                capturedResp = resp
                assertEquals("priv-secret-bytes", priv)
                assertEquals("1.1.1.1", d1)
                assertEquals("8.8.8.8", d2)
                extractedJson
            },
        )
        val res = client.fetchConfig("DE", "awg", isConnectEvent = true, availableProtocols = listOf("wg")) as ConfigSuccess
        assertTrue(privateKey.all { it == 0.toByte() })
        assertEquals("wg", postedPayloads.single()["service_protocol"])
        assertEquals(true, postedPayloads.single()["is_connect_event"])
        assertTrue(capturedResp.contains("vpn://encoded"))
        assertEquals("[Interface]\nPrivateKey = priv-secret-bytes", res.rawConfig)
        assertEquals("private_key=00", res.uapiConfig)
        assertEquals("1.1.1.1", res.dns1)
        assertEquals("8.8.8.8", res.dns2)
        assertEquals("vpn.example", res.hostName)
        assertEquals("Germany", res.description)
        assertEquals("{\"tier\":\"pro\"}", res.serviceInfoJson)
    }

    @Test
    fun plainInterfaceConfigWithTopLevelSendPayloadUsesNativeExtractor() {
        var called = false
        val client = SubscriptionClient(
            post = { _, _, _ ->
                envelope(
                    "{\"config\":\"[Interface]\\nPrivateKey = \${WIREGUARD_CLIENT_PRIVATE_KEY}\\n\"," +
                        "\"send_payload\":[{\"endpoint\":\"1.2.3.4:443\",\"protocol\":\"udp\",\"timeout_ms\":500,\"payload\":\"<b 0xdeadbeef>\"}]," +
                        "\"public_key\":{\"expires_at\":\"2031-05-01T00:00:00Z\"}}",
                )
            },
            keyFactory = { X25519KeyPair("k".encodeToByteArray(), "p") },
            extractGatewayConfig = { resp, _, _, _ ->
                called = true
                assertTrue(resp.contains("send_payload"))
                "{\"ok\":true,\"raw_conf\":\"[Interface]\\n# SendPayload = []\",\"uapi\":\"private_key=01\",\"expires_at\":\"2031-05-01T00:00:00Z\"}"
            },
        )
        val res = client.fetchConfig("DE", "awg") as ConfigSuccess
        assertTrue(called)
        assertEquals("2031-05-01T00:00:00Z", res.publicKeyExpiresAt)
        assertEquals("private_key=01", res.uapiConfig)
        assertTrue(res.rawConfig.contains("# SendPayload"))
    }

    @Test
    fun importsAndExportsV2KeysAndRevokesExternalAndNative() {
        val calls = mutableListOf<Pair<String, Map<String, Any?>>>()
        val decodedV2 = "{\"name\":\"Premium\",\"description\":\"My sub\",\"config_version\":2,\"api_config\":{\"service_type\":\"amnezia-premium\",\"service_protocol\":\"wg\",\"user_country_code\":\"DE\"},\"auth_data\":{\"api_key\":\"api-v2-123\"}}"
        val client = SubscriptionClient(
            post = { ep, payload, _ ->
                calls += ep to SubscriptionJson.parseObject(payload)
                envelope("{\"revoked\":true}")
            },
            auth = SubscriptionAuth(apiKey = "api-v2-123", userCountryCode = "DE", serviceType = "amnezia-premium"),
            decodeVpnUri = { uri -> if (uri == "vpn://v2sample") decodedV2 else null },
            buildPremiumV2VpnKey = { n, d, st, sp, cc, ak -> "vpn://built:$n:$d:$st:$sp:$cc:$ak" },
        )
        val v2 = client.importPremiumKey("vpn://v2sample")
        assertEquals("Premium", v2.name)
        assertEquals("My sub", v2.description)
        assertEquals("amnezia-premium", v2.serviceType)
        assertEquals("wg", v2.serviceProtocol)
        assertEquals("DE", v2.userCountryCode)
        assertEquals("api-v2-123", v2.apiKey)
        assertEquals("vpn://v2sample", v2.vpnKey)
        val raw = client.importPremiumKey("raw-api-key-999")
        assertEquals("raw-api-key-999", raw.apiKey)
        assertEquals("", raw.vpnKey)
        assertEquals("vpn://built:N:D:amnezia-premium:awg:DE:api-v2-123", client.exportPremiumV2Key("N", "D"))
        assertTrue(client.deactivateExternalDevice("ext-uuid-1", "DE"))
        assertEquals("v1/revoke_config", calls[0].first)
        assertEquals("ext-uuid-1", calls[0].second["installation_uuid"])
        assertEquals("DE", calls[0].second["server_country_code"])
        assertTrue(client.revokeNativeConfig("DE", "wg"))
        assertEquals("v1/revoke_native_config", calls[1].first)
        assertEquals("DE", calls[1].second["server_country_code"])
        assertEquals("wg", calls[1].second["service_protocol"])
    }

    @Test
    fun accountInfoParsesCountriesIssuedConfigsSupportAndFiltersProtocols() {
        val body = """
            {
              "active_device_count": 2,
              "max_device_count": 7,
              "subscription_end_date": "2028-05-01T00:00:00Z",
              "subscription_description": "Yearly Premium",
              "is_renewal_available": true,
              "is_in_app_purchase": false,
              "public_key": {"expires_at": "2027-06-01T00:00:00Z"},
              "available_countries": [
                {"server_country_code":"NL-ALLOWLIST","server_country_name":"Netherlands","server_country_code_l10n":"NL","available_protocols":["awg","xray"]},
                {"server_country_code":"XRAY-ONLY","server_country_name":"Skip","available_protocols":["xray"]}
              ],
              "issued_configs": [
                {"installation_uuid":"u-1","os_version":"android","server_country_code":"NL-ALLOWLIST","source_type":"gateway_account","last_downloaded":"2026-12-01T00:00:00Z","worker_last_updated":"2026-12-02T00:00:00Z"},
                {"installation_uuid":"u-2","os_version":"router","server_country_code":"DE","source_type":"country_config","last_downloaded":"2026-11-01T00:00:00Z","worker_last_updated":"2026-12-01T00:00:00Z"}
              ],
              "support_info": {"telegram":"https://t.me/amnezia","email":"support@amnezia.org","billing_email":"billing@amnezia.org","website":"https://amnezia.org"}
            }
        """.trimIndent()
        val info = client(body).fetchAccountInfo()
        assertEquals("Yearly Premium", info.subscriptionDescription)
        assertTrue(info.isRenewalAvailable)
        assertFalse(info.isInAppPurchase)
        assertEquals(1, info.availableCountries.size)
        assertEquals("NL-ALLOWLIST", info.availableCountries[0].code)
        assertEquals("NL", info.availableCountries[0].codeL10n)
        assertEquals(listOf("awg"), info.availableCountries[0].protocols)
        assertEquals(2, info.issuedConfigs.size)
        assertEquals("country_config", info.issuedConfigs[1].sourceType)
        assertEquals("support@amnezia.org", info.supportInfo.email)
        assertEquals("billing@amnezia.org", info.supportInfo.billingEmail)
        assertTrue(info.hasCountriesField)
    }

    @Test
    fun accountInfoWithOnlyUnsupportedCountriesDoesNotFallbackToServices() {
        val calls = mutableListOf<String>()
        val acctBody = """{"active_device_count":0,"max_device_count":7,"available_countries":[{"server_country_code":"XX","server_country_name":"X","available_protocols":["xray"]}]}"""
        val c = SubscriptionClient(
            post = { ep, _, _ ->
                calls += ep
                envelope(if (ep == "v1/account_info") acctBody else """{"available_countries":[{"server_country_code":"NL","server_country_name":"Netherlands","available_protocols":["awg"]}]}""")
            },
            keyFactory = { X25519KeyPair("priv".encodeToByteArray(), "pub") },
        )
        val memKv = object : UiKeyValuePort {
            private val map = mutableMapOf<String, String>()
            override fun getString(key: String): String? = map[key]
            override fun putString(key: String, value: String?) { if (value == null) map.remove(key) else map[key] = value }
        }
        val (services, info) = SubscriptionSwitchController(c, SubscriptionUiStore(memKv)).refresh()
        assertTrue(info.hasCountriesField)
        assertTrue(services.isEmpty())
        assertEquals(listOf("v1/account_info"), calls)
    }
}
