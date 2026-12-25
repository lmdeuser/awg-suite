package dev.awg.suite.gateway

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class GatewayConfigTest {
    private val pem = "-----BEGIN PUBLIC KEY-----\nAQIDBA==\n-----END PUBLIC KEY-----"

    private fun json(
        endpoint: String = "https://api.example.com",
        sandbox: String = "\"sandbox\":false",
        extra: String = "",
    ): String = """{
        "gateway_endpoint":"$endpoint",
        "public_key_pem":"-----BEGIN PUBLIC KEY-----\nAQIDBA==\n-----END PUBLIC KEY-----",
        "s3_primary_endpoints":["https://s3-primary.example.com"],
        "s3_fallback_endpoints":["https://s3-fallback.example.com"],
        $sandbox$extra
    }"""

    @Test
    fun parsesReferenceShapeAndDefaults() {
        val config = GatewayConfig.parse(json())
        assertEquals("https://api.example.com", config.gatewayEndpoint)
        assertEquals(pem, config.publicKeyPem)
        assertEquals(listOf("https://s3-primary.example.com"), config.s3PrimaryEndpoints)
        assertEquals(listOf("https://s3-fallback.example.com"), config.s3FallbackEndpoints)
        assertFalse(config.sandbox)
        assertEquals(12000, config.requestTimeoutMs)
        assertEquals(12000, config.proxyRequestTimeoutMs)
        assertEquals(3000, config.proxyStorageTimeoutMs)
        assertEquals(1000, config.proxyHealthTimeoutMs)
    }

    @Test
    fun acceptsTimeoutsAndSandboxOnlyForLoopbackHttp() {
        val config = GatewayConfig.parse(json(
            endpoint = "http://127.0.0.1:8080",
            sandbox = "\"is_dev_environment\":true",
            extra = ",\"request_timeout_msecs\":5000,\"proxy_request_timeout_msecs\":6000," +
                "\"proxy_storage_timeout_msecs\":2000,\"proxy_health_timeout_msecs\":500",
        ))
        assertTrue(config.sandbox)
        assertEquals(5000, config.requestTimeoutMs)
        assertEquals(6000, config.proxyRequestTimeoutMs)
        assertEquals(2000, config.proxyStorageTimeoutMs)
        assertEquals(500, config.proxyHealthTimeoutMs)
    }

    @Test
    fun serializesStrictLibagwConfig() {
        val config = GatewayConfig.parse(json(
            endpoint = "http://127.0.0.1:8080",
            sandbox = "\"is_dev_environment\":true",
            extra = ",\"request_timeout_msecs\":5000,\"proxy_request_timeout_msecs\":6000," +
                "\"proxy_storage_timeout_msecs\":2000,\"proxy_health_timeout_msecs\":500",
        ))
        assertEquals(
            "{\"gateway_endpoint\":\"http://127.0.0.1:8080\"," +
                "\"public_key_pem\":\"-----BEGIN PUBLIC KEY-----\\nAQIDBA==\\n-----END PUBLIC KEY-----\"," +
                "\"s3_primary_endpoints\":[\"https://s3-primary.example.com\"]," +
                "\"s3_fallback_endpoints\":[\"https://s3-fallback.example.com\"]," +
                "\"is_dev_environment\":true,\"request_timeout_msecs\":5000," +
                "\"proxy_request_timeout_msecs\":6000,\"proxy_storage_timeout_msecs\":2000," +
                "\"proxy_health_timeout_msecs\":500}",
            config.toAbiJson(),
        )
    }

    @Test
    fun acceptsOfficialHttpProductionGateway() {
        val config = GatewayConfig.parse(json(endpoint = "http://gw.amnezia.org:80/"))
        assertEquals("http://gw.amnezia.org:80/", config.gatewayEndpoint)
        assertFalse(config.sandbox)
        assertTrue(GatewayConfig.isBootstrapJson(json(endpoint = "http://gw.amnezia.org:80/")))
        assertTrue(GatewayConfig.isBootstrapJson("\uFEFF" + json(endpoint = "http://gw.amnezia.org:80/")))
        assertEquals("http://gw.amnezia.org:80/", GatewayConfig.parse("\uFEFF" + json(endpoint = "http://gw.amnezia.org:80/")).gatewayEndpoint)
        assertFalse(GatewayConfig.isBootstrapJson("vpn://AAAA"))
        assertFalse(GatewayConfig.isBootstrapJson("[Interface]\nPrivateKey = x\n"))
        assertFalse(GatewayConfig.isBootstrapJson("{\"api_key\":\"k\",\"protocol\":\"awg\"}"))
        assertFalse(GatewayConfig.isBootstrapJson("{\"containers\":[{}]}"))
        assertFalse(GatewayConfig.isBootstrapJson("{not-json"))
    }

    @Test
    fun rejectsMalformedUnsafeOrAmbiguousInput() {
        val invalid = listOf(
            "{}",
            json(extra = ",\"unknown\":true"),
            json(extra = ",\"gateway_endpoint\":\"https://other.example.com\""),
            json(endpoint = "ftp://api.example.com"),
            json(endpoint = "http://"),
            json(endpoint = "https://user:pass@api.example.com"),
            json(endpoint = "https://exa%mple.com"),
            json(endpoint = "https://api.example.com/#fragment"),
            json().let { it.substringBefore("https") + "\\u+068ttps" + it.substringAfter("https") },
            json().let { it.substringBefore("https") + "\\u-068ttps" + it.substringAfter("https") },
            json(sandbox = "\"sandbox\":\"false\""),
            json(extra = ",\"request_timeout_msecs\":0"),
            json(extra = ",\"proxy_health_timeout_msecs\":-1"),
            json().replace("AQIDBA==", "not base64!"),
            json().replace("\"https://s3-primary.example.com\"", "42"),
            json().dropLast(2),
            json() + "true",
        )
        invalid.forEach { candidate ->
            val failure = runCatching { GatewayConfig.parse(candidate) }.exceptionOrNull()
            assertTrue("Expected IllegalArgumentException: $candidate", failure is IllegalArgumentException)
        }
    }
}
