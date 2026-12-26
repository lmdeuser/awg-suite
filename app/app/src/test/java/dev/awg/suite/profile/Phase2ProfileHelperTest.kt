package dev.awg.suite.profile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class Phase2ProfileHelperTest {
    @Test
    fun detectsPhase2SchemesAndBlocksSsrfSubscriptionUrls() {
        assertEquals(Phase2ImportKind.VLESS, Phase2ProfileHelper.detectKind("vless://550e8400-e29b-41d4-a716-446655440000@a.example:443"))
        assertEquals(Phase2ImportKind.SHADOWSOCKS, Phase2ProfileHelper.detectKind("ss://abc@a.example:8388"))
        assertEquals(Phase2ImportKind.TROJAN, Phase2ProfileHelper.detectKind("trojan://pw@a.example:443"))
        assertEquals(Phase2ImportKind.XRAY_JSON, Phase2ProfileHelper.detectKind("{\"outbounds\":[{\"protocol\":\"vless\"}]}"))
        assertEquals(Phase2ImportKind.SUBSCRIPTION_URL, Phase2ProfileHelper.detectKind("https://sub.example.net/feed"))
        assertEquals(Phase2ImportKind.AWG, Phase2ProfileHelper.detectKind("[Interface]\nPrivateKey = x\n"))

        assertTrue(Phase2ProfileHelper.isSafeSubscriptionUrl("https://sub.example.net/v1/sub?k=1"))
        assertTrue(Phase2ProfileHelper.isSafeSubscriptionUrl("https://fdroid.org/sub"))
        assertTrue(Phase2ProfileHelper.isSafeSubscriptionUrl("https://fc.example.com/sub"))
        assertFalse(Phase2ProfileHelper.isSafeSubscriptionUrl("http://sub.example.net/v1/sub"))
        assertFalse(Phase2ProfileHelper.isSafeSubscriptionUrl("https://sub.example.net:0/v1/sub"))
        assertFalse(Phase2ProfileHelper.isSafeSubscriptionUrl("https://u:p@sub.example.net/v1/sub"))
        assertFalse(Phase2ProfileHelper.isSafeSubscriptionUrl("https://127.0.0.1/sub"))
        assertFalse(Phase2ProfileHelper.isSafeSubscriptionUrl("https://0177.0.0.1/sub"))
        assertFalse(Phase2ProfileHelper.isSafeSubscriptionUrl("https://0x7f.0.0.1/sub"))
        assertFalse(Phase2ProfileHelper.isSafeSubscriptionUrl("https://127.1/sub"))
        assertFalse(Phase2ProfileHelper.isSafeSubscriptionUrl("https://localhost./sub"))
        assertFalse(Phase2ProfileHelper.isSafeSubscriptionUrl("https://foo.localhost/sub"))
        assertFalse(Phase2ProfileHelper.isSafeSubscriptionUrl("https://192.168.0.1/sub"))
        assertFalse(Phase2ProfileHelper.isSafeSubscriptionUrl("https://169.254.169.254/latest"))
        assertFalse(Phase2ProfileHelper.isSafeSubscriptionUrl("https://[::1]/sub"))
        assertFalse(Phase2ProfileHelper.isSafeSubscriptionUrl("https://[::ffff:127.0.0.1]/sub"))
        assertFalse(Phase2ProfileHelper.isSafeSubscriptionUrl("https://[::127.0.0.1]/sub"))

        val parsed = Phase2ProfileHelper.parseProfileNative("vless://...") {
            "{\"ok\":true,\"protocol\":\"vless\",\"label\":\"NL\",\"host\":\"edge.example.net\",\"port\":443,\"security\":\"reality\"}"
        }
        assertTrue(parsed.ok)
        assertEquals("vless", parsed.protocol)
        assertEquals(443, parsed.port)
        assertEquals("reality", parsed.security)
    }
}
