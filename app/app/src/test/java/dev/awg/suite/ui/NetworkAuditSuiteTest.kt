package dev.awg.suite.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkAuditSuiteTest {
    @Test
    fun parsesCloudflareTraceAndIpGeoAndEdns() {
        val trace = NetworkAuditSuite.parseCdnTrace(
            "fl=12f34\nh=claude.ai\nip=198.51.100.42\nhttp=http/2\nloc=DE\ntls=TLSv1.3\nwarp=off\ncolo=FRA\n",
        )
        assertEquals("198.51.100.42", trace.ip)
        assertEquals("DE", trace.loc)
        assertEquals("FRA", trace.colo)
        assertEquals("TLSv1.3", trace.tls)
        assertEquals("http/2", trace.http)
        assertEquals("off", trace.warp)

        val edns = NetworkAuditSuite.parseEdnsJson(
            """{"dns":{"geo":"Germany - Deutsche Telekom AG","ip":"198.51.100.99"},"edns":{"geo":"Germany","ip":"198.51.100.0"}}""",
        )
        assertEquals("198.51.100.99", edns.ip)
        assertEquals("Germany - Deutsche Telekom AG", edns.geo)
        assertTrue(NetworkAuditSuite.isAllowedEdnsRedirect("http://7tuf.edns.ip-api.com/json"))
        assertTrue(NetworkAuditSuite.isAllowedEdnsRedirect("https://edns.ip-api.com/json"))
        assertFalse(NetworkAuditSuite.isAllowedEdnsRedirect("http://evil.example/json"))
        assertFalse(NetworkAuditSuite.isAllowedEdnsRedirect("ftp://edns.ip-api.com/json"))
        assertEquals("8.8.8.8", NetworkAuditSuite.parseYandexInternetIp("""{"ip":{"v4":"8.8.8.8","v6":null}}"""))
        assertEquals("", NetworkAuditSuite.parseYandexInternetIp("""{"ip":{"v4":"127.0.0.1"}}"""))

        val ipWho = NetworkAuditSuite.parseIpWhoIsJson(
            """{"success":true,"ip":"198.51.100.42","country":"Germany","country_code":"DE","city":"Frankfurt","connection":{"asn":24940,"isp":"Hetzner Online GmbH"}}""",
        )
        assertEquals("198.51.100.42", ipWho.ip)
        assertEquals("DE", ipWho.countryCode)
        assertEquals("Frankfurt", ipWho.city)
        assertEquals("24940", ipWho.asn)
        assertEquals("Hetzner Online GmbH", ipWho.isp)

        val ipInfo = NetworkAuditSuite.parseIpInfoJson(
            """{"ip":"203.0.113.7","city":"Amsterdam","country":"NL","org":"AS14061 DigitalOcean"}""",
        )
        assertEquals("203.0.113.7", ipInfo.ip)
        assertEquals("NL", ipInfo.countryCode)
        assertEquals("AS14061 DigitalOcean", ipInfo.isp)
    }

    @Test
    fun detectsRussianDnsLeakWhenForeignVpnIsActive() {
        val leaked = NetworkAuditSuite.evaluateDnsLeak(
            vpnActive = true,
            exitCountry = "DE",
            edns = EdnsInfo("195.0.0.1", "Russia - MTS PJSC"),
        )
        assertEquals(AuditStatus.FAIL, leaked.status)
        assertTrue(leaked.detail.contains("Russia"))

        val clean = NetworkAuditSuite.evaluateDnsLeak(
            vpnActive = true,
            exitCountry = "DE",
            edns = EdnsInfo("198.51.100.5", "Germany - Cloudflare"),
        )
        assertEquals(AuditStatus.PASS, clean.status)

        val missing = NetworkAuditSuite.evaluateDnsLeak(vpnActive = true, exitCountry = "DE", edns = EdnsInfo())
        assertEquals(AuditStatus.WARN, missing.status)
    }

    @Test
    fun scoresClaudeCodeReadinessForBlockedReadyAndWarnCases() {
        val blocked = NetworkAuditSuite.evaluateClaudeReadiness(
            claudeLoc = "RU", apiHttpCode = 403, apiBody = "forbidden",
            dnsLeak = true, tzId = "Europe/Moscow", utcOffsetHours = 3.0,
            fakeGpsActive = false, fakeGpsPlaceId = "", localeTag = "ru-RU",
        )
        assertEquals(AuditStatus.FAIL, blocked.status)
        assertTrue("Expected low score for RU, got ${blocked.score}", blocked.score <= 25)
        assertTrue(blocked.tips.isNotEmpty())

        val ready = NetworkAuditSuite.evaluateClaudeReadiness(
            claudeLoc = "DE", apiHttpCode = 401, apiBody = """{"type":"error","error":{"type":"authentication_error"}}""",
            dnsLeak = false, tzId = "Europe/Berlin", utcOffsetHours = 1.0,
            fakeGpsActive = true, fakeGpsPlaceId = "de-fra", localeTag = "de-DE",
        )
        assertEquals(AuditStatus.PASS, ready.status)
        assertTrue("Expected high score for clean DE, got ${ready.score}", ready.score >= 85)

        val wafFlagged = NetworkAuditSuite.evaluateClaudeReadiness(
            claudeLoc = "DE", apiHttpCode = 403, apiBody = "<html>cf-challenge</html>",
            dnsLeak = false, tzId = "Europe/Moscow", utcOffsetHours = 3.0,
            fakeGpsActive = false, fakeGpsPlaceId = "", localeTag = "ru-RU",
        )
        assertEquals(AuditStatus.WARN, wafFlagged.status)
        assertTrue(wafFlagged.score in 35..80)
        assertFalse(wafFlagged.tips.isEmpty())
    }

    @Test
    fun reportSerializesCompactJsonAndPlainTextWithoutUnescapedQuotes() {
        val rep = AuditReport(
            timestampMs = 1700000000000L,
            vpnActive = true,
            activeCode = "DE",
            ruBypass = true,
            claude = ClaudeReadiness(90, AuditStatus.PASS, "Ready", emptyList()),
            sections = listOf(AuditSection("egress", "Egress", listOf(AuditItem("ip", "Exit IP", AuditStatus.PASS, "DE \"test\"")))),
        )
        val json = rep.toCompactJson()
        assertTrue(json.startsWith("{") && json.endsWith("}"))
        assertTrue(json.contains("\"claude_score\":90"))
        assertTrue(json.contains("DE \\\"test\\\""))
        assertTrue(rep.plainTextReport().contains("[PASS] Exit IP"))
    }

    @Test
    fun ruEchoAcceptsOnlyPublicAddresses() {
        assertTrue(NetworkAuditRules.isPublicEchoIp("95.165.10.2"))
        assertTrue(NetworkAuditRules.isPublicEchoIp("2a02:6b8::2:242"))
        assertTrue(NetworkAuditRules.isPublicEchoIp("2002:5fa5:0a02::1"))
        val rfc2544 = listOf(198, 18, 0, 1).joinToString(".")
        val rfc2544Hi = listOf(198, 19, 255, 254).joinToString(".")
        for (bad in listOf("127.0.0.1", "127.1.2.3", "::1", "0.0.0.0", "::", "10.0.0.1", "172.16.5.5",
            "192.168.1.1", "169.254.1.1", "100.64.0.1", "100.127.255.254", "192.0.0.1", "192.0.2.1",
            "192.88.99.1", rfc2544, rfc2544Hi, "198.51.100.1", "203.0.113.1",
            "fd00::1", "fe80::1", "fec0::1", "::ffff:127.0.0.1", "::127.0.0.1", "::ffff:0:127.0.0.1",
            "64:ff9b::127.0.0.1", "100::1", "2001:db8::1", "2001:2::1", "2002:7f00:0001::1",
            "not-an-ip", "")) {
            assertFalse(bad, NetworkAuditRules.isPublicEchoIp(bad))
        }
    }

    @Test
    fun validatesIpLiteralsPrivateDnsAndPreventsFalseClaudePass() {
        assertTrue(NetworkAuditRules.isValidIpLiteral("95.165.10.2"))
        assertTrue(NetworkAuditRules.isValidIpLiteral("2001:db8::1"))
        assertTrue(NetworkAuditRules.isValidIpLiteral("::ffff:192.0.2.1"))
        assertEquals("192.0.2.1", NetworkAuditRules.normalizeIpForCompare("::ffff:c000:201"))
        assertEquals("192.0.2.1", NetworkAuditRules.normalizeIpForCompare("0:0:0:0:0:ffff:192.0.2.1"))
        assertTrue(NetworkAuditRules.isValidAnthropicModels200("""{"data":[{"id":"claude-3"}]}"""))
        assertFalse(NetworkAuditRules.isValidAnthropicModels200("""{"error":"data"}"""))
        assertFalse(NetworkAuditRules.isValidAnthropicModels200("<html>challenge</html>"))
        assertFalse(NetworkAuditRules.isValidIpLiteral("<html>error</html>"))
        assertFalse(NetworkAuditRules.isValidIpLiteral("999.1.1.1"))
        assertFalse(NetworkAuditRules.isValidIpLiteral("01.2.3.4"))
        assertFalse(NetworkAuditRules.isValidIpLiteral(":"))
        assertFalse(NetworkAuditRules.isValidIpLiteral("1:2"))
        assertFalse(NetworkAuditRules.isValidIpLiteral("12345::1"))
        assertFalse(NetworkAuditRules.isValidIpLiteral(":1::2"))
        assertFalse(NetworkAuditRules.isValidIpLiteral("1:2:3:4:5:6:7:8:9"))

        assertEquals(AuditStatus.PASS, NetworkAuditRules.evaluatePrivateDns("off", vpnActive = true).status)
        assertEquals(AuditStatus.INFO, NetworkAuditRules.evaluatePrivateDns("off", vpnActive = false).status)
        assertEquals(AuditStatus.FAIL, NetworkAuditRules.evaluatePrivateDns("hostname").status)
        assertEquals(AuditStatus.WARN, NetworkAuditRules.evaluatePrivateDns("opportunistic").status)
        assertEquals(AuditStatus.WARN, NetworkAuditRules.evaluatePrivateDns("").status)

        val api500 = NetworkAuditSuite.evaluateClaudeReadiness(
            claudeLoc = "DE", apiHttpCode = 500, apiBody = "err",
            dnsLeak = false, tzId = "Europe/Berlin", utcOffsetHours = 1.0,
            fakeGpsActive = true, fakeGpsPlaceId = "de-fra", localeTag = "de-DE",
        )
        assertEquals(AuditStatus.WARN, api500.status)

        val missingLoc = NetworkAuditSuite.evaluateClaudeReadiness(
            claudeLoc = "", apiHttpCode = 401, apiBody = """{"error":{"type":"authentication_error"}}""",
            dnsLeak = false, tzId = "Europe/Berlin", utcOffsetHours = 1.0,
            fakeGpsActive = true, fakeGpsPlaceId = "de-fra", localeTag = "de-DE",
        )
        assertEquals(AuditStatus.WARN, missingLoc.status)
    }

    @Test
    fun auditWarnsWhenTimezoneLocaleOrFakeGpsMismatchForeignExit() {
        val rep = NetworkAuditSuite.evaluateClaudeReadiness(
            claudeLoc = "NL", apiHttpCode = 401, apiBody = """{"error":{"type":"authentication_error"}}""",
            dnsLeak = false, tzId = "Europe/Moscow", utcOffsetHours = 3.0,
            fakeGpsActive = false, fakeGpsPlaceId = "", localeTag = "ru-RU",
        )
        assertEquals(AuditStatus.WARN, rep.status)
        assertTrue(rep.tips.any { it.contains("Fake GPS is disabled") })
        assertTrue(rep.tips.any { it.contains("mismatches exit") })
        assertTrue(rep.tips.any { it.contains("locale is ru-RU") })
    }

    @Test
    fun liveAuditSkipsNetworkWhenVpnInactive() {
        val ctx = AuditContext(
            vpnActive = false, activeCode = "", activeEndpointIp = "", ruBypass = true,
            fakeGpsActive = false, fakeGpsPlaceId = "", tzId = "Europe/Moscow",
            utcOffsetHours = 3.0, localeTag = "ru-RU",
        )
        val rep = NetworkAuditSuite.runLiveAudit(ctx, budgetMs = 100)
        assertEquals(AuditStatus.WARN, rep.claude.status)
        assertTrue(rep.sections.flatMap { it.items }.any { it.key == "audit_skipped" })
    }
}
