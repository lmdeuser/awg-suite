package dev.awg.suite.ui

import dev.awg.suite.gateway.subscription.SubscriptionJson
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RoutesStoreTest {
    @Test
    fun validatesIpv4AndIpv6CidrsStrictly() {
        listOf("192.168.0.0/16", "10.0.0.0/8", "0.0.0.0/0", "fd00::/8", "2001:db8::1/128", "::/0")
            .forEach { assertTrue("expected valid: $it", RoutesStore.isValidCidr(it)) }
        listOf("999.0.0.1/24", "10.0.0.1/33", "10.0.0.1", "fd00::/129", "2001::1::2/64", "garbage", "")
            .forEach { assertFalse("expected invalid: $it", RoutesStore.isValidCidr(it)) }
    }

    @Test
    fun normalizesAndDeduplicatesLines() {
        val lines = RoutesStore.parseLines("  Example.COM \n\nexample.com\n .RU \n  192.168.0.0/16 \n")
        assertEquals(listOf("example.com", ".ru", "192.168.0.0/16"), lines)
    }

    @Test
    fun computesSummaryCountsIncludingRuBypass() {
        val allVpn = RoutesState(
            appMode = AppRouteMode.ALL_VPN, selectedApps = setOf("com.one", "com.two"),
            domainRules = listOf("example.com", "sub.org"), ruBypass = true, ipRules = listOf("10.0.0.0/8"),
        )
        assertEquals(0, allVpn.appsCount()); assertEquals(3, allVpn.domainsCount()); assertEquals(1, allVpn.ipsCount())

        val bypass = allVpn.copy(appMode = AppRouteMode.BYPASS_SELECTED, ruBypass = false)
        assertEquals(2, bypass.appsCount()); assertEquals(2, bypass.domainsCount())
        assertEquals(2, allVpn.copy(appMode = AppRouteMode.ONLY_SELECTED).appsCount())
    }

    @Test
    fun buildsPolicyJsonMatchingCppPolicyEngineSchema() {
        val bypassState = RoutesState(
            appMode = AppRouteMode.BYPASS_SELECTED, selectedApps = setOf("com.bank", "com.missing"),
            domainRuleMode = RuleDirection.DIRECT, domainRules = listOf(".example.com", "corp.local"),
            ruBypass = true, ipRuleMode = RuleDirection.VPN, ipRules = listOf("192.168.0.0/16", "fd00::/8"),
            homeBypass = true, horizonTrusted = true,
        )
        val obj = SubscriptionJson.parseObject(
            RoutesStore.buildPolicyJson(bypassState, killSwitch = true, appUidMap = mapOf("com.bank" to 10123), tunnelActive = true),
        )
        assertEquals(true, obj["tunnel_active"]); assertEquals(true, obj["kill_switch"])
        assertEquals(true, obj["bypass_lan"]); assertEquals(true, obj["trusted_horizon"])
        assertEquals(true, obj["ru_tld_bypass"]); assertEquals(true, obj["default_vpn"])

        val apps = SubscriptionJson.arrayAt(obj, "apps")
        assertEquals(1, apps.size)
        assertEquals(10123L, (apps[0] as Map<*, *>)["uid"]); assertEquals("direct", (apps[0] as Map<*, *>)["dir"])

        val domains = SubscriptionJson.arrayAt(obj, "domains")
        assertEquals(2, domains.size)
        assertEquals("example.com", (domains[0] as Map<*, *>)["suffix"]); assertEquals("direct", (domains[0] as Map<*, *>)["dir"])

        val cidrs = SubscriptionJson.arrayAt(obj, "cidrs")
        assertEquals(1, cidrs.size)
        assertEquals("192.168.0.0/16", (cidrs[0] as Map<*, *>)["cidr"]); assertEquals("vpn", (cidrs[0] as Map<*, *>)["dir"])
    }

    @Test
    fun buildsOnlySelectedAppModeWithDefaultVpnTrue() {
        val onlyState = RoutesState(
            appMode = AppRouteMode.ONLY_SELECTED, selectedApps = setOf("com.browser"),
            domainRuleMode = RuleDirection.VPN, domainRules = listOf("yt.be"),
            ruBypass = false, homeBypass = false, horizonTrusted = true,
        )
        val obj = SubscriptionJson.parseObject(
            RoutesStore.buildPolicyJson(onlyState, killSwitch = false, appUidMap = mapOf("com.browser" to 10200)),
        )
        assertEquals(true, obj["default_vpn"]); assertEquals(false, obj["trusted_horizon"]); assertEquals(false, obj["ru_tld_bypass"])
        val app0 = SubscriptionJson.arrayAt(obj, "apps")[0] as Map<*, *>
        assertEquals(10200L, app0["uid"]); assertEquals("vpn", app0["dir"])

        val directDefault = SubscriptionJson.parseObject(
            RoutesStore.buildPolicyJson(onlyState, killSwitch = false, defaultVpn = false),
        )
        assertEquals(false, directDefault["default_vpn"])
    }
}
