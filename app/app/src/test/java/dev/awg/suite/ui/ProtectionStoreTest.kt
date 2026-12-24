package dev.awg.suite.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtectionStoreTest {
    @Test
    fun parsesExactCppFilterStatsJson() {
        val hours = (0..23).joinToString(",") { i -> if (i == 14) "128" else (i * 2).toString() }
        val raw = """
            {"total_queries":1540,"blocked_today":312,"allowed_today":1220,"rewritten_today":8,"loaded_rules":42100,"hourly_blocked":[$hours],"dns_filter_enabled":true,"adblock_enabled":false}
        """.trim()
        val stats = ProtectionStore.parseFilterStatsJson(raw)
        assertEquals(1540L, stats.totalQueries); assertEquals(312L, stats.blockedToday)
        assertEquals(1220L, stats.allowedToday); assertEquals(8L, stats.rewrittenToday)
        assertEquals(42100L, stats.loadedRules)
        assertTrue(stats.dnsFilterEnabled); assertFalse(stats.adblockEnabled)
        assertEquals(24, stats.hourlyBlocked.size)
        assertEquals(0L, stats.hourlyBlocked[0]); assertEquals(128L, stats.hourlyBlocked[14]); assertEquals(46L, stats.hourlyBlocked[23])
    }

    @Test
    fun handlesMalformedOrPartialStatsJsonSafely() {
        val empty = ProtectionStore.parseFilterStatsJson("")
        assertEquals(0L, empty.totalQueries)
        assertEquals(0L, empty.blockedToday)
        assertEquals(24, empty.hourlyBlocked.size)
        assertTrue(empty.hourlyBlocked.all { it == 0L })

        val bad = ProtectionStore.parseFilterStatsJson("{broken")
        assertEquals(0L, bad.totalQueries)
        assertEquals(24, bad.hourlyBlocked.size)

        val shortHours = ProtectionStore.parseFilterStatsJson("""{"blocked_today":5,"hourly_blocked":[3,-2,9]}""")
        assertEquals(5L, shortHours.blockedToday)
        assertEquals(24, shortHours.hourlyBlocked.size)
        assertEquals(listOf(3L, 0L, 9L), shortHours.hourlyBlocked.take(3))
        assertEquals(0L, shortHours.hourlyBlocked[23])
    }

    @Test
    fun parsesExactCppDnsLogJsonArray() {
        val raw = """
            [
              {"ts_ms":1700000001234,"qname":"tracker.ads.example","qtype":1,"action":"block","rule_text":"||ads.example^","source":"default","elapsed_us":42},
              {"ts_ms":1700000002345,"qname":"api.service.org","qtype":28,"action":"allow","rule_text":"","source":"upstream","elapsed_us":1850},
              {"ts_ms":1700000003456,"qname":"cname.cdn.net","qtype":65,"action":"rewrite","rule_text":"||cdn.net^${'$'}dnsrewrite=0.0.0.0","source":"extra","elapsed_us":91}
            ]
        """.trim()
        val entries = ProtectionStore.parseDnsLogJson(raw)
        assertEquals(3, entries.size)
        assertEquals(1700000001234L, entries[0].tsMs)
        assertEquals("tracker.ads.example", entries[0].qname)
        assertEquals(1, entries[0].qtype)
        assertEquals(DnsAction.BLOCK, entries[0].action)
        assertEquals("||ads.example^", entries[0].ruleText)
        assertEquals("default", entries[0].source)
        assertEquals(42L, entries[0].elapsedUs)

        assertEquals(DnsAction.ALLOW, entries[1].action)
        assertEquals(28, entries[1].qtype)
        assertEquals("upstream", entries[1].source)

        assertEquals(DnsAction.REWRITE, entries[2].action)
        assertEquals(65, entries[2].qtype)
        assertTrue(ProtectionStore.parseDnsLogJson("[]").isEmpty())
        assertTrue(ProtectionStore.parseDnsLogJson("not-json").isEmpty())
    }

    @Test
    fun buildsAndTogglesOneTapAbpRulesWithNormalization() {
        val initial = ProtectionState(userRules = listOf("||keep.me^", "||ads.example.com^"))
        val allowed = ProtectionStore.applyOneTapRule(initial, "  .Ads.Example.COM. ", allow = true)
        assertEquals(listOf("||keep.me^", "@@||ads.example.com^"), allowed.userRules)

        val blockedAgain = ProtectionStore.applyOneTapRule(allowed, "ads.example.com", allow = false)
        assertEquals(listOf("||keep.me^", "||ads.example.com^"), blockedAgain.userRules)

        val deduplicated = ProtectionStore.applyOneTapRule(blockedAgain, "ADS.EXAMPLE.COM.", allow = false)
        assertEquals(listOf("||keep.me^", "||ads.example.com^"), deduplicated.userRules)

        val blankIgnored = ProtectionStore.applyOneTapRule(deduplicated, "  ... ", allow = true)
        assertEquals(deduplicated, blankIgnored)
        assertEquals("||keep.me^\n||ads.example.com^", ProtectionStore.combinedUserRules(deduplicated))
    }

    @Test
    fun filtersLogEntriesByQueryAndActionPill() {
        val entries = listOf(
            DnsLogEntry(1L, "ads.doubleclick.net", 1, DnsAction.BLOCK, "||doubleclick.net^", "default", 15L),
            DnsLogEntry(2L, "example.org", 28, DnsAction.ALLOW, "", "upstream", 400L),
            DnsLogEntry(3L, "metrics.example.org", 1, DnsAction.BLOCK, "||metrics.example.org^", "user", 12L),
            DnsLogEntry(4L, "cdn.example.org", 65, DnsAction.REWRITE, "||cdn.example.org^\$dnsrewrite=1.1.1.1", "extra", 30L),
        )
        assertEquals(4, ProtectionStore.filterEntries(entries, "", DnsLogFilter.ALL).size)
        assertEquals(listOf("ads.doubleclick.net", "metrics.example.org"),
            ProtectionStore.filterEntries(entries, "", DnsLogFilter.BLOCKED).map { it.qname })
        assertEquals(listOf("example.org"),
            ProtectionStore.filterEntries(entries, "", DnsLogFilter.ALLOWED).map { it.qname })
        assertEquals(listOf("example.org", "metrics.example.org", "cdn.example.org"),
            ProtectionStore.filterEntries(entries, "EXAMPLE.ORG", DnsLogFilter.ALL).map { it.qname })
        assertEquals(listOf("metrics.example.org"),
            ProtectionStore.filterEntries(entries, "user_none_match".take(0) + "example.org", DnsLogFilter.BLOCKED).map { it.qname })
    }
}
