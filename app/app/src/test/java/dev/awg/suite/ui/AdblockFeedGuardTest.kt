package dev.awg.suite.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class AdblockFeedGuardTest {
    @Test
    fun specFeedSourcesMatchAdguardDnsRussianMobileAndHageziPro() {
        val urls = FilterFeedUpdater.SPEC_FEED_URLS
        assertEquals(4, urls.size)
        assertTrue(urls.contains("https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"))
        assertTrue(urls.contains("https://filters.adtidy.org/extension/ublock/filters/1.txt"))
        assertTrue(urls.contains("https://filters.adtidy.org/extension/ublock/filters/11.txt"))
        assertTrue(urls.contains("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"))
    }

    @Test
    fun feedDropGuardRefusesPartialDropAfterHealthyRun() {
        assertTrue(FilterFeedUpdater.checkFeedDropGuard(sourcesOk = 3, sourcesTotal = 4, previousSourcesOk = 0))
        assertTrue(FilterFeedUpdater.checkFeedDropGuard(sourcesOk = 4, sourcesTotal = 4, previousSourcesOk = 4))
        assertFalse(FilterFeedUpdater.checkFeedDropGuard(sourcesOk = 3, sourcesTotal = 4, previousSourcesOk = 4))
        assertFalse(FilterFeedUpdater.checkFeedDropGuard(sourcesOk = 0, sourcesTotal = 4, previousSourcesOk = 0))
    }

    @Test
    fun parseFilterLinesSupportsAdguardAllowlistHostsAndRuleCap() {
        val out = LinkedHashSet<String>()
        val raw = """
            ! comment
            ||ads.example.test^
            @@||gator.volces.com^
            0.0.0.0 tracker.example.test
            ##.cosmetic-ignored
            ||ignored-with-modifier.test^${'$'}third-party
        """.trimIndent()
        val added = FilterFeedUpdater.parseFilterLines(raw, out, maxRules = 2)
        assertEquals(3, added)
        assertEquals(2, out.size)
        assertTrue(out.contains("||ads.example.test^"))
        assertTrue(out.contains("@@||gator.volces.com^"))
    }

    @Test
    fun publicHttpsFeedUrlRejectsLoopbackAndPrivateRedirects() {
        assertTrue(FilterFeedUpdater.isPublicHttpsFeedUrl("https://filters.adtidy.org/extension/ublock/filters/1.txt"))
        assertFalse(FilterFeedUpdater.isPublicHttpsFeedUrl("https://127.0.0.1/list.txt"))
        assertFalse(FilterFeedUpdater.isPublicHttpsFeedUrl("https://192.168.1.1/list.txt"))
        assertFalse(FilterFeedUpdater.isPublicHttpsFeedUrl("https://10.0.0.1/list.txt"))
        assertFalse(FilterFeedUpdater.isPublicHttpsFeedUrl("https://[::ffff:127.0.0.1]/list.txt"))
        assertFalse(FilterFeedUpdater.isPublicHttpsFeedUrl("https://[0:0:0:0:0:0:0:1]/list.txt"))
        assertFalse(FilterFeedUpdater.isPublicHttpsFeedUrl("https://[febf::1]/list.txt"))
        assertFalse(FilterFeedUpdater.isPublicHttpsFeedUrl("https://localhost/list.txt"))
        assertFalse(FilterFeedUpdater.isPublicHttpsFeedUrl("http://filters.adtidy.org/list.txt"))
    }

    @Test
    fun writeAdblockStatusPreservesLastSuccessAcrossFailedRun() {
        val tmp = Files.createTempDirectory("awg-adblock-status-").toFile()
        try {
            FilterFeedUpdater.writeAdblockStatus(tmp, "published", 4, 4, emptyList(), 250000, "", nowEpochS = 1700000100L)
            FilterFeedUpdater.writeAdblockStatus(tmp, "failed", 4, 3, listOf("https://example.test/list"), 180000, "sources_dropped", nowEpochS = 1700000200L)
            val obj = SettingsStore.parseObjectSafe(File(tmp, "adblock-status.json").readText(Charsets.UTF_8))
            assertEquals("failed", obj["outcome"])
            assertEquals(1700000100L, (obj["last_success_at"] as Number).toLong())
            assertEquals(4, (obj["last_success_sources_used"] as Number).toInt())
            assertEquals(1700000200L, (obj["checked_at"] as Number).toLong())
            assertEquals("sources_dropped", obj["reason"])
        } finally {
            tmp.deleteRecursively()
        }
    }
}
