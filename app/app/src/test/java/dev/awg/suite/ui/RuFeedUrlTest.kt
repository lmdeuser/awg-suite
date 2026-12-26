package dev.awg.suite.ui

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RuFeedUrlTest {
    @Test
    fun validateRuFeedUrlEnforcesHttpsAndAllowlistedHostsOnly() {
        assertTrue(FilterFeedUpdater.validateRuFeedUrl("https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone"))
        assertTrue(FilterFeedUpdater.validateRuFeedUrl("https://ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone"))
        assertTrue(FilterFeedUpdater.validateRuFeedUrl("https://www.ipdeny.com:443/zone"))

        assertFalse(FilterFeedUpdater.validateRuFeedUrl("http://www.ipdeny.com/zone"))
        assertFalse(FilterFeedUpdater.validateRuFeedUrl("https://example.com/ru-aggregated.zone"))
        assertFalse(FilterFeedUpdater.validateRuFeedUrl("https://user@www.ipdeny.com/zone"))
        assertFalse(FilterFeedUpdater.validateRuFeedUrl("https://www.ipdeny.com:8443/zone"))
        assertFalse(FilterFeedUpdater.validateRuFeedUrl("https://www.ipdeny.com/zone\n"))
        assertFalse(FilterFeedUpdater.validateRuFeedUrl(""))
    }
}
