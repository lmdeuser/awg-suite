package dev.awg.suite.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FirewallStoreTest {
    @Test
    fun roundTripsFirewallEntriesAndBuildsNativeUidJson() {
        val entries = listOf(
            AppFirewallEntry("com.example.tracker", "block", allowWifi = true, allowCellular = true),
            AppFirewallEntry("com.example.heavy", "allow", allowWifi = true, allowCellular = false),
            AppFirewallEntry("com.example.bank", "direct", allowWifi = true, allowCellular = true),
        )
        val serialized = FirewallStore.serializeEntries(entries)
        val parsed = FirewallStore.parseEntries(serialized)
        assertEquals(entries, parsed)

        val uids = mapOf("com.example.tracker" to 10200, "com.example.heavy" to 10201)
        val nativeJson = FirewallStore.buildNativeFirewallJson(parsed) { uids[it] ?: -1 }
        assertTrue(nativeJson.contains("\"uid\":10200"))
        assertTrue(nativeJson.contains("\"action\":\"block\""))
        assertTrue(nativeJson.contains("\"uid\":10201"))
        assertTrue(nativeJson.contains("\"cellular\":false"))
        assertFalse(nativeJson.contains("com.example.bank"))
    }

    @Test
    fun rejectsInvalidActionsAndPackages() {
        assertNull(FirewallStore.normalizeAction("drop"))
        assertEquals("block", FirewallStore.normalizeAction(" BLOCK "))
        assertFalse(FirewallStore.isValidPackageName("bad pkg"))
        assertFalse(FirewallStore.isValidPackageName("nodot"))
        assertTrue(FirewallStore.isValidPackageName("dev.awg.suite"))
    }
}
