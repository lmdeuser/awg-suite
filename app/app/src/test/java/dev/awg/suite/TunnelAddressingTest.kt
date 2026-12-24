package dev.awg.suite

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class TunnelAddressingTest {
    @Test
    fun localDnsAvoidsTheTunnelSubnet() {
        assertEquals("10.254.0.1", TunnelAddressing.localDnsFor("10.255.0.2"))
        assertEquals("10.254.0.1", TunnelAddressing.localDnsFor("10.255.0.1"))
        assertEquals("10.255.0.1", TunnelAddressing.localDnsFor("100.114.145.146"))
        assertEquals("10.255.0.1", TunnelAddressing.localDnsFor("10.8.1.3"))
        for (addr in listOf("10.255.0.2", "10.255.0.254", "100.64.0.9", "10.254.0.9")) {
            assertNotEquals(addr, TunnelAddressing.localDnsFor(addr))
        }
    }
}
