package dev.awg.suite.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LatencyProberTest {
    @Test
    fun extractsEndpointHostAndPrefersProbePort() {
        val cfg = "[Interface]\nAddress = 10.8.0.2/32\n[Peer]\nEndpoint = 198.51.100.7:51820\n"
        assertEquals("198.51.100.7" to 443, LatencyProber.extractEndpointHost(cfg))
        val sshCfg = "[Peer]\nEndpoint = vpn.example.com:443\n"
        assertEquals("vpn.example.com" to 443, LatencyProber.extractEndpointHost(sshCfg))
        assertNull(LatencyProber.extractEndpointHost("[Interface]\nAddress = 10.8.0.2/32\n"))
    }
}
