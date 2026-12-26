package dev.awg.suite.gateway

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SocketProtectorTest {
    @Test
    fun protectRejectsNegativeFdAndHonorsActiveState() {
        val activeProtector = SocketProtector(
            vpnProtect = { false },
            isTunnelOrKillSwitchActive = { true },
        )
        assertFalse(activeProtector.protect(-1))
        assertFalse(activeProtector.protect(42))

        val idleProtector = SocketProtector(
            vpnProtect = { false },
            isTunnelOrKillSwitchActive = { false },
        )
        assertTrue(idleProtector.protect(42))
    }

    @Test
    fun resolveConnectionOwnerUidDelegatesAndDefaultsToMinusOne() {
        val defaultProtector = SocketProtector(
            vpnProtect = { true },
            isTunnelOrKillSwitchActive = { true },
        )
        assertEquals(-1, defaultProtector.resolveConnectionOwnerUid(6, 0x0AFF0002, 54321, 0xC6336401.toInt(), 443))

        var captured = ""
        val customProtector = SocketProtector(
            vpnProtect = { true },
            isTunnelOrKillSwitchActive = { true },
            resolveUid = { proto, srcIp, srcPort, dstIp, dstPort ->
                captured = "$proto:$srcIp:$srcPort:$dstIp:$dstPort"
                10466
            },
        )
        assertEquals(10466, customProtector.resolveConnectionOwnerUid(17, 0x0AFF0002, 51000, 0xC6336405.toInt(), 443))
        assertEquals("17:184483842:51000:-969710587:443", captured)
    }
}
