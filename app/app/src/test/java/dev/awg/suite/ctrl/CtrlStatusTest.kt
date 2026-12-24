package dev.awg.suite.ctrl

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CtrlStatusTest {
    @Test
    fun vpnPathStateHasExactSixValues() {
        val names = VpnPathState.values().map { it.wireName }
        assertEquals(
            listOf(
                "in_path",
                "bypassed",
                "disabled_by_operator",
                "rolled_back",
                "down",
                "unknown",
            ),
            names,
        )
    }

    @Test
    fun statusSerializesSingleLineJsonWithAllRequiredKeys() {
        val status = CtrlStatus.defaultStatus()
        val line = status.toJsonLine()
        assertFalse("JSON line must not contain newline", line.contains('\n'))
        assertFalse("JSON line must not contain CR", line.contains('\r'))
        assertTrue(line.startsWith("{") && line.endsWith("}"))
        val requiredKeys = listOf(
            "\"ok\":true",
            "\"cmd\":\"status\"",
            "\"tunnel_active\":false",
            "\"vpn_path_state\":\"down\"",
            "\"split_mode\":",
            "\"profile_name\":",
            "\"horizon\":{",
            "\"trusted\":",
            "\"standby_home_gateway\":",
            "\"matched_horizon\":",
            "\"reason\":",
            "\"counts\":{",
            "\"ru_bypass_v4\":",
            "\"vpn_override_v4\":",
            "\"direct_domains\":",
            "\"vpn_domains\":",
            "\"app_rules\":",
            "\"split_dns_domains\":",
            "\"doh_endpoints_v4\":",
            "\"pinning\":",
            "\"dnssec\":",
            "\"tether\":",
            "\"carrier_ru_allowlist\":false",
        )
        for (key in requiredKeys) {
            assertTrue("Missing key/fragment $key in $line", line.contains(key))
        }
    }

    @Test
    fun serializerEscapesControlCharsAndQuotes() {
        val dirty = CtrlStatus(
            ok = true,
            cmd = "status",
            tunnelActive = false,
            vpnPathState = VpnPathState.BYPASSED,
            splitMode = "ru-bypass",
            profileName = "prof\"1\nline2\\end\t\u0001",
            horizon = HorizonStatus(
                trusted = true,
                standbyHomeGateway = true,
                matchedHorizon = "home\nlan",
                reason = "ok",
            ),
            counts = PolicyCounts(),
            pinning = "system",
            dnssec = "enforcing",
            tether = "off",
            carrierRuAllowlist = false,
        )
        val line = dirty.toJsonLine()
        assertFalse(line.contains('\n'))
        assertFalse(line.contains('\r'))
        assertFalse(line.contains('\t'))
        assertTrue(line.contains("prof\\\"1\\nline2\\\\end\\t\\u0001"))
        assertTrue(line.contains("home\\nlan"))
        assertTrue(line.contains("\"vpn_path_state\":\"bypassed\""))
    }

    @Test
    fun unknownCommandProducesFailClosedSingleLineStatus() {
        val res = CtrlStatus.unknownCommand("bad\ncmd")
        val line = res.toJsonLine()
        assertFalse(res.ok)
        assertFalse(line.contains('\n'))
        assertTrue(line.contains("\"ok\":false"))
        assertTrue(line.contains("\"cmd\":\"bad\\ncmd\""))
        assertTrue(line.contains("\"vpn_path_state\":\"unknown\""))
    }
}
