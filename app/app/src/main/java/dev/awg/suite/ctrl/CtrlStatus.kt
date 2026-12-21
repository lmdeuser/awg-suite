package dev.awg.suite.ctrl

enum class VpnPathState(val wireName: String) {
    IN_PATH("in_path"),
    BYPASSED("bypassed"),
    DISABLED_BY_OPERATOR("disabled_by_operator"),
    ROLLED_BACK("rolled_back"),
    DOWN("down"),
    UNKNOWN("unknown"),
}

data class HorizonStatus(
    val trusted: Boolean = false,
    val standbyHomeGateway: Boolean = false,
    val matchedHorizon: String = "",
    val reason: String = "uninitialized",
)

data class PolicyCounts(
    val ruBypassV4: Int = 0,
    val vpnOverrideV4: Int = 0,
    val directDomains: Int = 0,
    val vpnDomains: Int = 0,
    val appRules: Int = 0,
    val splitDnsDomains: Int = 0,
    val dohEndpointsV4: Int = 0,
)

data class CtrlStatus(
    val ok: Boolean,
    val cmd: String = "status",
    val tunnelActive: Boolean = false,
    val vpnPathState: VpnPathState = VpnPathState.DOWN,
    val splitMode: String = "ru-bypass",
    val profileName: String = "",
    val horizon: HorizonStatus = HorizonStatus(),
    val counts: PolicyCounts = PolicyCounts(),
    val pinning: String = "system",
    val dnssec: String = "enforcing",
    val tether: String = "off",
    val carrierRuAllowlist: Boolean = false,
) {
    fun toJsonLine(): String {
        val sb = StringBuilder(384)
        sb.append('{')
        sb.append("\"ok\":").append(ok)
        sb.append(",\"cmd\":\"").append(jsonEscape(cmd)).append('"')
        sb.append(",\"tunnel_active\":").append(tunnelActive)
        sb.append(",\"vpn_path_state\":\"").append(jsonEscape(vpnPathState.wireName)).append('"')
        sb.append(",\"split_mode\":\"").append(jsonEscape(splitMode)).append('"')
        sb.append(",\"profile_name\":\"").append(jsonEscape(profileName)).append('"')
        sb.append(",\"horizon\":{")
        sb.append("\"trusted\":").append(horizon.trusted)
        sb.append(",\"standby_home_gateway\":").append(horizon.standbyHomeGateway)
        sb.append(",\"matched_horizon\":\"").append(jsonEscape(horizon.matchedHorizon)).append('"')
        sb.append(",\"reason\":\"").append(jsonEscape(horizon.reason)).append('"')
        sb.append('}')
        sb.append(",\"counts\":{")
        sb.append("\"ru_bypass_v4\":").append(counts.ruBypassV4)
        sb.append(",\"vpn_override_v4\":").append(counts.vpnOverrideV4)
        sb.append(",\"direct_domains\":").append(counts.directDomains)
        sb.append(",\"vpn_domains\":").append(counts.vpnDomains)
        sb.append(",\"app_rules\":").append(counts.appRules)
        sb.append(",\"split_dns_domains\":").append(counts.splitDnsDomains)
        sb.append(",\"doh_endpoints_v4\":").append(counts.dohEndpointsV4)
        sb.append('}')
        sb.append(",\"pinning\":\"").append(jsonEscape(pinning)).append('"')
        sb.append(",\"dnssec\":\"").append(jsonEscape(dnssec)).append('"')
        sb.append(",\"tether\":\"").append(jsonEscape(tether)).append('"')
        sb.append(",\"carrier_ru_allowlist\":").append(carrierRuAllowlist)
        sb.append('}')
        return sb.toString()
    }

    companion object {
        fun defaultStatus(): CtrlStatus = CtrlStatus(
            ok = true,
            cmd = "status",
            tunnelActive = false,
            vpnPathState = VpnPathState.DOWN,
            splitMode = "ru-bypass",
            profileName = "",
            horizon = HorizonStatus(
                trusted = false,
                standbyHomeGateway = false,
                matchedHorizon = "",
                reason = "standby_idle",
            ),
            counts = PolicyCounts(),
            pinning = "system",
            dnssec = "enforcing",
            tether = "off",
            carrierRuAllowlist = false,
        )

        fun unknownCommand(rawCmd: String): CtrlStatus = CtrlStatus(
            ok = false,
            cmd = rawCmd,
            tunnelActive = false,
            vpnPathState = VpnPathState.UNKNOWN,
            splitMode = "ru-bypass",
            profileName = "",
            horizon = HorizonStatus(
                trusted = false,
                standbyHomeGateway = false,
                matchedHorizon = "",
                reason = "unsupported_cmd",
            ),
            counts = PolicyCounts(),
            pinning = "system",
            dnssec = "enforcing",
            tether = "off",
            carrierRuAllowlist = false,
        )

        private fun jsonEscape(value: String): String {
            val out = StringBuilder(value.length + 8)
            for (ch in value) {
                when (ch) {
                    '\\' -> out.append("\\\\")
                    '"' -> out.append("\\\"")
                    '\b' -> out.append("\\b")
                    '\u000C' -> out.append("\\f")
                    '\n' -> out.append("\\n")
                    '\r' -> out.append("\\r")
                    '\t' -> out.append("\\t")
                    else -> if (ch.code < 0x20) {
                        out.append("\\u")
                        out.append(ch.code.toString(16).padStart(4, '0'))
                    } else {
                        out.append(ch)
                    }
                }
            }
            return out.toString()
        }
    }
}
