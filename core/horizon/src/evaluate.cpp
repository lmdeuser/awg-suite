#include "horizon/probe.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <charconv>
#include <set>
#include "util.hpp"

namespace awgcore::horizon {
namespace {

std::string_view strip_prefix(std::string_view addr_or_cidr) noexcept {
    const std::size_t slash = addr_or_cidr.find('/');
    return (slash == std::string_view::npos) ? addr_or_cidr : addr_or_cidr.substr(0, slash);
}

bool ip_in_cidr(std::string_view ip_raw, std::string_view cidr_raw) noexcept {
    const std::size_t slash = cidr_raw.find('/');
    const std::string ip_str(detail::trim_ws(strip_prefix(ip_raw)));
    const std::string net_str(detail::trim_ws(
        (slash == std::string_view::npos) ? cidr_raw : cidr_raw.substr(0, slash)));
    if (ip_str.empty() || net_str.empty() ||
        ip_str.size() >= INET6_ADDRSTRLEN || net_str.size() >= INET6_ADDRSTRLEN) {
        return false;
    }

    in_addr ip4{};
    in_addr net4{};
    if (::inet_pton(AF_INET, ip_str.c_str(), &ip4) == 1 &&
        ::inet_pton(AF_INET, net_str.c_str(), &net4) == 1) {
        int pfx = 32;
        if (slash != std::string_view::npos) {
            const std::string_view ps = cidr_raw.substr(slash + 1);
            const auto [ptr, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), pfx, 10);
            if (ps.empty() || ec != std::errc{} || ptr != ps.data() + ps.size() || pfx < 0 || pfx > 32) {
                return false;
            }
        }
        const std::uint32_t mask = (pfx == 0) ? 0U : (0xFFFFFFFFU << (32 - pfx));
        return (ntohl(ip4.s_addr) & mask) == (ntohl(net4.s_addr) & mask);
    }

    in6_addr ip6{};
    in6_addr net6{};
    if (::inet_pton(AF_INET6, ip_str.c_str(), &ip6) == 1 &&
        ::inet_pton(AF_INET6, net_str.c_str(), &net6) == 1) {
        int pfx = 128;
        if (slash != std::string_view::npos) {
            const std::string_view ps = cidr_raw.substr(slash + 1);
            const auto [ptr, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), pfx, 10);
            if (ps.empty() || ec != std::errc{} || ptr != ps.data() + ps.size() || pfx < 0 || pfx > 128) {
                return false;
            }
        }
        const int full = pfx / 8;
        const int rem = pfx % 8;
        for (int i = 0; i < full; ++i) {
            if (ip6.s6_addr[i] != net6.s6_addr[i]) {
                return false;
            }
        }
        if (rem > 0) {
            const std::uint8_t mask = static_cast<std::uint8_t>(0xFFU << (8 - rem));
            if ((ip6.s6_addr[full] & mask) != (net6.s6_addr[full] & mask)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

bool match_uplink(
    const HorizonProfile& profile,
    const UplinkSnapshot& uplink,
    std::string& eff_gateway_out,
    std::string& reason_out) {
    if (profile.subnets.empty()) {
        if (uplink.local_ips.empty()) {
            reason_out = profile.name + ": local subnet mismatch";
            return false;
        }
    } else {
        bool subnet_hit = false;
        for (const auto& ip : uplink.local_ips) {
            for (const auto& sub : profile.subnets) {
                if (ip_in_cidr(ip, sub)) {
                    subnet_hit = true;
                    break;
                }
            }
            if (subnet_hit) {
                break;
            }
        }
        if (!subnet_hit) {
            reason_out = profile.name + ": local subnet mismatch";
            return false;
        }
    }

    if (profile.gateway.empty()) {
        if (!uplink.gateway_v4.empty()) {
            eff_gateway_out = uplink.gateway_v4;
            return true;
        }
        if (!uplink.gateway_v6.empty()) {
            eff_gateway_out = uplink.gateway_v6;
            return true;
        }
        reason_out = profile.name + ": gateway mismatch";
        return false;
    }

    const auto norm_gw = detail::normalize_ip(profile.gateway);
    if (!norm_gw) {
        reason_out = profile.name + ": gateway mismatch";
        return false;
    }
    const auto gw4 = detail::normalize_ip(uplink.gateway_v4);
    const auto gw6 = detail::normalize_ip(uplink.gateway_v6);
    if ((gw4 && *gw4 == *norm_gw) || (gw6 && *gw6 == *norm_gw)) {
        eff_gateway_out = *norm_gw;
        return true;
    }
    if (!gw4 && !gw6) {
        for (const auto& ip : uplink.local_ips) {
            if (ip.find('/') != std::string::npos && ip_in_cidr(*norm_gw, ip)) {
                eff_gateway_out = *norm_gw;
                return true;
            }
        }
    }
    reason_out = profile.name + ": gateway mismatch";
    return false;
}

}  // namespace

HorizonEvaluation evaluate_horizons(
    std::span<const HorizonProfile> profiles,
    std::span<const UplinkSnapshot> uplinks,
    bool auto_home_horizon,
    const SpkiProberFn& prober,
    int timeout_ms) {
    std::set<std::string> zone_set{"lan"};
    for (const auto& p : profiles) {
        if (!p.local_zone.empty()) {
            zone_set.insert(p.local_zone);
        }
    }
    const std::vector<std::string> all_zones(zone_set.begin(), zone_set.end());

    HorizonEvaluation fail_res;
    fail_res.sealed_zones = all_zones;

    if (profiles.empty()) {
        fail_res.reason = "no horizon profiles configured";
        return fail_res;
    }
    if (uplinks.empty()) {
        fail_res.reason = "no active physical uplink";
        return fail_res;
    }

    std::string last_reason = "no matching horizon";
    for (const auto& profile : profiles) {
        if (profile.spki_sha256.empty()) {
            last_reason = profile.name + ": missing spki_sha256 pin";
            continue;
        }

        const UplinkSnapshot* matched = nullptr;
        std::string eff_gw;
        std::string prof_reason = profile.name + ": local subnet mismatch";
        for (const auto& up : uplinks) {
            std::string cand_gw;
            std::string cand_reason;
            if (match_uplink(profile, up, cand_gw, cand_reason)) {
                matched = &up;
                eff_gw = std::move(cand_gw);
                break;
            }
            if (cand_reason.find("gateway mismatch") != std::string::npos ||
                prof_reason.find("subnet mismatch") != std::string::npos) {
                prof_reason = std::move(cand_reason);
            }
        }
        if (!matched) {
            last_reason = std::move(prof_reason);
            continue;
        }

        const std::string eff_host = profile.tls_host.empty() ? eff_gw : profile.tls_host;
        if (eff_host.empty() || !prober) {
            last_reason = profile.name + ": missing TLS probe target";
            continue;
        }
        const SpkiProbeResult pr = prober(eff_host, profile.tls_port, profile.tls_server_name, timeout_ms);
        if (!pr.ok) {
            last_reason = profile.name + ": TLS probe failed (" + pr.error + ")";
            continue;
        }

        const std::string observed = detail::lower_str(pr.spki_sha256_hex);
        bool pin_matched = false;
        for (const auto& pin : profile.spki_sha256) {
            if (detail::lower_str(pin) == observed) {
                pin_matched = true;
                break;
            }
        }
        if (!pin_matched) {
            last_reason = profile.name + ": SPKI pin mismatch";
            continue;
        }

        const auto gw4 = detail::normalize_ip(matched->gateway_v4);
        const auto gw6 = detail::normalize_ip(matched->gateway_v6);
        const bool is_primary = matched->is_primary_default &&
                                ((gw4 && *gw4 == eff_gw) || (gw6 && *gw6 == eff_gw));

        HorizonEvaluation ok_res;
        ok_res.trusted = true;
        ok_res.standby_home_gateway = auto_home_horizon && profile.standby_vpn && is_primary;
        ok_res.matched_horizon = profile.name;
        ok_res.local_zone = profile.local_zone;
        ok_res.local_dns_servers = profile.local_dns_servers;
        for (const auto& z : all_zones) {
            if (z != profile.local_zone) {
                ok_res.sealed_zones.push_back(z);
            }
        }
        ok_res.observed_spki_sha256 = observed;
        ok_res.reason = "verified";

        bool gw_in_dns = false;
        for (const auto& ds : profile.local_dns_servers) {
            const std::size_t cut = ds.find_first_of("@#");
            const auto norm_ds = detail::normalize_ip(
                (cut == std::string::npos) ? std::string_view(ds) : std::string_view(ds).substr(0, cut));
            if (norm_ds && *norm_ds == eff_gw) {
                gw_in_dns = true;
                break;
            }
        }
        if (is_primary && !eff_gw.empty() && eff_host == eff_gw && gw_in_dns) {
            ok_res.root_fallback_gateway = eff_gw;
        }
        return ok_res;
    }

    fail_res.reason = std::move(last_reason);
    return fail_res;
}

}  // namespace awgcore::horizon
