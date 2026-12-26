#include "awg/double_vpn.hpp"
#include <algorithm>
#include <cctype>
#include <cstring>

namespace awgcore::awg {
namespace {

bool is_hex64(std::string_view sv) noexcept {
    if (sv.size() != 64U) return false;
    for (char c : sv) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

std::string lower_ascii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (unsigned char c : sv) out.push_back(static_cast<char>(std::tolower(c)));
    return out;
}

bool has_ctrl(std::string_view sv) noexcept {
    for (unsigned char c : sv) if (c < 0x20U || c == 0x7FU) return true;
    return false;
}

void wipe_str(std::string& s) noexcept {
    volatile char* p = s.data();
    for (std::size_t i = 0; i < s.size(); ++i) p[i] = 0;
    s.clear();
}

struct ParsedHopUapi {
    std::string priv_hex;
    std::string pub_hex;
    std::string endpoint;
};

bool parse_hop_uapi(std::string_view uapi, ParsedHopUapi& out) {
    if (uapi.empty() || uapi.size() > 65536U) return false;
    std::size_t pos = 0;
    while (pos < uapi.size()) {
        const std::size_t nl = uapi.find('\n', pos);
        std::string_view line = (nl == std::string_view::npos) ? uapi.substr(pos) : uapi.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? uapi.size() : nl + 1U;
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        const std::size_t eq = line.find('=');
        if (eq == std::string_view::npos) continue;
        const std::string_view k = line.substr(0U, eq);
        const std::string_view v = line.substr(eq + 1U);
        if (k == "private_key") { wipe_str(out.priv_hex); out.priv_hex = lower_ascii(v); }
        else if (k == "public_key") out.pub_hex = lower_ascii(v);
        else if (k == "endpoint") out.endpoint = std::string(v);
    }
    return is_hex64(out.priv_hex) && is_hex64(out.pub_hex) && !out.endpoint.empty() &&
           out.endpoint.find(':') != std::string::npos && !has_ctrl(out.endpoint);
}

void json_esc(std::string& out, std::string_view s) {
    static constexpr char kHex[] = "0123456789abcdef";
    out.push_back('"');
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { out.push_back('\\'); out.push_back(static_cast<char>(c)); }
        else if (c < 0x20U) { out += "\\u00"; out.push_back(kHex[(c >> 4U) & 0x0FU]); out.push_back(kHex[c & 0x0FU]); }
        else out.push_back(static_cast<char>(c));
    }
    out.push_back('"');
}

}  // namespace

DoubleVpnPlan plan_double_vpn(
    std::string_view hop1_uapi,
    std::string_view hop2_uapi,
    std::uint16_t hop1_mtu_in,
    std::string_view hop1_country,
    std::string_view hop2_country) {
    DoubleVpnPlan plan;
    ParsedHopUapi h1, h2;
    const bool ok1 = parse_hop_uapi(hop1_uapi, h1);
    const bool ok2 = parse_hop_uapi(hop2_uapi, h2);
    if (!ok1 || !ok2) {
        wipe_str(h1.priv_hex);
        wipe_str(h2.priv_hex);
        plan.error = !ok1 ? "invalid_hop1_uapi" : "invalid_hop2_uapi";
        return plan;
    }
    const bool same_key = (h1.priv_hex == h2.priv_hex);
    const bool same_ep = (h1.endpoint == h2.endpoint);
    wipe_str(h1.priv_hex);
    wipe_str(h2.priv_hex);
    if (same_key) {
        plan.error = "shared_hop_private_key";
        return plan;
    }
    if (same_ep) {
        plan.error = "identical_hop_endpoints";
        return plan;
    }
    const std::uint16_t outer_mtu = std::clamp<std::uint16_t>(hop1_mtu_in == 0U ? kDefaultOuterMtu : hop1_mtu_in, 576U, 1420U);
    const std::uint16_t inner_mtu = (outer_mtu > kMinInnerMtu + kDoubleVpnOverhead)
        ? static_cast<std::uint16_t>(outer_mtu - kDoubleVpnOverhead)
        : kMinInnerMtu;
    const std::uint16_t inner_mss = (inner_mtu > 576U) ? static_cast<std::uint16_t>(inner_mtu - 40U) : 536U;

    plan.ok = true;
    plan.hop1_mtu = outer_mtu;
    plan.hop2_inner_mtu = inner_mtu;
    plan.inner_mss_clamp = inner_mss;
    plan.hop1_country = std::string(hop1_country);
    plan.hop2_country = std::string(hop2_country);
    plan.hop1_endpoint = std::move(h1.endpoint);
    plan.hop2_endpoint = std::move(h2.endpoint);
    plan.dual_keys_distinct = true;
    return plan;
}

DoubleVpnRevocationPlan build_double_vpn_revocation_plan(const DoubleVpnPlan& plan) {
    DoubleVpnRevocationPlan rev;
    if (!plan.hop2_country.empty()) rev.countries_to_revoke.push_back(plan.hop2_country);
    if (!plan.hop1_country.empty() && plan.hop1_country != plan.hop2_country) {
        rev.countries_to_revoke.push_back(plan.hop1_country);
    }
    rev.teardown_steps = {"hop2_down", "hop1_down", "revoke_hop2_key", "revoke_hop1_key", "zero_secrets"};
    rev.clear_cached_configs = true;
    return rev;
}

std::string double_vpn_plan_to_json(const DoubleVpnPlan& p) {
    std::string out = "{\"ok\":";
    out += (p.ok ? "true" : "false");
    out += ",\"error\":"; json_esc(out, p.error);
    out += ",\"hop1_mtu\":" + std::to_string(p.hop1_mtu);
    out += ",\"hop2_inner_mtu\":" + std::to_string(p.hop2_inner_mtu);
    out += ",\"inner_mss_clamp\":" + std::to_string(p.inner_mss_clamp);
    out += ",\"hop1_country\":"; json_esc(out, p.hop1_country);
    out += ",\"hop2_country\":"; json_esc(out, p.hop2_country);
    out += ",\"hop1_endpoint\":"; json_esc(out, p.hop1_endpoint);
    out += ",\"hop2_endpoint\":"; json_esc(out, p.hop2_endpoint);
    out += ",\"dual_keys_distinct\":"; out += (p.dual_keys_distinct ? "true" : "false");
    out.push_back('}');
    return out;
}

}  // namespace awgcore::awg
