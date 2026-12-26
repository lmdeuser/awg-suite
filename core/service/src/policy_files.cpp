#include "service/runtime_bridge.hpp"
#include <arpa/inet.h>
#include <algorithm>
#include <charconv>
#include "policy/app_split.hpp"
#include "policy/config.hpp"
#include "policy/exceptions.hpp"
#include "policy/mode.hpp"
#include "policy/split_routes.hpp"

namespace awgcore::service {
namespace {

bool parse_v4_cidr(std::string_view raw, policy::Network& out) noexcept {
    const std::size_t slash = raw.find('/');
    const std::string_view addr_sv = (slash == std::string_view::npos) ? raw : raw.substr(0, slash);
    if (addr_sv.empty() || addr_sv.size() >= INET_ADDRSTRLEN) {
        return false;
    }
    char addr_buf[INET_ADDRSTRLEN]{};
    std::copy(addr_sv.begin(), addr_sv.end(), addr_buf);
    in_addr a4{};
    if (::inet_pton(AF_INET, addr_buf, &a4) != 1) {
        return false;
    }
    int pfx = 32;
    if (slash != std::string_view::npos) {
        const std::string_view ps = raw.substr(slash + 1);
        const auto [ptr, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), pfx, 10);
        if (ps.empty() || ec != std::errc{} || ptr != ps.data() + ps.size() || pfx < 0 || pfx > 32) {
            return false;
        }
    }
    const std::uint32_t mask = (pfx == 0) ? 0U : (0xFFFFFFFFU << (32 - pfx));
    out = {ntohl(a4.s_addr) & mask, mask};
    return true;
}

std::vector<policy::IpInterval> subtract_iv(
    const std::vector<policy::IpInterval>& current,
    policy::IpInterval cut) {
    std::vector<policy::IpInterval> out;
    out.reserve(current.size() + 1U);
    for (const auto& iv : current) {
        if (iv.last < cut.first || iv.first > cut.last) {
            out.push_back(iv);
            continue;
        }
        if (iv.first < cut.first) {
            out.push_back({iv.first, cut.first - 1U});
        }
        if (iv.last > cut.last) {
            out.push_back({cut.last + 1U, iv.last});
        }
    }
    return out;
}

}  // namespace

bool MutablePolicyDecider::apply_policy_files(
    std::string_view policy_conf,
    std::string_view direct_exceptions_conf,
    std::string_view app_split_conf,
    std::string_view split_mode,
    std::string_view split_routes_text,
    bool tunnel_active,
    bool horizon_trusted,
    bool horizon_standby_home_gateway,
    const std::function<std::optional<std::int32_t>(std::string_view)>& lookup_uid,
    std::string* error_out) {
    auto fail = [&](std::string msg) {
        if (error_out) {
            *error_out = std::move(msg);
        }
        return false;
    };

    const auto cfg_res = policy::parse_policy_conf(policy_conf);
    if (!cfg_res.ok) {
        return fail(cfg_res.error);
    }
    const auto exc_res = policy::parse_direct_exceptions(direct_exceptions_conf);
    if (!exc_res.ok) {
        return fail(exc_res.error);
    }
    const auto app_res = policy::parse_app_split(app_split_conf);
    if (!app_res.ok) {
        return fail(app_res.error);
    }

    policy::Rules prev;
    std::vector<policy::IpInterval> base_ru;
    bool prev_block_doh = false;
    bool prev_ru_bypass = true;
    {
        std::lock_guard<std::mutex> lock(mtx_);
        prev = rules_;
        prev_block_doh = block_client_doh_;
        prev_ru_bypass = ru_bypass_enabled_;
        base_ru = ru_intervals_;
    }

    const bool has_policy_conf = !policy_conf.empty();
    const bool has_app_conf = !app_split_conf.empty();
    const bool has_split_routes = !split_routes_text.empty();

    policy::EffectiveFlagsInput fi;
    fi.split_mode = split_mode;
    fi.policy_default_mode = has_policy_conf
        ? std::string_view(cfg_res.config.default_mode)
        : std::string_view(prev.default_vpn ? "vpn" : "direct");
    fi.policy_ru_bypass_enabled = has_policy_conf
        ? cfg_res.config.ru_bypass_enabled
        : prev_ru_bypass;
    fi.policy_kill_switch = has_policy_conf ? cfg_res.config.kill_switch : prev.kill_switch;
    fi.policy_auto_home_horizon = cfg_res.config.auto_home_horizon;
    fi.tunnel_active = tunnel_active;
    fi.horizon_trusted = horizon_trusted;
    fi.horizon_standby_home_gateway = horizon_standby_home_gateway;
    const auto eff = policy::compute_effective_flags(fi);

    const auto routes = policy::parse_profile_split_routes_text(split_routes_text, eff.default_mode);
    const auto resolved_apps = policy::resolve_app_rules_to_uids(app_res.rules, lookup_uid);

    policy::Rules next;
    next.tunnel_dns = prev.tunnel_dns;
    next.wan_dot = prev.wan_dot;
    next.horizon_dns = prev.horizon_dns;
    next.local = prev.local;
    next.domains = prev.domains;
    next.auto_ru_domains = prev.auto_ru_domains;
    if (!eff.ru_bypass) {
        base_ru.clear();
    }

    next.tunnel_active = tunnel_active;
    next.kill_switch = eff.kill_switch;
    next.bypass_lan = eff.bypass_lan;
    next.trusted_horizon = horizon_trusted;
    next.default_vpn = (eff.default_mode == "vpn");
    next.ru_tld_bypass = eff.ru_bypass && (has_policy_conf ? cfg_res.config.ru_tld_bypass : prev.ru_tld_bypass);
    next.apps = has_app_conf ? resolved_apps.rules : prev.apps;
    next.vpn_override = has_split_routes ? routes.extra_vpn_nets_v4 : prev.vpn_override;
    next.profile_split = has_split_routes ? routes.profile_split_nets_v4 : prev.profile_split;

    // Apply direct-exceptions.conf with ordered last-wins semantics over base RU intervals.
    std::vector<policy::IpInterval> direct_ivs = std::move(base_ru);
    std::vector<policy::IpInterval> vpn_ivs;
    for (const auto& net : next.vpn_override) {
        const std::uint32_t lo = net.base & net.mask;
        vpn_ivs.push_back({lo, lo | (~net.mask)});
    }
    for (const auto& entry : exc_res.entries) {
        if (entry.kind == policy::ExceptionKind::Cidr) {
            policy::Network net{};
            if (!parse_v4_cidr(entry.value, net)) {
                continue;
            }
            const policy::IpInterval iv{net.base, net.base | (~net.mask)};
            if (entry.direction == "direct") {
                vpn_ivs = subtract_iv(vpn_ivs, iv);
                direct_ivs.push_back(iv);
                direct_ivs = policy::coalesce_intervals(std::move(direct_ivs));
            } else if (entry.direction == "vpn") {
                direct_ivs = subtract_iv(direct_ivs, iv);
                vpn_ivs.push_back(iv);
                vpn_ivs = policy::coalesce_intervals(std::move(vpn_ivs));
            } else {
                direct_ivs = subtract_iv(direct_ivs, iv);
                vpn_ivs = subtract_iv(vpn_ivs, iv);
            }
        } else {
            std::erase_if(next.domains, [&](const policy::DomainRule& dr) {
                return dr.suffix == entry.value;
            });
            if (entry.direction == "direct") {
                next.domains.push_back({entry.value, ports::Direction::Direct});
            } else if (entry.direction == "vpn") {
                next.domains.push_back({entry.value, ports::Direction::Vpn});
            }
        }
    }

    next.direct_intervals = policy::coalesce_intervals(std::move(direct_ivs));
    next.vpn_override.clear();
    for (const auto& iv : policy::coalesce_intervals(std::move(vpn_ivs))) {
        std::uint64_t lo = iv.first;
        const std::uint64_t hi = iv.last;
        while (lo <= hi) {
            std::uint64_t sz = (lo == 0ULL) ? (1ULL << 32) : (lo & (~lo + 1ULL));
            const std::uint64_t rem = hi - lo + 1ULL;
            while (sz > rem) {
                sz >>= 1U;
            }
            const std::uint32_t mask = (sz == (1ULL << 32))
                ? 0U
                : static_cast<std::uint32_t>(~(sz - 1ULL));
            next.vpn_override.push_back({static_cast<std::uint32_t>(lo), mask});
            lo += sz;
        }
    }

    std::lock_guard<std::mutex> lock(mtx_);
    block_client_doh_ = has_policy_conf ? cfg_res.config.block_client_doh : prev_block_doh;
    ru_bypass_enabled_ = eff.ru_bypass;
    auto compiled = std::make_shared<const policy::PolicyEngine>(next);
    rules_ = std::move(next);
    engine_ = std::move(compiled);
    return true;
}

void MutablePolicyDecider::set_horizon_state(
    bool trusted,
    std::string_view local_zone,
    const std::vector<std::string>& local_dns_servers) {
    std::vector<std::uint32_t> dns_v4;
    for (const auto& raw : local_dns_servers) {
        const std::size_t cut = raw.find_first_of("@#");
        const std::string_view host = (cut == std::string::npos)
            ? std::string_view(raw)
            : std::string_view(raw).substr(0, cut);
        policy::Network net{};
        if (parse_v4_cidr(host, net) && net.mask == 0xFFFFFFFFU) {
            dns_v4.push_back(net.base);
        }
    }
    std::string clean_zone;
    while (!local_zone.empty() && local_zone.back() == '.') {
        local_zone.remove_suffix(1);
    }
    for (unsigned char c : local_zone) {
        clean_zone.push_back(static_cast<char>((c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c));
    }
    std::lock_guard<std::mutex> lock(mtx_);
    rules_.trusted_horizon = trusted;
    horizon_local_zone_ = trusted ? std::move(clean_zone) : std::string{};
    rules_.horizon_dns = trusted ? std::move(dns_v4) : std::vector<std::uint32_t>{};
    engine_ = std::make_shared<const policy::PolicyEngine>(rules_);
}

policy::Rules MutablePolicyDecider::snapshot_rules() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return rules_;
}

bool MutablePolicyDecider::has_app_rules() const noexcept {
    std::lock_guard<std::mutex> lock(mtx_);
    return !rules_.apps.empty() || !firewall_rules_.empty();
}

std::size_t MutablePolicyDecider::ru_interval_count() const noexcept {
    std::lock_guard<std::mutex> lock(mtx_);
    return ru_intervals_.size();
}

std::size_t MutablePolicyDecider::doh_endpoint_count() const noexcept {
    std::lock_guard<std::mutex> lock(mtx_);
    return doh_set_.size();
}

bool MutablePolicyDecider::block_client_doh() const noexcept {
    std::lock_guard<std::mutex> lock(mtx_);
    return block_client_doh_;
}

}  // namespace awgcore::service
