#include "service/runtime_bridge.hpp"
#include <arpa/inet.h>
#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <limits>
#include <utility>
#include <vector>
#include "resolver/learn.hpp"
#include "resolver/resolver.hpp"
namespace awgcore::service {
namespace {
using ports::Direction;
constexpr std::size_t kMaxLearnedIps = 65536;

std::string lower_trim(std::string_view sv, bool dots) {
    auto ws = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!sv.empty() && (ws(sv.front()) || (dots && sv.front() == '.'))) sv.remove_prefix(1);
    while (!sv.empty() && (ws(sv.back()) || (dots && sv.back() == '.'))) sv.remove_suffix(1);
    std::string o; o.reserve(sv.size());
    for (unsigned char ch : sv) o.push_back(static_cast<char>(std::tolower(ch)));
    return o;
}
bool suffix_match(std::string_view n, std::string_view z) noexcept {
    return !z.empty() && n.ends_with(z) && (n.size() == z.size() || n[n.size() - z.size() - 1] == '.');
}
bool parse_dir(std::string_view s, Direction& out) noexcept {
    const std::string l = lower_trim(s, false);
    if (l == "vpn") return (out = Direction::Vpn), true; else if (l == "direct") return (out = Direction::Direct), true;
    return l == "local" ? ((out = Direction::Local), true) : (l == "block" && ((out = Direction::Block), true));
}
const char* dir_name(Direction d) noexcept { return d == Direction::Local ? "local" : (d == Direction::Vpn ? "vpn" : (d == Direction::Block ? "block" : "direct")); }
bool parse_ipv4(std::string_view s, std::uint32_t& ip) noexcept {
    if (s.empty() || s.size() > 15 || s.find(':') != std::string_view::npos) return false;
    char buf[16]{}; std::copy(s.begin(), s.end(), buf); in_addr a4{}; return ::inet_pton(AF_INET, buf, &a4) == 1 && ((ip = ntohl(a4.s_addr)), true);
}
bool parse_cidr_v4(std::string_view raw, policy::Network& net) noexcept {
    const std::string t = lower_trim(raw, false); if (t.empty()) return false;
    const std::size_t sl = t.find('/'); int pfx = 32;
    if (sl != std::string_view::npos) {
        const std::string_view ps = std::string_view(t).substr(sl + 1); const auto [ptr, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), pfx, 10);
        if (ps.empty() || ec != std::errc{} || ptr != ps.data() + ps.size() || pfx < 0 || pfx > 32) return false;
    }
    std::uint32_t ip = 0; if (!parse_ipv4(std::string_view(t).substr(0, sl), ip)) return false;
    const std::uint32_t mask = pfx ? (0xFFFFFFFFU << (32 - pfx)) : 0U; return (net = {ip & mask, mask}), true;
}
struct JsonRd {
    std::string_view sv; std::size_t pos{0};
    void ws() noexcept { while (pos < sv.size() && (sv[pos] == ' ' || sv[pos] == '\t' || sv[pos] == '\r' || sv[pos] == '\n')) ++pos; }
    bool eat(char c) noexcept { return ws(), pos < sv.size() && sv[pos] == c && (++pos, true); }
    bool hex4(std::uint32_t& v) noexcept {
        if (pos + 4 > sv.size()) return false;
        v = 0;
        for (int k = 0; k < 4; ++k) {
            const char c = sv[pos++]; v <<= 4U;
            if (c >= '0' && c <= '9') v |= static_cast<std::uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<std::uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<std::uint32_t>(c - 'A' + 10);
            else return false;
        }
        return true;
    }
    bool str(std::string& o) {
        if (!eat('"')) return false;
        for (o.clear(); pos < sv.size();) {
            const unsigned char c = static_cast<unsigned char>(sv[pos++]);
            if (c == '"') return true; else if (c < 0x20U) return false;
            if (c != '\\') { o.push_back(static_cast<char>(c)); continue; }
            if (pos >= sv.size()) return false;
            const char e = sv[pos++];
            if (e == '"' || e == '\\' || e == '/') o.push_back(e);
            else if (e == 'n' || e == 'r' || e == 't' || e == 'b' || e == 'f') o.push_back(e == 'n' ? '\n' : (e == 'r' ? '\r' : (e == 't' ? '\t' : (e == 'b' ? '\b' : '\f'))));
            else if (e == 'u') {
                std::uint32_t cp = 0, lo = 0; if (!hex4(cp)) return false;
                if (cp >= 0xD800U && cp <= 0xDBFFU) {
                    if (pos + 2 > sv.size() || sv[pos] != '\\' || sv[pos + 1] != 'u') return false;
                    pos += 2; if (!hex4(lo) || lo < 0xDC00U || lo > 0xDFFFU) return false;
                    cp = 0x10000U + (((cp - 0xD800U) << 10U) | (lo - 0xDC00U));
                } else if (cp >= 0xDC00U && cp <= 0xDFFFU) return false;
                if (cp <= 0x7FU) o.push_back(static_cast<char>(cp));
                else if (cp <= 0x7FFU) { o.push_back(static_cast<char>(0xC0U | (cp >> 6U))); o.push_back(static_cast<char>(0x80U | (cp & 0x3FU))); }
                else if (cp <= 0xFFFFU) { o.push_back(static_cast<char>(0xE0U | (cp >> 12U))); o.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU))); o.push_back(static_cast<char>(0x80U | (cp & 0x3FU))); }
                else { o.push_back(static_cast<char>(0xF0U | (cp >> 18U))); o.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU))); o.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU))); o.push_back(static_cast<char>(0x80U | (cp & 0x3FU))); }
            }
            else return false;
        }
        return false;
    }
    bool bval(bool& out) noexcept { return ws(), (sv.substr(pos).starts_with("true") ? (pos += 4, out = true, true) : (sv.substr(pos).starts_with("false") && (pos += 5, out = false, true))); }
    bool ival(std::int64_t& out) noexcept {
        ws(); const std::size_t st = pos; if (pos < sv.size() && sv[pos] == '-') ++pos;
        if (pos >= sv.size() || (!(sv[pos] == '0' && (++pos, true)) && !(sv[pos] >= '1' && sv[pos] <= '9'))) return false;
        while (sv[st + (sv[st] == '-' ? 1 : 0)] != '0' && pos < sv.size() && sv[pos] >= '0' && sv[pos] <= '9') ++pos;
        const auto [ptr, ec] = std::from_chars(sv.data() + st, sv.data() + pos, out, 10);
        return ec == std::errc{} && ptr == sv.data() + pos;
    }
    bool skip(int d) {
        if (ws(), pos >= sv.size() || d > 16) return false;
        if (sv[pos] == '"') { std::string t; return str(t); }
        if (sv[pos] == '{' || sv[pos] == '[') {
            const bool is_obj = (sv[pos] == '{'); const char cl = is_obj ? '}' : ']'; ++pos;
            if (eat(cl)) return true;
            for (std::string k;;) { if ((is_obj && (!str(k) || !eat(':'))) || !skip(d + 1)) return false; if (!eat(',')) return eat(cl); }
        }
        bool b = false; std::int64_t iv = 0; return (sv.substr(pos).starts_with("null") && ((pos += 4), true)) || bval(b) || ival(iv);
    }
    bool obj(auto fn) { if (!eat('{')) return false; if (eat('}')) return true; for (std::string k;;) { if (!str(k) || !eat(':') || !fn(k)) return false; if (!eat(',')) return eat('}'); } }
    bool arr(auto fn) { if (ws(), sv.substr(pos).starts_with("null")) return pos += 4, true; if (!eat('[')) return false; if (eat(']')) return true; for (;;) { if (!fn()) return false; if (!eat(',')) return eat(']'); } }
};
void json_esc(std::string& o, std::string_view s) {
    static constexpr char kHex[] = "0123456789abcdef"; o.push_back('"');
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o.push_back('\\'); o.push_back(static_cast<char>(c)); }
        else if (c < 0x20U) { o += "\\u00"; o.push_back(kHex[(c >> 4U) & 0x0FU]); o.push_back(kHex[c & 0x0FU]); }
        else o.push_back(static_cast<char>(c));
    }
    o.push_back('"');
}
void record_hit(filter::DnsFilterEngine& f, ports::IClock& clk, std::int64_t t0, std::string_view qn, std::uint16_t qt, const filter::FilterDecision& d) noexcept {
    const std::int64_t t1 = clk.monotonic_ms(), rt = clk.realtime_ms(), now = (rt > 0) ? rt : t1;
    f.record_query(qn, qt, d, (t1 > t0) ? static_cast<std::uint32_t>((t1 - t0) * 1000) : 0U, now, (now >= 0) ? static_cast<int>((now / 3600000LL) % 24LL) : 0);
}
}  // namespace
MutablePolicyDecider::MutablePolicyDecider() noexcept
    : doh_set_(resolver::parse_doh_endpoints(resolver::default_doh_endpoints_text()).set),
      engine_(std::make_shared<const policy::PolicyEngine>(rules_)) {}
MutablePolicyDecider::MutablePolicyDecider(policy::Rules rules) noexcept
    : rules_(std::move(rules)),
      doh_set_(resolver::parse_doh_endpoints(resolver::default_doh_endpoints_text()).set),
      engine_(std::make_shared<const policy::PolicyEngine>(rules_)) {}
void MutablePolicyDecider::update_rules(policy::Rules rules) {
    std::lock_guard<std::mutex> l(mtx_);
    ru_bypass_enabled_ = rules.ru_tld_bypass;
    if (rules.ru_tld_bypass && rules.direct_intervals.empty() && !ru_intervals_.empty()) {
        rules.direct_intervals = ru_intervals_;
    }
    auto n = std::make_shared<const policy::PolicyEngine>(rules);
    rules_ = std::move(rules);
    engine_ = std::move(n);
}
bool MutablePolicyDecider::configure_from_json(std::string_view json_text) {
    JsonRd r{json_text, 0}; policy::Rules next;
    std::vector<policy::DomainRule> prev_domains;
    bool saw_domains = false;
    std::uint32_t tun_ipv4_u32 = 0;
    {
        std::lock_guard<std::mutex> lock(mtx_);
        next.tunnel_active = rules_.tunnel_active;
        next.tunnel_dns = rules_.tunnel_dns;
        next.wan_dot = rules_.wan_dot;
        next.horizon_dns = rules_.horizon_dns;
        next.auto_ru_domains = rules_.auto_ru_domains;
        next.vpn_ips = rules_.vpn_ips;
        next.direct_ips = rules_.direct_ips;
        next.ru_ips = rules_.ru_ips;
        prev_domains = rules_.domains;
    }
    auto parse_ip_list = [&](std::vector<std::uint32_t>& out) -> bool {
        out.clear();
        r.ws();
        if (r.pos < r.sv.size() && r.sv[r.pos] == '"') {
            std::string raw;
            if (!r.str(raw)) return false;
            for (std::size_t p = 0; p < raw.size();) {
                const std::size_t comma = raw.find(',', p);
                const std::string_view tok = (comma == std::string_view::npos)
                    ? std::string_view(raw).substr(p)
                    : std::string_view(raw).substr(p, comma - p);
                p = (comma == std::string_view::npos) ? raw.size() : (comma + 1U);
                const std::string t = lower_trim(tok, false);
                const std::string_view host = std::string_view(t).substr(0, t.find_first_of("@#"));
                std::uint32_t ip = 0;
                if (!host.empty() && parse_ipv4(host, ip)) out.push_back(ip);
            }
            return true;
        }
        return r.arr([&] {
            std::string s;
            if (!r.str(s)) return false;
            std::uint32_t ip = 0;
            if (parse_ipv4(lower_trim(s, false), ip)) out.push_back(ip);
            return true;
        });
    };
    const bool ok = r.obj([&](const std::string& k) {
        if (k == "tunnel_active") return r.bval(next.tunnel_active); else if (k == "kill_switch") return r.bval(next.kill_switch);
        else if (k == "bypass_lan") return r.bval(next.bypass_lan); else if (k == "trusted_horizon") return r.bval(next.trusted_horizon);
        else if (k == "ru_tld_bypass") return r.bval(next.ru_tld_bypass); else if (k == "default_vpn") return r.bval(next.default_vpn);
        if (k == "tunnel_dns") return parse_ip_list(next.tunnel_dns);
        if (k == "wan_dot") return parse_ip_list(next.wan_dot);
        if (k == "horizon_dns") return parse_ip_list(next.horizon_dns);
        if (k == "tun_ipv4") {
            std::string s;
            if (!r.str(s)) return false;
            (void)parse_ipv4(lower_trim(s, false), tun_ipv4_u32);
            return true;
        }
        if (k == "apps") return r.arr([&] {
            std::int64_t uid = 0; bool hu = false; std::string dir; Direction d{};
            if (!r.obj([&](const std::string& fk) { return fk == "uid" ? (hu = r.ival(uid)) : (fk == "dir" ? r.str(dir) : r.skip(0)); }) ||
                !hu || uid < std::numeric_limits<std::int32_t>::min() || uid > std::numeric_limits<std::int32_t>::max() || !parse_dir(dir, d)) return false;
            return next.apps.push_back({static_cast<std::int32_t>(uid), d}), true;
        });
        if (k == "domains") { saw_domains = true; return r.arr([&] {
            std::string suf, dir; Direction d{};
            if (!r.obj([&](const std::string& fk) { return fk == "suffix" ? r.str(suf) : (fk == "dir" ? r.str(dir) : r.skip(0)); })) return false;
            suf = lower_trim(suf, true); return !suf.empty() && parse_dir(dir, d) && (next.domains.push_back({std::move(suf), d}), true);
        }); }
        if (k == "cidrs") return r.arr([&] {
            std::string cidr, dir; policy::Network net{}; Direction d{};
            if (!r.obj([&](const std::string& fk) { return fk == "cidr" ? r.str(cidr) : (fk == "dir" ? r.str(dir) : r.skip(0)); }) ||
                !parse_cidr_v4(cidr, net) || !parse_dir(dir, d) || d == Direction::Block) return false;
            (d == Direction::Vpn ? next.vpn_override : (d == Direction::Direct ? next.direct : next.local)).push_back(net); return true;
        });
        return r.skip(0);
    });
    r.ws(); if (!ok || r.pos != json_text.size()) return false;
    if (!saw_domains) next.domains = std::move(prev_domains);
    else if (next.domains != prev_domains) { next.vpn_ips.clear(); next.direct_ips.clear(); }
    if (!next.ru_tld_bypass) { next.ru_ips.clear(); next.auto_ru_domains.clear(); }
    if (next.tunnel_active && next.tunnel_dns.empty()) next.tunnel_dns.push_back(0x01010101U);
    if (next.bypass_lan && next.local.empty()) {
        if (!next.tunnel_active) {
            next.local.push_back({0x0a000000U, 0xff000000U});  // 10.0.0.0/8
            next.local.push_back({0x64400000U, 0xffc00000U});  // 100.64.0.0/10
            next.local.push_back({0xac100000U, 0xfff00000U});  // 172.16.0.0/12
            next.local.push_back({0xc0a80000U, 0xffff0000U});  // 192.168.0.0/16
        } else {
            // Keep internal VPN subnets (10/8, 100.64/10, 172.16/12) inside the tunnel.
            const policy::Network net192{0xc0a80000U, 0xffff0000U};
            const bool tun_in_192 = (tun_ipv4_u32 != 0U && net192.contains(tun_ipv4_u32)) ||
                std::any_of(next.tunnel_dns.begin(), next.tunnel_dns.end(),
                            [&](std::uint32_t ip) { return net192.contains(ip); });
            if (!tun_in_192) next.local.push_back(net192);
        }
    }
    update_rules(std::move(next)); return true;
}
void MutablePolicyDecider::set_horizon_trusted(bool trusted) {
    std::lock_guard<std::mutex> lock(mtx_); if (rules_.trusted_horizon == trusted) return;
    rules_.trusted_horizon = trusted; engine_ = std::make_shared<const policy::PolicyEngine>(rules_);
}
void MutablePolicyDecider::set_block_client_doh(bool enabled) noexcept {
    std::lock_guard<std::mutex> lock(mtx_);
    block_client_doh_ = enabled;
}
void MutablePolicyDecider::set_pause_passthrough(bool enabled) noexcept {
    std::lock_guard<std::mutex> lock(mtx_);
    pause_clock_ = nullptr;
    pause_until_mono_ms_ = enabled ? std::numeric_limits<std::int64_t>::max() : 0;
}
void MutablePolicyDecider::set_pause_until_mono_ms(std::int64_t deadline_mono_ms, const ports::IClock* clock) noexcept {
    std::lock_guard<std::mutex> lock(mtx_);
    pause_clock_ = clock;
    pause_until_mono_ms_ = deadline_mono_ms > 0 ? deadline_mono_ms : 0;
}
bool MutablePolicyDecider::is_pause_active() const noexcept {
    std::int64_t deadline = 0;
    const ports::IClock* clk = nullptr;
    {
        std::lock_guard<std::mutex> lock(mtx_);
        deadline = pause_until_mono_ms_;
        clk = pause_clock_;
    }
    if (deadline <= 0) return false;
    if (deadline == std::numeric_limits<std::int64_t>::max()) return true;
    const std::int64_t now = clk != nullptr
        ? clk->monotonic_ms()
        : std::chrono::duration_cast<std::chrono::milliseconds>(
              std::chrono::steady_clock::now().time_since_epoch()).count();
    return now < deadline;
}
void MutablePolicyDecider::set_firewall_rules(std::vector<policy::AppFirewallRule> rules) {
    std::lock_guard<std::mutex> lock(mtx_);
    firewall_rules_ = std::move(rules);
}
void MutablePolicyDecider::set_net_transport(policy::NetTransport transport) noexcept {
    std::lock_guard<std::mutex> lock(mtx_);
    net_transport_ = transport;
}
std::size_t MutablePolicyDecider::firewall_rule_count() const noexcept {
    std::lock_guard<std::mutex> lock(mtx_);
    return firewall_rules_.size();
}
std::size_t MutablePolicyDecider::set_ru_intervals(std::vector<policy::IpInterval> intervals) {
    auto merged = policy::coalesce_intervals(std::move(intervals));
    const std::size_t count = merged.size();
    std::lock_guard<std::mutex> lock(mtx_);
    ru_intervals_ = std::move(merged);
    if (rules_.ru_tld_bypass) {
        rules_.direct_intervals = ru_intervals_;
        engine_ = std::make_shared<const policy::PolicyEngine>(rules_);
    }
    return count;
}
std::string MutablePolicyDecider::auto_ru_domains_json() const {
    std::vector<std::string> copy;
    { std::lock_guard<std::mutex> lock(mtx_); copy = rules_.auto_ru_domains; }
    std::string out = "[";
    for (std::size_t i = 0; i < copy.size(); ++i) {
        if (i > 0) out.push_back(',');
        json_esc(out, copy[i]);
    }
    out.push_back(']');
    return out;
}
bool MutablePolicyDecider::should_resolve_direct(std::string_view qname) const noexcept {
    const std::string dom = lower_trim(qname, true);
    if (dom.empty()) return false;
    std::lock_guard<std::mutex> lock(mtx_);
    if (!rules_.tunnel_active) return false;
    if (rules_.trusted_horizon && !horizon_local_zone_.empty() &&
        !rules_.horizon_dns.empty() && suffix_match(dom, horizon_local_zone_)) {
        return true;
    }
    const policy::DomainRule* best = nullptr;
    for (const auto& e : rules_.domains) {
        if ((!best || e.suffix.size() > best->suffix.size()) && suffix_match(dom, e.suffix)) best = &e;
    }
    if (best) return best->direction == Direction::Direct;
    if (!rules_.ru_tld_bypass) return false;
    if (suffix_match(dom, "ru") || suffix_match(dom, "su") || suffix_match(dom, "xn--p1ai")) return true;
    for (const auto& a : rules_.auto_ru_domains) {
        if (suffix_match(dom, a)) return true;
    }
    return false;
}
void MutablePolicyDecider::learn_answer(std::string_view qname, std::span<const std::uint8_t> reply_wire) {
    if (qname.empty() || reply_wire.size() < 12) return;
    const auto ext = resolver::extract_ips_from_wire(reply_wire); if (ext.ips.empty()) return;
    std::lock_guard<std::mutex> lock(mtx_); bool changed = false;
    for (const auto& ip : ext.ips) {
        if (ip.family != 4 || !resolver::is_routable_domain_ip(ip)) continue;
        const std::size_t before = rules_.vpn_ips.size() + rules_.direct_ips.size() + rules_.ru_ips.size() + rules_.auto_ru_domains.size();
        if (rules_.vpn_ips.size() + rules_.direct_ips.size() + rules_.ru_ips.size() >= kMaxLearnedIps) break;
        rules_.learn(qname, ip.v4_host());
        const std::size_t after = rules_.vpn_ips.size() + rules_.direct_ips.size() + rules_.ru_ips.size() + rules_.auto_ru_domains.size();
        if (after != before) changed = true;
    }
    if (changed) engine_ = std::make_shared<const policy::PolicyEngine>(rules_);
}
ports::Decision MutablePolicyDecider::decide(const ports::FlowKey& flow) const noexcept {
    std::shared_ptr<const policy::PolicyEngine> eng;
    bool ks_offline = false;
    bool pause_pass = false;
    bool block_doh = false;
    bool hit_doh = false;
    std::optional<ports::Decision> fw_dec;
    {
        std::lock_guard<std::mutex> lock(mtx_);
        eng = engine_;
        ks_offline = rules_.kill_switch && !rules_.tunnel_active;
        if (pause_until_mono_ms_ == std::numeric_limits<std::int64_t>::max()) {
            pause_pass = true;
        } else if (pause_until_mono_ms_ > 0) {
            const std::int64_t now = pause_clock_ != nullptr
                ? pause_clock_->monotonic_ms()
                : std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::steady_clock::now().time_since_epoch()).count();
            pause_pass = now < pause_until_mono_ms_;
        }
        block_doh = block_client_doh_;
        if (block_doh && (flow.proto == ports::Proto::Tcp || flow.proto == ports::Proto::Udp) &&
            (flow.dst_port == 443U || flow.dst_port == 853U)) {
            hit_doh = doh_set_.contains(flow.dst_ipv4);
        }
        if (flow.uid >= 0 && !firewall_rules_.empty()) {
            fw_dec = policy::evaluate_app_firewall(firewall_rules_, flow.uid, net_transport_);
        }
    }
    const auto dec = eng->decide(flow);
    const std::string_view rl(dec.rule);
    const bool own_dns = (rl == "own_upstream_dot" || rl == "tunnel_internal_dns");
    if (fw_dec.has_value() && fw_dec->dir == Direction::Block && dec.dir != Direction::Local && !own_dns) {
        return *fw_dec;
    }
    if (ks_offline && !pause_pass && dec.dir != Direction::Local && !own_dns) {
        return {Direction::Block, "kill_switch_block"};
    }
    if (block_doh && hit_doh && dec.dir != Direction::Local && !own_dns) {
        return {Direction::Block, "client_doh_block"};
    }
    if (pause_pass && dec.dir != Direction::Local && !own_dns) {
        return {Direction::Direct, "pause_passthrough"};
    }
    if (fw_dec.has_value() && dec.dir != Direction::Local && !own_dns) {
        return *fw_dec;
    }
    return dec;
}
std::string MutablePolicyDecider::explain_json(std::string_view domain_or_ip, std::uint16_t dst_port,
                                               ports::Proto proto, std::int32_t uid, const filter::DnsFilterEngine* filter) const {
    policy::Rules r;
    std::shared_ptr<const policy::PolicyEngine> eng;
    bool block_doh = false;
    bool hit_doh = false;
    bool pause_pass = false;
    std::optional<ports::Decision> fw_dec;
    std::uint32_t ip = 0;
    const std::string trimmed = lower_trim(domain_or_ip, false);
    const bool is_ip = parse_ipv4(trimmed, ip);
    {
        std::lock_guard<std::mutex> lock(mtx_);
        r = rules_;
        eng = engine_;
        block_doh = block_client_doh_;
        if (pause_until_mono_ms_ == std::numeric_limits<std::int64_t>::max()) {
            pause_pass = true;
        } else if (pause_until_mono_ms_ > 0) {
            const std::int64_t now = pause_clock_ != nullptr
                ? pause_clock_->monotonic_ms()
                : std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::steady_clock::now().time_since_epoch()).count();
            pause_pass = now < pause_until_mono_ms_;
        }
        if (is_ip && block_doh && (proto == ports::Proto::Tcp || proto == ports::Proto::Udp) &&
            (dst_port == 443U || dst_port == 853U)) {
            hit_doh = doh_set_.contains(ip);
        }
        if (uid >= 0 && !firewall_rules_.empty()) {
            fw_dec = policy::evaluate_app_firewall(firewall_rules_, uid, net_transport_);
        }
    }
    std::string_view f_act = "none"; std::string f_rule; ports::Decision dec{Direction::Direct, "default_mode_direct"};
    if (!is_ip && filter != nullptr) {
        if (!filter->enabled()) f_act = "disabled";
        else {
            const auto fd = filter->evaluate_query(trimmed, 1); f_rule = fd.rule_text;
            if (fd.is_blocked()) { f_act = "block"; dec = {Direction::Block, "dns_filter_block"}; }
            else f_act = fd.is_rewritten() ? "rewrite" : "allow";
        }
    }
    if (is_ip) dec = eng->decide({ip, dst_port, proto, uid});
    else if (dec.dir != Direction::Block) {
        const std::string dom = lower_trim(domain_or_ip, true); bool hit = false;
        if (uid >= 0) for (const auto& a : r.apps) if (a.uid == uid) { dec = {a.direction, "app_split"}; hit = true; break; }
        if (!hit && !dom.empty()) {
            const policy::DomainRule* best = nullptr;
            for (const auto& e : r.domains) if ((!best || e.suffix.size() > best->suffix.size()) && suffix_match(dom, e.suffix)) best = &e;
            if (best) { dec = {best->direction, "domain_rule"}; hit = true; }
            else if (r.ru_tld_bypass && (suffix_match(dom, "ru") || suffix_match(dom, "su") || suffix_match(dom, "xn--p1ai"))) { dec = {Direction::Direct, "ru_tld_domains"}; hit = true; }
        }
        if (!hit) dec = eng->decide({0U, dst_port, proto, uid});
    }
    const bool own_dns = (std::string_view(dec.rule) == "own_upstream_dot" || std::string_view(dec.rule) == "tunnel_internal_dns");
    const bool dns_blk = (std::string_view(dec.rule) == "dns_filter_block");
    if (fw_dec.has_value() && fw_dec->dir == Direction::Block && dec.dir != Direction::Local && !own_dns && !dns_blk) {
        dec = *fw_dec;
    } else if (r.kill_switch && !r.tunnel_active && !pause_pass && dec.dir != Direction::Local && !own_dns && !dns_blk) {
        dec = {Direction::Block, "kill_switch_block"};
    } else if (block_doh && hit_doh && dec.dir != Direction::Local && !own_dns && !dns_blk) {
        dec = {Direction::Block, "client_doh_block"};
    } else if (pause_pass && dec.dir != Direction::Local && !own_dns && !dns_blk) {
        dec = {Direction::Direct, "pause_passthrough"};
    } else if (fw_dec.has_value() && dec.dir != Direction::Local && !own_dns && !dns_blk) {
        dec = *fw_dec;
    }
    std::string out = "{\"target\":"; json_esc(out, domain_or_ip); out += ",\"is_ip\":"; out += (is_ip ? "true" : "false"); out += ",\"direction\":"; json_esc(out, dir_name(dec.dir));
    out += ",\"rule\":"; json_esc(out, dec.rule); out += ",\"tunnel_active\":"; out += (r.tunnel_active ? "true" : "false"); out += ",\"kill_switch\":"; out += (r.kill_switch ? "true" : "false");
    out += ",\"trusted_horizon\":"; out += (r.trusted_horizon ? "true" : "false"); out += ",\"filter_action\":"; json_esc(out, f_act); out += ",\"filter_rule\":"; json_esc(out, f_rule);
    return out + ",\"dst_port\":" + std::to_string(dst_port) + ",\"uid\":" + std::to_string(uid) + "}";
}
FilteredAsyncResolver::FilteredAsyncResolver(ports::IAsyncResolver& upstream, filter::DnsFilterEngine& filter,
                                             ports::IClock& clock, MutablePolicyDecider* policy, std::uint32_t block_ttl) noexcept
    : upstream_(upstream), filter_(filter), clock_(clock), policy_(policy), block_ttl_(block_ttl > 0 ? block_ttl : 60U) {}
FilteredAsyncResolver::~FilteredAsyncResolver() = default;
bool FilteredAsyncResolver::resolve_wire_async(std::span<const std::uint8_t> query, WireCb cb) noexcept {
    if (query.size() < 12) { if (cb) cb({}); return false; }
    const std::int64_t t0 = clock_.monotonic_ms(); auto qv = resolver::parse_dns_query(query); filter::FilterDecision pre;
    if (qv.has_value() && filter_.enabled()) {
        pre = filter_.evaluate_query(qv->qname, qv->qtype);
        if (pre.is_blocked() || (pre.is_rewritten() && !pre.rewrite_cname.has_value())) {
            auto rep = pre.is_blocked() ? filter::DnsFilterEngine::build_block_reply(query, block_ttl_)
                                        : filter::DnsFilterEngine::build_rewrite_reply(query, pre);
            record_hit(filter_, clock_, t0, qv->qname, qv->qtype, pre); if (cb) cb(std::move(rep)); return true;
        }
        if (pre.is_rewritten() && pre.rewrite_cname.has_value()) {
            if (qv->qtype == 5U) {
                pre.rewrite_rrs.push_back({5U, block_ttl_, *pre.rewrite_cname});
                auto rep = filter::DnsFilterEngine::build_rewrite_reply(query, pre);
                record_hit(filter_, clock_, t0, qv->qname, qv->qtype, pre); if (cb) cb(std::move(rep)); return true;
            }
            auto uq = filter::DnsFilterEngine::build_cname_target_query(query, *pre.rewrite_cname);
            if (!uq.empty()) {
                std::vector<std::uint8_t> qcopy(query.begin(), query.end()); std::weak_ptr<int> weak = alive_;
                return upstream_.resolve_wire_async(uq, [weak, this, qcopy = std::move(qcopy), qv = std::move(qv), pre = std::move(pre), t0, cb = std::move(cb)](std::vector<std::uint8_t> rep) mutable {
                    if (!rep.empty()) rep = filter::DnsFilterEngine::merge_cname_rewrite_reply(qcopy, *pre.rewrite_cname, rep, block_ttl_);
                    if (!weak.expired() && qv.has_value()) {
                        if (policy_ != nullptr && !rep.empty()) policy_->learn_answer(qv->qname, rep);
                        if (filter_.enabled()) record_hit(filter_, clock_, t0, qv->qname, qv->qtype, pre);
                    }
                    if (cb) cb(std::move(rep));
                });
            }
        }
    }
    std::vector<std::uint8_t> qcopy(query.begin(), query.end()); std::weak_ptr<int> weak = alive_;
    return upstream_.resolve_wire_async(query, [weak, this, qcopy = std::move(qcopy), qv = std::move(qv), pre = std::move(pre), t0, cb = std::move(cb)](std::vector<std::uint8_t> rep) mutable {
        if (weak.expired()) { if (cb) cb(std::move(rep)); return; }
        if (qv.has_value()) {
            if (filter_.enabled() && !rep.empty()) {
                const auto cnames = filter::DnsFilterEngine::extract_response_cnames(rep);
                const auto cdec = cnames.empty() ? filter::FilterDecision{} : filter_.evaluate_cname_chain(cnames, qv->qtype);
                if (cdec.is_blocked()) {
                    auto brep = filter::DnsFilterEngine::build_block_reply(qcopy, block_ttl_);
                    record_hit(filter_, clock_, t0, qv->qname, qv->qtype, cdec); if (cb) cb(std::move(brep)); return;
                }
            }
            if (policy_ != nullptr && !rep.empty()) policy_->learn_answer(qv->qname, rep);
            if (filter_.enabled()) record_hit(filter_, clock_, t0, qv->qname, qv->qtype, pre);
        }
        if (cb) cb(std::move(rep));
    });
}
}  // namespace awgcore::service
