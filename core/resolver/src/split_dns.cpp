#include "resolver/split_dns.hpp"
#include <algorithm>
#include <arpa/inet.h>

namespace awgcore::resolver {
namespace {
constexpr bool is_ws(char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; }
std::string_view trim_ws(std::string_view s) noexcept {
    while (!s.empty() && is_ws(s.front())) s.remove_prefix(1);
    while (!s.empty() && is_ws(s.back())) s.remove_suffix(1);
    return s;
}
std::string ascii_lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) if (c >= 'A' && c <= 'Z') c = char(c + ('a' - 'A'));
    return out;
}
bool is_ip_literal(std::string_view s) noexcept {
    if (s.empty() || s.size() >= INET6_ADDRSTRLEN) return false;
    std::string buf(s); in_addr a4{}; in6_addr a6{};
    return inet_pton(AF_INET, buf.c_str(), &a4) == 1 || inet_pton(AF_INET6, buf.c_str(), &a6) == 1;
}
std::vector<std::string_view> split_tokens(std::string_view line) {
    std::vector<std::string_view> out;
    for (std::size_t i = 0; i < line.size();) {
        while (i < line.size() && (is_ws(line[i]) || line[i] == ',')) ++i;
        const std::size_t start = i;
        while (i < line.size() && !is_ws(line[i]) && line[i] != ',') ++i;
        if (i > start) out.push_back(line.substr(start, i - start));
    }
    return out;
}
SplitDnsParseResult fail(std::size_t ln, std::string_view m) { return {false, {}, "line " + std::to_string(ln) + ": " + std::string(m)}; }
}  // namespace

bool is_forbidden_split_zone(std::string_view zone) noexcept {
    return std::find(FORBIDDEN_SPLIT_ZONES.begin(), FORBIDDEN_SPLIT_ZONES.end(), zone) != FORBIDDEN_SPLIT_ZONES.end();
}
std::optional<std::string> normalize_split_domain(std::string_view value) {
    std::string_view raw = trim_ws(value);
    if (raw.empty() || raw.ends_with("..")) return std::nullopt;
    if (raw.back() == '.') raw.remove_suffix(1);
    if (raw.empty() || raw.size() > 253 || raw.front() == '-' || is_ip_literal(raw)) return std::nullopt;
    std::string out; out.reserve(raw.size());
    std::size_t labels = 0, pos = 0, last_start = 0;
    while (pos <= raw.size()) {
        const std::size_t dot = raw.find('.', pos), end = (dot == std::string_view::npos) ? raw.size() : dot, len = end - pos;
        if (len == 0 || len > 63 || raw[pos] == '-' || raw[end - 1] == '-') return std::nullopt;
        if (!out.empty()) out.push_back('.');
        last_start = out.size();
        for (std::size_t i = pos; i < end; ++i) {
            const char c = (raw[i] >= 'A' && raw[i] <= 'Z') ? char(raw[i] + ('a' - 'A')) : raw[i];
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return std::nullopt;
            out.push_back(c);
        }
        ++labels; if (dot == std::string_view::npos) break; pos = dot + 1;
    }
    if (labels < 2 || out[last_start] < 'a' || out[last_start] > 'z' || is_forbidden_split_zone(out)) return std::nullopt;
    return out;
}
SplitDnsParseResult parse_split_dns(std::string_view text) {
    SplitDnsConfig cfg; bool seen_upstreams = false; std::size_t pos = 0, line_no = 0;
    while (pos <= text.size()) {
        const std::size_t nl = text.find('\n', pos), end = (nl == std::string_view::npos) ? text.size() : nl;
        const std::string_view line = trim_ws(text.substr(pos, end - pos));
        ++line_no; pos = (nl == std::string_view::npos) ? text.size() + 1 : nl + 1;
        if (line.empty() || line.front() == '#') continue;
        const auto toks = split_tokens(line);
        if (toks.empty()) return fail(line_no, "invalid split-dns directive");
        const std::string key = ascii_lower(toks[0]);
        if (key == "upstreams") {
            if (seen_upstreams) return fail(line_no, "duplicate upstreams line");
            seen_upstreams = true;
            if (toks.size() == 1) { cfg.upstreams.clear(); continue; }
            if (toks.size() - 1 > 8) return fail(line_no, "upstreams must contain 1-8 servers");
            std::vector<std::string> seen_u;
            for (std::size_t i = 1; i < toks.size(); ++i) {
                auto u = parse_upstream_spec(toks[i]);
                if (!u) return fail(line_no, "invalid upstream");
                if (const std::string a = u->to_unbound_addr(); std::find(seen_u.begin(), seen_u.end(), a) == seen_u.end()) {
                    seen_u.push_back(a); cfg.upstreams.push_back(std::move(*u));
                }
            }
            continue;
        }
        std::string_view dom_tok;
        if (key == "domain") {
            if (toks.size() != 2) return fail(line_no, "expected 'domain HOSTNAME'");
            dom_tok = toks[1];
        } else if (toks.size() == 1) dom_tok = toks[0];
        else return fail(line_no, "invalid split-dns directive");
        auto dom = normalize_split_domain(dom_tok);
        if (!dom) return fail(line_no, "invalid or forbidden split-dns domain");
        if (std::find(cfg.domains.begin(), cfg.domains.end(), *dom) == cfg.domains.end()) cfg.domains.push_back(std::move(*dom));
    }
    if ((!seen_upstreams || cfg.upstreams.empty()) && !cfg.domains.empty())
        for (const auto spec : DEFAULT_SPLIT_UPSTREAMS) if (auto u = parse_upstream_spec(spec)) cfg.upstreams.push_back(std::move(*u));
    return {true, std::move(cfg), {}};
}
std::string render_split_dns_conf(const SplitDnsConfig& cfg) {
    std::string out = "# AmneziaWG targeted Split-DNS configuration.\n# Root zone '.' continues resolving via root DoT forwarder.\n";
    if (!cfg.upstreams.empty()) { out += "upstreams"; for (const auto& u : cfg.upstreams) out += " " + u.to_unbound_addr(); out += "\n"; }
    for (const auto& d : cfg.domains) out += d + "\n";
    return out;
}
std::string render_split_dns_include(const SplitDnsConfig& cfg, bool dot_enabled) {
    std::string out = "# Generated by nm-amneziawg-policyd. Do not edit manually.\n";
    if (cfg.domains.empty()) return out + "# No targeted Split-DNS domains configured.\n";
    if (cfg.upstreams.empty()) return out + "# No Split-DNS upstream servers configured.\n";
    const bool has_dot = dot_enabled && std::any_of(cfg.upstreams.begin(), cfg.upstreams.end(), [](const auto& u) { return u.is_dot(); });
    for (const auto& d : cfg.domains) {
        out += "forward-zone:\n    name: \"" + d + ".\"\n";
        if (has_dot) out += "    forward-tls-upstream: yes\n";
        for (const auto& u : cfg.upstreams)
            if (!has_dot || u.is_dot()) out += "    forward-addr: " + (has_dot ? u.to_unbound_addr() : u.to_plain_unbound_addr()) + "\n";
    }
    return out;
}
}  // namespace awgcore::resolver
