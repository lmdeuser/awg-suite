#include "bootstrap/dot_bootstrap.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace awgcore::bootstrap {
namespace {
std::atomic<std::uint64_t> g_seq{0};
constexpr bool is_ws(char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
std::string_view trim_ws(std::string_view s) noexcept { while (!s.empty() && is_ws(s.front())) s.remove_prefix(1); while (!s.empty() && is_ws(s.back())) s.remove_suffix(1); return s; }
struct ParsedIp { int fam{0}; std::uint32_t v4{0}; std::array<std::uint8_t, 16> v6{}; std::string str; };
std::optional<ParsedIp> parse_ip(std::string_view s) {
    if (s.empty() || s.size() >= INET6_ADDRSTRLEN) return std::nullopt;
    std::string buf(s); ParsedIp p; in_addr a4{}; in6_addr a6{}; char out[INET6_ADDRSTRLEN]{};
    if (inet_pton(AF_INET, buf.c_str(), &a4) == 1 && inet_ntop(AF_INET, &a4, out, sizeof(out))) return ParsedIp{AF_INET, ntohl(a4.s_addr), {}, out};
    if (inet_pton(AF_INET6, buf.c_str(), &a6) == 1 && inet_ntop(AF_INET6, &a6, out, sizeof(out))) { p.fam = AF_INET6; std::memcpy(p.v6.data(), a6.s6_addr, 16); p.str = out; return p; }
    return std::nullopt;
}
bool is_routable_ip(const ParsedIp& p) noexcept {
    if (p.fam == AF_INET) { const std::uint32_t u = p.v4; return (u >> 24) != 0U && (u & 0xFF000000U) != 0x7F000000U && (u & 0xFFFF0000U) != 0xA9FE0000U && (u & 0xF0000000U) != 0xE0000000U && (u & 0xF0000000U) != 0xF0000000U; }
    bool z15 = true; for (std::size_t i = 0; i < 15; ++i) z15 &= (p.v6[i] == 0);
    return !(z15 && (p.v6[15] == 0 || p.v6[15] == 1)) && !(p.v6[0] == 0xFE && (p.v6[1] & 0xC0U) == 0x80U) && p.v6[0] != 0xFF;
}
std::vector<std::string> filter_ips(const std::vector<std::string>& in, bool allow_v6 = true) {
    std::vector<std::string> out;
    for (const auto& raw : in) if (auto p = parse_ip(raw); p && is_routable_ip(*p) && (allow_v6 || p->fam == AF_INET) && std::find(out.begin(), out.end(), p->str) == out.end()) out.push_back(std::move(p->str));
    return out;
}
struct DotTarget { ParsedIp ip; std::uint16_t port{DEFAULT_DOT_PORT}; std::string sni; };
std::optional<DotTarget> parse_dot_target(std::string_view raw, std::uint16_t def_port, std::string_view def_sni) {
    raw = trim_ws(raw); if (raw.empty()) return std::nullopt;
    const auto hash = raw.find('#'), at = raw.substr(0, hash).find('@');
    const std::string_view sni_part = (hash == std::string_view::npos) ? std::string_view{} : trim_ws(raw.substr(hash + 1)), base = raw.substr(0, hash);
    std::uint16_t port = def_port;
    if (at != std::string_view::npos) {
        const std::string_view pr = trim_ws(base.substr(at + 1)); std::uint32_t v = 0; if (pr.empty() || pr.size() > 5) return std::nullopt;
        for (char c : pr) { if (c < '0' || c > '9') return std::nullopt; v = v * 10U + std::uint32_t(c - '0'); }
        if (v < 1 || v > 65535) return std::nullopt; else port = static_cast<std::uint16_t>(v);
    }
    std::string_view hp = trim_ws(base.substr(0, at));
    if (hp.size() > 2 && hp.front() == '[' && hp.back() == ']') hp = hp.substr(1, hp.size() - 2);
    auto ip = parse_ip(hp); if (!ip) return std::nullopt;
    std::string sni = !def_sni.empty() ? std::string(def_sni) : (!sni_part.empty() ? std::string(sni_part) : std::string(default_dot_sni(ip->str)));
    return DotTarget{std::move(*ip), port, sni.empty() ? ip->str : std::move(sni)};
}
bool read_dns_name(std::span<const std::uint8_t> pkt, std::size_t pos, std::string* out, std::size_t& next_off) {
    if (out) out->clear(); std::size_t jumps = 0; bool jumped = false; next_off = 0;
    while (pos < pkt.size()) {
        const std::uint8_t len = pkt[pos];
        if (len == 0) { if (!jumped) next_off = pos + 1; return true; }
        if ((len & 0xC0U) == 0xC0U) { if (pos + 1 >= pkt.size() || ++jumps > 16U) return false; if (!jumped) { next_off = pos + 2; jumped = true; } pos = (std::size_t{len & 0x3FU} << 8) | pkt[pos + 1]; continue; }
        if ((len & 0xC0U) != 0 || pos + 1U + len > pkt.size()) return false;
        if (out) { if (!out->empty()) out->push_back('.'); for (std::size_t i = pos + 1; i < pos + 1U + len; ++i) { if (pkt[i] >= 0x80U) return false; const char c = static_cast<char>(pkt[i]); out->push_back((c >= 'A' && c <= 'Z') ? char(c + ('a' - 'A')) : c); } }
        pos += 1U + len;
    }
    return false;
}
constexpr std::uint16_t u16(std::span<const std::uint8_t> b, std::size_t o) noexcept { return std::uint16_t((std::uint16_t{b[o]} << 8) | b[o + 1]); }
struct FdGuard { int fd{-1}; ~FdGuard() { if (fd >= 0) ::close(fd); } };
struct SslCtxGuard { SSL_CTX* p{nullptr}; ~SslCtxGuard() { if (p) SSL_CTX_free(p); } };
struct SslGuard { SSL* p{nullptr}; ~SslGuard() { if (p) SSL_free(p); } };
std::int64_t now_ms() noexcept { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
bool wait_poll(int fd, short ev, std::int64_t dl) noexcept {
    for (std::int64_t rem; (rem = dl - now_ms()) > 0;) { pollfd pfd{fd, ev, 0}; const int rc = ::poll(&pfd, 1, static_cast<int>(rem)); if (!(rc < 0 && errno == EINTR)) return rc > 0 && (pfd.revents & (ev | POLLERR | POLLHUP)) != 0; }
    return false;
}
bool tls_step(SSL* ssl, int fd, int rc, std::int64_t dl) noexcept { const int e = SSL_get_error(ssl, rc); return (e == SSL_ERROR_WANT_READ) ? wait_poll(fd, POLLIN, dl) : (e == SSL_ERROR_WANT_WRITE && wait_poll(fd, POLLOUT, dl)); }
bool tls_rw(SSL* ssl, int fd, std::uint8_t* buf, std::size_t len, bool wr, std::int64_t dl) noexcept {
    for (std::size_t off = 0; off < len;) { const int n = wr ? SSL_write(ssl, buf + off, static_cast<int>(len - off)) : SSL_read(ssl, buf + off, static_cast<int>(len - off)); if (n > 0) off += static_cast<std::size_t>(n); else if (!tls_step(ssl, fd, n, dl)) return false; }
    return true;
}
std::vector<std::string> os_getaddrinfo(std::string_view host, bool dv6) {
    std::vector<std::string> out; std::string h(host);
    for (int fam : {AF_INET, dv6 ? AF_UNSPEC : AF_INET6}) {
        if (fam == AF_UNSPEC) break;
        addrinfo hints{}; hints.ai_family = fam; hints.ai_socktype = SOCK_STREAM; addrinfo* res = nullptr;
        if (::getaddrinfo(h.c_str(), nullptr, &hints, &res) != 0 || !res) continue;
        for (addrinfo* c = res; c; c = c->ai_next) { char b[INET6_ADDRSTRLEN]{}; const void* s = (c->ai_family == AF_INET) ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(c->ai_addr)->sin_addr) : static_cast<const void*>(&reinterpret_cast<const sockaddr_in6*>(c->ai_addr)->sin6_addr); if (inet_ntop(c->ai_family, s, b, sizeof(b)) && std::find(out.begin(), out.end(), b) == out.end()) out.emplace_back(b); }
        ::freeaddrinfo(res); if (!out.empty()) break;
    }
    return out;
}
std::string json_str(const std::string& s, std::size_t& p) {
    while (p < s.size() && is_ws(s[p])) ++p; if (p >= s.size() || s[p] != '"') return {};
    ++p; std::string out; while (p < s.size() && s[p] != '"') { if (s[p] == '\\' && p + 1 < s.size()) ++p; out.push_back(s[p++]); }
    if (p < s.size()) ++p; return out;
}
}  // namespace

std::string_view default_dot_sni(std::string_view ip) noexcept { for (const auto& [k, v] : DEFAULT_DOT_SNI) if (k == ip) return v; return {}; }
std::optional<std::string> normalize_bootstrap_host(std::string_view raw) {
    raw = trim_ws(raw); if (raw.empty() || raw.ends_with("..")) return std::nullopt;
    if (raw.back() == '.') raw.remove_suffix(1);
    if (raw.empty() || raw.size() > 253 || raw.front() == '-') return std::nullopt;
    if (auto ip = parse_ip(raw)) return ip->str;
    std::string out; out.reserve(raw.size());
    for (std::size_t pos = 0; pos <= raw.size();) {
        const std::size_t dot = raw.find('.', pos), end = (dot == std::string_view::npos) ? raw.size() : dot, len = end - pos;
        if (len == 0 || len > 63 || raw[pos] == '-' || raw[end - 1] == '-') return std::nullopt;
        if (!out.empty()) out.push_back('.');
        for (std::size_t i = pos; i < end; ++i) { const char c = (raw[i] >= 'A' && raw[i] <= 'Z') ? char(raw[i] + ('a' - 'A')) : raw[i]; if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return std::nullopt; out.push_back(c); }
        if (dot == std::string_view::npos) break; else pos = dot + 1;
    }
    return out;
}
std::vector<std::string> parse_bootstrap_servers(std::string_view raw, bool include_defaults) {
    std::vector<std::string_view> toks;
    for (std::size_t i = 0; i < raw.size();) { while (i < raw.size() && (is_ws(raw[i]) || raw[i] == ',')) ++i; const std::size_t st = i; while (i < raw.size() && !is_ws(raw[i]) && raw[i] != ',') ++i; if (i > st) toks.push_back(raw.substr(st, i - st)); }
    return parse_bootstrap_servers(toks, include_defaults);
}
std::vector<std::string> parse_bootstrap_servers(std::span<const std::string_view> tokens, bool include_defaults) {
    std::vector<std::string> out;
    for (auto tok : tokens) { tok = trim_ws(tok.substr(0, tok.find('#'))); tok = trim_ws(tok.substr(0, tok.find('@'))); if (tok.size() > 2 && tok.front() == '[' && tok.back() == ']') tok = tok.substr(1, tok.size() - 2); if (auto ip = parse_ip(tok); ip && is_routable_ip(*ip) && std::find(out.begin(), out.end(), ip->str) == out.end()) out.push_back(std::move(ip->str)); }
    if (include_defaults) for (const auto d : DEFAULT_BOOTSTRAP_SERVERS) if (std::find(out.begin(), out.end(), d) == out.end()) out.emplace_back(d);
    return out;
}
std::vector<std::uint8_t> build_dns_query(std::uint16_t txid, std::string_view host, std::uint16_t qtype) {
    auto h = normalize_bootstrap_host(host); if (!h || parse_ip(*h)) return {};
    std::vector<std::uint8_t> q{std::uint8_t(txid >> 8), std::uint8_t(txid), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
    for (std::size_t pos = 0; pos <= h->size();) { const std::size_t dot = h->find('.', pos), end = (dot == std::string_view::npos) ? h->size() : dot, len = end - pos; if (len == 0 || len > 63) return {}; q.push_back(static_cast<std::uint8_t>(len)); q.insert(q.end(), h->begin() + std::ptrdiff_t(pos), h->begin() + std::ptrdiff_t(end)); if (dot == std::string_view::npos) break; else pos = dot + 1; }
    q.insert(q.end(), {0, std::uint8_t(qtype >> 8), std::uint8_t(qtype), 0, 1}); return q;
}
DnsResponseResult parse_dns_response(std::span<const std::uint8_t> pkt, std::uint16_t expected_id, std::uint16_t qtype, std::string_view expected_host) {
    if (pkt.size() < 12) return {};
    const std::uint16_t id = u16(pkt, 0), flags = u16(pkt, 2), qd = u16(pkt, 4), an = u16(pkt, 6);
    if (id != expected_id || !(flags & 0x8000U) || (flags & 0x7800U) || (flags & 0x0200U) || qd != 1U) return {};
    std::string qname; std::size_t off = 0; if (!read_dns_name(pkt, 12, &qname, off) || off + 4 > pkt.size() || u16(pkt, off) != qtype || u16(pkt, off + 2) != 1U) return {};
    off += 4;
    if (!expected_host.empty()) { while (!expected_host.empty() && expected_host.back() == '.') expected_host.remove_suffix(1); std::string exp(expected_host); for (char& c : exp) if (c >= 'A' && c <= 'Z') c = char(c + ('a' - 'A')); if (qname != exp) return {}; }
    if ((flags & 0x000FU) != 0U) return {{}, true};
    std::vector<std::string> addrs;
    for (std::uint16_t i = 0; i < an; ++i) {
        if (!read_dns_name(pkt, off, nullptr, off) || off + 10 > pkt.size()) return {{}, true};
        const std::uint16_t rt = u16(pkt, off), rc = u16(pkt, off + 2), dl = u16(pkt, off + 8); off += 10; if (off + dl > pkt.size()) return {{}, true};
        char txt[INET6_ADDRSTRLEN]{};
        if (rc == 1U && ((qtype == 1 && rt == 1 && dl == 4 && inet_ntop(AF_INET, pkt.data() + off, txt, sizeof(txt))) || (qtype == 28 && rt == 28 && dl == 16 && inet_ntop(AF_INET6, pkt.data() + off, txt, sizeof(txt)))))
            if (std::find(addrs.begin(), addrs.end(), txt) == addrs.end()) addrs.emplace_back(txt);
        off += dl;
    }
    return {std::move(addrs), true};
}
std::vector<std::string> resolve_via_server(std::string_view host, std::string_view server, ports::IProtectFd& protect_fd, std::uint64_t net_handle, const DotQueryOptions& opts) {
    if (net_handle == 0) return {};
    auto h = normalize_bootstrap_host(host); if (!h) return {};
    if (auto lit = parse_ip(*h)) return {lit->str};
    auto tgt = parse_dot_target(server, opts.port, opts.server_hostname); if (!tgt) return {};
    const std::uint16_t txid = static_cast<std::uint16_t>(g_seq.fetch_add(1, std::memory_order_relaxed) + 0x4242U);
    auto q = build_dns_query(txid, *h, opts.qtype); if (q.empty()) return {};
    FdGuard fg{::socket(tgt->ip.fam, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)};
    if (fg.fd < 0 || !protect_fd.protect_and_bind(fg.fd, net_handle)) return {};
    sockaddr_storage ss{}; socklen_t slen = 0;
    if (tgt->ip.fam == AF_INET) { auto* sa = reinterpret_cast<sockaddr_in*>(&ss); sa->sin_family = AF_INET; sa->sin_port = htons(tgt->port); sa->sin_addr.s_addr = htonl(tgt->ip.v4); slen = sizeof(*sa); }
    else { auto* sa6 = reinterpret_cast<sockaddr_in6*>(&ss); sa6->sin6_family = AF_INET6; sa6->sin6_port = htons(tgt->port); std::memcpy(sa6->sin6_addr.s6_addr, tgt->ip.v6.data(), 16); slen = sizeof(*sa6); }
    const std::int64_t dl = now_ms() + std::max<std::uint32_t>(50U, opts.timeout_ms);
    if (::connect(fg.fd, reinterpret_cast<const sockaddr*>(&ss), slen) != 0) { int e = 0; socklen_t sl = sizeof(e); if (errno != EINPROGRESS || !wait_poll(fg.fd, POLLOUT, dl) || ::getsockopt(fg.fd, SOL_SOCKET, SO_ERROR, &e, &sl) != 0 || e != 0) return {}; }
    SslCtxGuard ctx{SSL_CTX_new(TLS_client_method())}; if (!ctx.p || SSL_CTX_set_min_proto_version(ctx.p, TLS1_2_VERSION) != 1) return {};
    SSL_CTX_set_verify(ctx.p, SSL_VERIFY_PEER, nullptr);
    if (!opts.ca_bundle_path.empty()) {
        if (SSL_CTX_load_verify_locations(ctx.p, opts.ca_bundle_path.c_str(), nullptr) != 1) return {};
    } else {
#ifdef __ANDROID__
        if (SSL_CTX_load_verify_locations(ctx.p, nullptr, "/apex/com.android.conscrypt/cacerts") != 1 &&
            SSL_CTX_load_verify_locations(ctx.p, nullptr, "/system/etc/security/cacerts") != 1 &&
            SSL_CTX_set_default_verify_paths(ctx.p) != 1) return {};
#else
        if (SSL_CTX_set_default_verify_paths(ctx.p) != 1) return {};
#endif
    }
    SslGuard ssl{SSL_new(ctx.p)}; if (!ssl.p || SSL_set_fd(ssl.p, fg.fd) != 1) return {};
    if (parse_ip(tgt->sni)) { if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl.p), tgt->sni.c_str()) != 1) return {}; } else if (SSL_set_tlsext_host_name(ssl.p, tgt->sni.c_str()) != 1 || SSL_set1_host(ssl.p, tgt->sni.c_str()) != 1) return {};
    for (int r = 0; (r = SSL_connect(ssl.p)) != 1;) if (!tls_step(ssl.p, fg.fd, r, dl)) return {};
    std::vector<std::uint8_t> frame{std::uint8_t(q.size() >> 8), std::uint8_t(q.size())}; frame.insert(frame.end(), q.begin(), q.end());
    std::array<std::uint8_t, 2> lh{}; if (!tls_rw(ssl.p, fg.fd, frame.data(), frame.size(), true, dl) || !tls_rw(ssl.p, fg.fd, lh.data(), 2, false, dl)) return {};
    const std::uint16_t rlen = u16(lh, 0); if (rlen < 12U) return {};
    std::vector<std::uint8_t> pkt(rlen); if (!tls_rw(ssl.p, fg.fd, pkt.data(), rlen, false, dl)) return {};
    auto parsed = parse_dns_response(pkt, txid, opts.qtype, *h); return parsed.definitive_reply ? parsed.ips : std::vector<std::string>{};
}
std::map<std::string, std::vector<std::string>> read_endpoint_cache(std::string_view cache_path) {
    std::string pstr(cache_path); struct stat st{};
    if (pstr.empty() || ::lstat(pstr.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return {};
    FdGuard fg{::open(pstr.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC)};
    if (fg.fd < 0 || ::fstat(fg.fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 262144) return {};
    std::string raw(static_cast<std::size_t>(st.st_size), '\0'); const ssize_t n = ::read(fg.fd, raw.data(), raw.size()); if (n <= 0) return {}; raw.resize(static_cast<std::size_t>(n));
    std::size_t p = 0; while (p < raw.size() && is_ws(raw[p])) ++p; if (p >= raw.size() || raw[p++] != '{') return {};
    std::map<std::string, std::vector<std::string>> out;
    while (p < raw.size()) {
        while (p < raw.size() && (is_ws(raw[p]) || raw[p] == ',')) ++p; if (p < raw.size() && raw[p] == '}') break;
        const std::string key = json_str(raw, p); p = raw.find(':', p); if (p == std::string::npos) break; p = raw.find('[', p); if (p == std::string::npos) break; ++p;
        std::vector<std::string> vals; while (p < raw.size()) { while (p < raw.size() && (is_ws(raw[p]) || raw[p] == ',')) ++p; if (p < raw.size() && raw[p] == ']') { ++p; break; } if (p >= raw.size() || raw[p] != '"') return {}; vals.push_back(json_str(raw, p)); }
        if (auto hk = normalize_bootstrap_host(key)) if (auto f = filter_ips(vals); !f.empty()) out[*hk] = std::move(f);
    }
    return out;
}
bool write_endpoint_cache(std::string_view cache_path, std::string_view host, const std::vector<std::string>& addresses) {
    auto nh = normalize_bootstrap_host(host); auto ips = filter_ips(addresses); std::string pstr(cache_path); struct stat st{};
    if (!nh || ips.empty() || pstr.empty() || (::lstat(pstr.c_str(), &st) == 0 && !S_ISREG(st.st_mode))) return false;
    auto entries = read_endpoint_cache(cache_path); entries[*nh] = std::move(ips); std::string body = "{"; bool first = true;
    for (const auto& [k, vs] : entries) { if (!first) body += ", "; first = false; body += "\"" + k + "\": ["; for (std::size_t i = 0; i < vs.size(); ++i) { if (i) body += ", "; body += "\"" + vs[i] + "\""; } body += "]"; }
    body += "}\n";
    const std::string tmp = pstr + ".tmp." + std::to_string(::getpid()) + "." + std::to_string(g_seq.fetch_add(1, std::memory_order_relaxed));
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600); if (fd < 0) return false;
    std::size_t off = 0; bool ok = (::fchmod(fd, 0600) == 0);
    while (ok && off < body.size()) { const ssize_t w = ::write(fd, body.data() + off, body.size() - off); if (w <= 0) ok = false; else off += static_cast<std::size_t>(w); }
    ok = ok && (::fsync(fd) == 0); ::close(fd);
    if (!ok || ::rename(tmp.c_str(), pstr.c_str()) != 0) { ::unlink(tmp.c_str()); return false; } else return true;
}
BootstrapResult resolve_endpoint_bootstrap(std::string_view host, ports::IProtectFd& protect_fd, std::uint64_t net_handle, const BootstrapOptions& opts) {
    auto nh = normalize_bootstrap_host(host); if (!nh) return {false, {}, "none", "invalid endpoint host"};
    if (auto lit = parse_ip(*nh)) { if (opts.disable_ipv6 && lit->fam == AF_INET6) return {false, {}, "none", "ipv6 disabled"}; return {true, {lit->str}, "literal", {}}; }
    std::vector<std::string> servers = opts.servers.empty() ? std::vector<std::string>(DEFAULT_BOOTSTRAP_SERVERS.begin(), DEFAULT_BOOTSTRAP_SERVERS.end()) : opts.servers;
    for (std::uint16_t qt : {std::uint16_t{1}, std::uint16_t{28}}) { if (qt == 28 && opts.disable_ipv6) break; for (const auto& srv : servers) { if (opts.disable_ipv6) { auto t = parse_dot_target(srv, opts.dot_port, ""); if (!t || t->ip.fam != AF_INET) continue; } if (auto ips = filter_ips(resolve_via_server(*nh, srv, protect_fd, net_handle, {qt, opts.dot_port, opts.timeout_ms, {}, opts.ca_bundle_path}), !opts.disable_ipv6); !ips.empty()) { if (!opts.cache_path.empty()) write_endpoint_cache(opts.cache_path, *nh, ips); return {true, std::move(ips), "dot:" + srv, {}}; } } }
    if (opts.os_fallback && !opts.block_wan_plaintext_dns && net_handle != 0) { auto raw = opts.os_resolver ? opts.os_resolver(*nh, opts.disable_ipv6) : os_getaddrinfo(*nh, opts.disable_ipv6); if (auto ips = filter_ips(raw, !opts.disable_ipv6); !ips.empty()) { if (!opts.cache_path.empty()) write_endpoint_cache(opts.cache_path, *nh, ips); return {true, std::move(ips), "os", {}}; } }
    if (!opts.cache_path.empty()) { auto all = read_endpoint_cache(opts.cache_path); if (auto it = all.find(*nh); it != all.end()) if (auto cached = filter_ips(it->second, !opts.disable_ipv6); !cached.empty()) return {true, std::move(cached), "cache", {}}; }
    return {false, {}, "none", "bootstrap resolution failed"};
}
}  // namespace awgcore::bootstrap
