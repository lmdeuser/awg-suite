#include "net/latency_probe.hpp"
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace awgcore::net {
namespace {
constexpr std::size_t kMaxTargets = 64U;

void skip_ws(std::string_view s, std::size_t& p) noexcept {
    while (p < s.size() && (s[p] == ' ' || s[p] == '\t' || s[p] == '\r' || s[p] == '\n')) ++p;
}
bool read_str(std::string_view s, std::size_t& p, std::string& out) {
    skip_ws(s, p);
    if (p >= s.size() || s[p] != '"') return false;
    for (++p, out.clear(); p < s.size();) {
        const char c = s[p++];
        if (c == '"') return true;
        if (c == '\\' && p < s.size()) { out.push_back(s[p++]); continue; }
        out.push_back(c);
    }
    return false;
}
void esc_json(std::string& out, std::string_view s) {
    out.push_back('"');
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { out.push_back('\\'); out.push_back(static_cast<char>(c)); }
        else if (c >= 0x20U) out.push_back(static_cast<char>(c));
    }
    out.push_back('"');
}
bool resolve_ipv4(const LatencyTarget& t, std::uint64_t nh, const HostResolveFn& fn, in_addr& out) noexcept {
    if (t.host.empty() || t.host.size() > 255U) return false;
    if (::inet_pton(AF_INET, t.host.c_str(), &out) == 1) return true;
    if (fn) {
        const std::string ip = fn(t.host, nh);
        if (!ip.empty() && ::inet_pton(AF_INET, ip.c_str(), &out) == 1) return true;
    }
    addrinfo hints{}; hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM; addrinfo* res = nullptr;
    if (::getaddrinfo(t.host.c_str(), nullptr, &hints, &res) != 0 || !res) return false;
    out = reinterpret_cast<const sockaddr_in*>(res->ai_addr)->sin_addr;
    ::freeaddrinfo(res);
    return true;
}
struct ProbeSlot {
    std::string id;
    int tcp_fd{-1};
    int icmp_fd{-1};
    std::int64_t start_ms{0};
    std::int64_t rtt_ms{-1};
    bool done{false};
};
void close_slot(ProbeSlot& s) noexcept {
    if (s.tcp_fd >= 0) { ::close(s.tcp_fd); s.tcp_fd = -1; }
    if (s.icmp_fd >= 0) { ::close(s.icmp_fd); s.icmp_fd = -1; }
}
}  // namespace

std::vector<LatencyTarget> parse_latency_targets_json(std::string_view json) {
    std::vector<LatencyTarget> out;
    std::size_t p = 0; skip_ws(json, p);
    if (p >= json.size() || json[p] != '[') return out;
    ++p;
    while (p < json.size() && out.size() < kMaxTargets) {
        skip_ws(json, p);
        if (p < json.size() && json[p] == ']') break;
        if (p < json.size() && json[p] == ',') { ++p; continue; }
        if (p >= json.size() || json[p] != '{') break;
        ++p;
        LatencyTarget t;
        while (p < json.size()) {
            skip_ws(json, p);
            if (p < json.size() && json[p] == '}') { ++p; break; }
            if (p < json.size() && json[p] == ',') { ++p; continue; }
            std::string k;
            if (!read_str(json, p, k)) return out;
            skip_ws(json, p);
            if (p >= json.size() || json[p++] != ':') return out;
            skip_ws(json, p);
            if (k == "id") { if (!read_str(json, p, t.id)) return out; }
            else if (k == "host") { if (!read_str(json, p, t.host)) return out; }
            else if (k == "port") {
                unsigned v = 0; const std::size_t st = p;
                while (p < json.size() && json[p] >= '0' && json[p] <= '9') ++p;
                if (std::from_chars(json.data() + st, json.data() + p, v).ec == std::errc{} && v > 0 && v <= 65535)
                    t.port = static_cast<std::uint16_t>(v);
            } else if (k == "in_tunnel") {
                if (json.substr(p).starts_with("true")) { t.in_tunnel = true; p += 4; }
                else if (json.substr(p).starts_with("false")) { t.in_tunnel = false; p += 5; }
            } else {
                if (p < json.size() && json[p] == '"') { std::string tmp; if (!read_str(json, p, tmp)) return out; }
                else while (p < json.size() && json[p] != ',' && json[p] != '}') ++p;
            }
        }
        if (!t.id.empty() && !t.host.empty()) out.push_back(std::move(t));
    }
    return out;
}

std::string probe_latencies_json(
    std::string_view targets_json, ports::IProtectFd& protect, std::uint64_t net_handle,
    const ports::IClock& clock, int timeout_ms, HostResolveFn resolver_fn) {
    const auto targets = parse_latency_targets_json(targets_json);
    struct ResolvedTarget { std::string id; in_addr addr; std::uint16_t port; bool in_tunnel; };
    std::vector<ResolvedTarget> resolved;
    resolved.reserve(targets.size());
    const std::int64_t eff_timeout = (timeout_ms > 0 ? timeout_ms : 1600);
    const std::int64_t dns_deadline = clock.monotonic_ms() + eff_timeout;
    for (const auto& t : targets) {
        if (clock.monotonic_ms() >= dns_deadline) break;
        in_addr a4{};
        if (resolve_ipv4(t, t.in_tunnel ? 0ULL : net_handle, resolver_fn, a4)) {
            resolved.push_back({t.id, a4, t.port ? t.port : std::uint16_t{443U}, t.in_tunnel});
        }
    }
    std::vector<ProbeSlot> slots;
    slots.reserve(resolved.size());
    const std::int64_t batch_start = clock.monotonic_ms();
    const std::int64_t deadline = batch_start + eff_timeout;
    std::uint16_t seq = 1U;
    for (const auto& t : resolved) {
        ProbeSlot s; s.id = t.id; s.start_ms = clock.monotonic_ms();
        sockaddr_in dst{}; dst.sin_family = AF_INET; dst.sin_addr = t.addr; dst.sin_port = htons(t.port);
        const int tfd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (tfd >= 0) {
            if (t.in_tunnel || protect.protect_and_bind(tfd, net_handle)) {
                const int rc = ::connect(tfd, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
                if (rc == 0) {
                    s.rtt_ms = std::max<std::int64_t>(0, clock.monotonic_ms() - s.start_ms);
                    s.done = true; ::close(tfd);
                } else if (errno == EINPROGRESS) {
                    s.tcp_fd = tfd;
                } else if (errno == ECONNREFUSED) {
                    s.rtt_ms = std::max<std::int64_t>(0, clock.monotonic_ms() - s.start_ms);
                    s.done = true; ::close(tfd);
                } else {
                    ::close(tfd);
                }
            } else { ::close(tfd); }
        }
        if (!s.done) {
            const int ifd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMP);
            if (ifd >= 0) {
                if (t.in_tunnel || protect.protect_and_bind(ifd, net_handle)) {
                    sockaddr_in idst{}; idst.sin_family = AF_INET; idst.sin_addr = t.addr;
                    std::uint8_t pkt[16]{}; pkt[0] = ICMP_ECHO; pkt[6] = static_cast<std::uint8_t>(seq >> 8);
                    pkt[7] = static_cast<std::uint8_t>(seq & 0xFFU); ++seq;
                    if (::sendto(ifd, pkt, sizeof(pkt), 0, reinterpret_cast<const sockaddr*>(&idst), sizeof(idst)) > 0)
                        s.icmp_fd = ifd;
                    else ::close(ifd);
                } else { ::close(ifd); }
            }
        }
        if (s.done || s.tcp_fd >= 0 || s.icmp_fd >= 0) slots.push_back(std::move(s));
    }
    while (true) {
        std::vector<pollfd> pfds; std::vector<std::pair<std::size_t, bool>> meta;
        for (std::size_t i = 0; i < slots.size(); ++i) {
            if (slots[i].done) continue;
            if (slots[i].tcp_fd >= 0) { pfds.push_back({slots[i].tcp_fd, POLLOUT, 0}); meta.push_back({i, true}); }
            if (slots[i].icmp_fd >= 0) { pfds.push_back({slots[i].icmp_fd, POLLIN, 0}); meta.push_back({i, false}); }
        }
        const std::int64_t rem = deadline - clock.monotonic_ms();
        if (pfds.empty() || rem <= 0) break;
        const int rc = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), static_cast<int>(rem));
        if (rc <= 0) { if (rc < 0 && errno == EINTR) continue; break; }
        const std::int64_t now = clock.monotonic_ms();
        for (std::size_t k = 0; k < pfds.size(); ++k) {
            if (pfds[k].revents == 0) continue;
            auto& s = slots[meta[k].first];
            if (s.done) continue;
            if (meta[k].second) {
                int err = 0; socklen_t elen = sizeof(err);
                if (::getsockopt(s.tcp_fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 &&
                    (err == 0 || err == ECONNREFUSED)) {
                    s.rtt_ms = std::max<std::int64_t>(0, now - s.start_ms); s.done = true; close_slot(s);
                } else { ::close(s.tcp_fd); s.tcp_fd = -1; }
            } else if (pfds[k].revents & POLLIN) {
                std::uint8_t buf[128]{};
                const ssize_t n = ::recv(s.icmp_fd, buf, sizeof(buf), 0);
                if (n >= 8 && buf[0] == ICMP_ECHOREPLY) {
                    s.rtt_ms = std::max<std::int64_t>(0, now - s.start_ms); s.done = true; close_slot(s);
                } else { ::close(s.icmp_fd); s.icmp_fd = -1; }
            } else { ::close(s.icmp_fd); s.icmp_fd = -1; }
        }
    }
    for (auto& s : slots) close_slot(s);
    std::string out = "{\"results\":{";
    bool first = true;
    for (const auto& s : slots) {
        if (s.rtt_ms < 0) continue;
        if (!first) out.push_back(',');
        first = false; esc_json(out, s.id); out.push_back(':'); out += std::to_string(s.rtt_ms);
    }
    out += "}}";
    return out;
}
}  // namespace awgcore::net
