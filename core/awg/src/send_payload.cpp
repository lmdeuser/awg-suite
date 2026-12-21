#include "awg/send_payload.hpp"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <cstring>

namespace awgcore::awg {
namespace {

constexpr bool is_ws(char ch) noexcept {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\v' || ch == '\f';
}
constexpr char to_lower(char ch) noexcept {
    return (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch - 'A' + 'a') : ch;
}
bool iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) if (to_lower(a[i]) != to_lower(b[i])) return false;
    return true;
}
std::string_view trim(std::string_view sv) noexcept {
    while (!sv.empty() && is_ws(sv.front())) sv.remove_prefix(1);
    while (!sv.empty() && is_ws(sv.back())) sv.remove_suffix(1);
    return sv;
}
int hex_val(char ch) noexcept {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
    if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
    return -1;
}

bool connect_and_send(int fd, int sock_type, const sockaddr* sa, socklen_t slen,
                      const std::vector<std::uint8_t>& payload,
                      const std::vector<std::uint8_t>& expected, std::string& error_out) noexcept {
    for (;;) {
        if (::connect(fd, sa, slen) == 0) break;
        if (errno == EINTR) continue;
        error_out = std::string("connect() failed: ") + std::strerror(errno);
        return false;
    }
    std::size_t sent = 0;
    while (sent < payload.size()) {
        const ssize_t n = ::send(fd, payload.data() + sent, payload.size() - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            error_out = std::string("send() failed: ") + std::strerror(errno);
            return false;
        }
        if (n == 0) { error_out = "send() wrote 0 bytes"; return false; }
        sent += static_cast<std::size_t>(n);
    }
    if (expected.empty()) return true;
    if (sock_type == SOCK_DGRAM) {
        std::vector<std::uint8_t> buf(std::max<std::size_t>(4096U, expected.size()));
        ssize_t n = -1;
        do { n = ::recv(fd, buf.data(), buf.size(), 0); } while (n < 0 && errno == EINTR);
        if (n < 0) { error_out = std::string("recv() failed: ") + std::strerror(errno); return false; }
        if (static_cast<std::size_t>(n) < expected.size() ||
            std::memcmp(buf.data(), expected.data(), expected.size()) != 0) {
            error_out = "UDP expected_response mismatch";
            return false;
        }
        return true;
    }
    std::vector<std::uint8_t> got;
    got.reserve(expected.size());
    std::uint8_t buf[1024];
    while (got.size() < expected.size()) {
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            error_out = std::string("recv() failed: ") + std::strerror(errno);
            return false;
        }
        if (n == 0) { error_out = "TCP closed before expected_response"; return false; }
        got.insert(got.end(), buf, buf + static_cast<std::size_t>(n));
    }
    if (std::memcmp(got.data(), expected.data(), expected.size()) != 0) {
        error_out = "TCP expected_response mismatch";
        return false;
    }
    return true;
}

}  // namespace

bool expand_send_payload_tokens(std::string_view expr, ports::IRng& rng,
                                std::vector<std::uint8_t>& bytes_out,
                                std::string& error_out) noexcept {
    bytes_out.clear();
    error_out.clear();
    std::size_t pos = 0, tags = 0;
    while (pos < expr.size()) {
        while (pos < expr.size() && is_ws(expr[pos])) ++pos;
        if (pos >= expr.size()) break;
        if (expr[pos] != '<') { error_out = "Unexpected char outside tag"; bytes_out.clear(); return false; }
        const std::size_t close = expr.find('>', pos + 1U);
        if (close == std::string_view::npos) { error_out = "Unclosed '<'"; bytes_out.clear(); return false; }
        const std::string_view inside = expr.substr(pos + 1U, close - pos - 1U);
        if (inside.find('<') != std::string_view::npos) { error_out = "Nested '<'"; bytes_out.clear(); return false; }
        const std::string_view trimmed = trim(inside);
        if (trimmed.empty()) { error_out = "Empty tag"; bytes_out.clear(); return false; }
        std::size_t sep = 0;
        while (sep < trimmed.size() && !is_ws(trimmed[sep])) ++sep;
        const std::string_view name = trimmed.substr(0, sep);
        const std::string_view arg = (sep < trimmed.size()) ? trim(trimmed.substr(sep + 1U)) : std::string_view{};
        if (name == "r") {
            if (arg.empty()) { error_out = "<r N> missing count"; bytes_out.clear(); return false; }
            std::uint32_t cnt = 0;
            for (const char ch : arg) {
                if (ch < '0' || ch > '9') { error_out = "<r N> non-digit"; bytes_out.clear(); return false; }
                cnt = cnt * 10U + static_cast<std::uint32_t>(ch - '0');
                if (cnt > kMaxSendPayloadRandomLen) { error_out = "<r N> > 1000"; bytes_out.clear(); return false; }
            }
            if (cnt == 0 || bytes_out.size() + cnt > kMaxSendPayloadExpandedBytes) {
                error_out = cnt == 0 ? "<r 0> invalid" : "payload > 8192 bytes";
                bytes_out.clear();
                return false;
            }
            const std::size_t old_sz = bytes_out.size();
            bytes_out.resize(old_sz + cnt);
            rng.fill_bytes(std::span<std::uint8_t>(bytes_out.data() + old_sz, cnt));
        } else if (name == "b") {
            if (arg.size() < 4U || arg[0] != '0' || (arg[1] != 'x' && arg[1] != 'X')) {
                error_out = "<b> requires 0xHEX"; bytes_out.clear(); return false;
            }
            const std::string_view hex = arg.substr(2U);
            if (hex.empty() || (hex.size() % 2U) != 0 ||
                bytes_out.size() + (hex.size() / 2U) > kMaxSendPayloadExpandedBytes) {
                error_out = "<b> invalid hex length"; bytes_out.clear(); return false;
            }
            for (std::size_t i = 0; i < hex.size(); i += 2U) {
                const int hi = hex_val(hex[i]), lo = hex_val(hex[i + 1U]);
                if (hi < 0 || lo < 0) { error_out = "<b> non-hex"; bytes_out.clear(); return false; }
                bytes_out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
            }
        } else {
            error_out = "Unsupported send_payload tag"; bytes_out.clear(); return false;
        }
        ++tags;
        pos = close + 1U;
    }
    if (tags == 0) { error_out = "Empty send_payload"; bytes_out.clear(); return false; }
    return true;
}

bool parse_expected_response_bytes(std::string_view expected_response, ports::IRng& rng,
                                   std::vector<std::uint8_t>& bytes_out,
                                   std::string& error_out) noexcept {
    bytes_out.clear();
    error_out.clear();
    if (expected_response.empty()) return true;
    if (expected_response.find('<') != std::string_view::npos ||
        expected_response.find('>') != std::string_view::npos) {
        return expand_send_payload_tokens(expected_response, rng, bytes_out, error_out);
    }
    bytes_out.assign(expected_response.begin(), expected_response.end());
    return true;
}

bool execute_send_payload_step(const SendPayloadStep& step, ports::IProtectFd& protect,
                               ports::IRng& rng, const ports::IClock& clock,
                               std::uint64_t net_handle, std::string& error_out) noexcept {
    error_out.clear();
    (void)clock.monotonic_ms();
    int sock_type = 0;
    if (iequals(step.protocol, "udp")) sock_type = SOCK_DGRAM;
    else if (iequals(step.protocol, "tcp")) sock_type = SOCK_STREAM;
    else { error_out = "Unsupported protocol"; return false; }
    if (step.port == 0 || step.timeout_ms < 1U || step.timeout_ms > 30000U) {
        error_out = "Invalid port or timeout_ms";
        return false;
    }
    std::vector<std::uint8_t> payload, expected;
    if (!expand_send_payload_tokens(step.payload_expr, rng, payload, error_out) ||
        !parse_expected_response_bytes(step.expected_response_expr, rng, expected, error_out)) {
        return false;
    }
    sockaddr_storage ss{};
    socklen_t slen = 0;
    int family = AF_UNSPEC;
    in_addr v4{};
    in6_addr v6{};
    if (::inet_pton(AF_INET, step.resolved_ip.c_str(), &v4) == 1) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(step.port);
        sin->sin_addr = v4;
        slen = sizeof(sockaddr_in);
        family = AF_INET;
    } else if (::inet_pton(AF_INET6, step.resolved_ip.c_str(), &v6) == 1) {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(step.port);
        sin6->sin6_addr = v6;
        slen = sizeof(sockaddr_in6);
        family = AF_INET6;
    } else {
        error_out = "Invalid resolved_ip";
        return false;
    }
    const int fd = ::socket(family, sock_type | SOCK_CLOEXEC, 0);
    if (fd < 0) { error_out = std::string("socket() failed: ") + std::strerror(errno); return false; }
    if (!protect.protect_and_bind(fd, net_handle)) {
        error_out = "protect_and_bind failed";
        ::close(fd);
        return false;
    }
    timeval tv{};
    tv.tv_sec = static_cast<time_t>(step.timeout_ms / 1000U);
    tv.tv_usec = static_cast<suseconds_t>((step.timeout_ms % 1000U) * 1000U);
    if (::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0 ||
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) {
        error_out = std::string("setsockopt() failed: ") + std::strerror(errno);
        ::close(fd);
        return false;
    }
    const bool ok = connect_and_send(fd, sock_type, reinterpret_cast<const sockaddr*>(&ss),
                                     slen, payload, expected, error_out);
    ::close(fd);
    return ok;
}

}  // namespace awgcore::awg
