#include "awg/watchdog.hpp"
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <array>
#include <cerrno>
#include <string>

namespace awgcore::awg {
namespace {

struct ProtectedProbeCtx {
    ports::IProtectFd* protect{nullptr};
    std::uint64_t net_handle{0};
};

bool tcp_connect_protected(void* raw_ctx, std::string_view ip, std::uint16_t port,
                           std::uint32_t timeout_ms) noexcept {
    const auto* ctx = static_cast<const ProtectedProbeCtx*>(raw_ctx);
    if (!ctx || !ctx->protect || port == 0 || timeout_ms == 0) return false;
    sockaddr_storage ss{};
    socklen_t slen = 0;
    int family = AF_UNSPEC;
    const std::string ip_str(ip);
    in_addr v4{};
    in6_addr v6{};
    if (::inet_pton(AF_INET, ip_str.c_str(), &v4) == 1) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sin->sin_addr = v4;
        slen = sizeof(sockaddr_in);
        family = AF_INET;
    } else if (::inet_pton(AF_INET6, ip_str.c_str(), &v6) == 1) {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        sin6->sin6_addr = v6;
        slen = sizeof(sockaddr_in6);
        family = AF_INET6;
    } else {
        return false;
    }
    const int fd = ::socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    if (!ctx->protect->protect_and_bind(fd, ctx->net_handle)) {
        ::close(fd);
        return false;
    }
    int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&ss), slen);
    bool ok = (rc == 0);
    if (!ok && errno == EINPROGRESS) {
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        int prc = 0;
        do { prc = ::poll(&pfd, 1, static_cast<int>(timeout_ms)); } while (prc < 0 && errno == EINTR);
        if (prc > 0 && (pfd.revents & POLLOUT) != 0) {
            int so_err = 0;
            socklen_t len = sizeof(so_err);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) == 0 && so_err == 0) ok = true;
        }
    }
    ::close(fd);
    return ok;
}

}  // namespace

WatchdogDecision evaluate_watchdog_tick(WatchdogCounters& st, std::uint64_t cur_tx, std::uint64_t cur_rx,
                                        bool has_fresh_handshake, const ports::IClock& clock,
                                        std::uint32_t unanswered_tick_limit,
                                        std::int64_t suspend_gap_threshold_ms) noexcept {
    const std::int64_t now_mono = clock.monotonic_ms();
    const std::int64_t now_boot = clock.boottime_ms();
    if (st.last_tick_mono_ms > 0 && st.last_tick_boottime_ms > 0) {
        const std::int64_t d_mono = now_mono - st.last_tick_mono_ms;
        const std::int64_t d_boot = now_boot - st.last_tick_boottime_ms;
        if ((d_boot - d_mono) >= suspend_gap_threshold_ms) {
            st.last_tick_mono_ms = now_mono;
            st.last_tick_boottime_ms = now_boot;
            st.prev_tx_bytes = cur_tx;
            st.prev_rx_bytes = cur_rx;
            st.unanswered_tx_ticks = 0U;
            return WatchdogDecision::Continue;
        }
    }
    st.last_tick_mono_ms = now_mono;
    st.last_tick_boottime_ms = now_boot;
    const bool tx_adv = cur_tx > st.prev_tx_bytes;
    const bool rx_adv = cur_rx > st.prev_rx_bytes;
    st.prev_tx_bytes = cur_tx;
    st.prev_rx_bytes = cur_rx;
    if (has_fresh_handshake || rx_adv) {
        st.unanswered_tx_ticks = 0U;
        return WatchdogDecision::Continue;
    }
    if (!tx_adv) return WatchdogDecision::Continue;
    ++st.unanswered_tx_ticks;
    return (st.unanswered_tx_ticks >= unanswered_tick_limit) ? WatchdogDecision::FailStale
                                                             : WatchdogDecision::Continue;
}

std::int64_t stale_handshake_threshold_ms(std::uint32_t reject_after_time_hi_s) noexcept {
    return (static_cast<std::int64_t>(reject_after_time_hi_s) + 30) * 1000;
}

bool is_within_settle_grace(std::int64_t now_mono_ms, std::int64_t last_switch_mono_ms,
                            std::int64_t grace_ms) noexcept {
    return last_switch_mono_ms > 0 && now_mono_ms >= last_switch_mono_ms &&
           (now_mono_ms - last_switch_mono_ms) < grace_ms;
}

ports::HandshakeOutcome classify_handshake_outcome(const ports::IfaceStats& st, std::int64_t elapsed_ms,
                                                   std::int64_t timeout_ms) noexcept {
    if (st.last_handshake_epoch_s > 0) return ports::HandshakeOutcome::InitialOk;
    if (elapsed_ms < timeout_ms) return ports::HandshakeOutcome::TimedOut;
    if (st.tx_bytes == 0) return ports::HandshakeOutcome::RouteTxZero;
    if (st.rx_bytes == 0) return ports::HandshakeOutcome::PeerDropRxZero;
    if (st.handshake_attempts > 0) return ports::HandshakeOutcome::KeyOrObfuscationMismatch;
    return ports::HandshakeOutcome::TimedOut;
}

std::optional<std::uint32_t> evaluate_zero_keepalive_kick(ZeroKeepaliveKickState& st,
                                                          bool has_handshake) noexcept {
    if (st.configured_keepalive_s != 0) return std::nullopt;
    if (!has_handshake && !st.kick_active && !st.restored) {
        st.kick_active = true;
        return 1U;
    }
    if (has_handshake && st.kick_active) {
        st.kick_active = false;
        st.restored = true;
        return 0U;
    }
    return std::nullopt;
}

ports::PathClassification classify_vpn_path(const ports::PathClassifierInput& in) noexcept {
    ports::PathClassification out;
    out.missing_iface = !in.interface_up.has_value();
    out.missing_default = !in.is_default.has_value();
    out.missing_operator = !in.operator_disabled.has_value();
    if (out.missing_iface || out.missing_default || out.missing_operator) {
        out.state = ports::VpnPathState::Unknown;
        return out;
    }
    if (*in.is_default && *in.interface_up) {
        out.state = ports::VpnPathState::InPath;
        out.in_tunnel = true;
        out.expected = true;
    } else if (*in.operator_disabled) {
        out.state = ports::VpnPathState::DisabledByOperator;
        out.in_tunnel = false;
        out.expected = true;
    } else if (!*in.interface_up) {
        out.state = ports::VpnPathState::Down;
        out.in_tunnel = false;
        out.expected = false;
    } else if (in.rolled_back.value_or(false)) {
        out.state = ports::VpnPathState::RolledBack;
        out.in_tunnel = false;
        out.expected = false;
    } else {
        out.state = ports::VpnPathState::Bypassed;
        out.in_tunnel = false;
        out.expected = false;
    }
    return out;
}

ports::RuAllowlistProbeResult evaluate_ru_allowlist_probe(std::span<const std::string_view> ru_targets,
                                                          std::span<const std::string_view> global_targets,
                                                          TcpProbeFn probe_fn, void* ctx,
                                                          std::uint16_t port,
                                                          std::uint32_t timeout_ms) noexcept {
    ports::RuAllowlistProbeResult res{};
    if (!probe_fn) return res;
    for (const auto ip : ru_targets) {
        if (probe_fn(ctx, ip, port, timeout_ms)) { res.ru_reachable = true; break; }
    }
    for (const auto ip : global_targets) {
        if (probe_fn(ctx, ip, port, timeout_ms)) { res.global_reachable = true; break; }
    }
    res.carrier_ru_allowlist = res.ru_reachable && !res.global_reachable;
    return res;
}

ports::RuAllowlistProbeResult probe_ru_allowlist_targets(ports::IProtectFd& protect, std::uint64_t net_handle,
                                                         std::span<const std::string_view> ru_targets,
                                                         std::span<const std::string_view> global_targets,
                                                         std::uint16_t port,
                                                         std::uint32_t timeout_ms) noexcept {
    ProtectedProbeCtx ctx{&protect, net_handle};
    return evaluate_ru_allowlist_probe(ru_targets, global_targets, &tcp_connect_protected, &ctx, port, timeout_ms);
}

ports::RuAllowlistProbeResult probe_ru_allowlist(ports::IProtectFd& protect, std::uint64_t net_handle,
                                                 std::uint16_t port, std::uint32_t timeout_ms) noexcept {
    static constexpr std::array<std::string_view, 1> kRu{"77.88.8.8"};
    static constexpr std::array<std::string_view, 3> kGlobal{"1.1.1.1", "8.8.8.8", "9.9.9.9"};
    return probe_ru_allowlist_targets(protect, net_handle, kRu, kGlobal, port, timeout_ms);
}

}  // namespace awgcore::awg
