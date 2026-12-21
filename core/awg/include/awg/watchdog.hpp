#pragma once
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include "awgcore/ports/i_clock.hpp"
#include "awgcore/ports/i_protect_fd.hpp"
#include "awgcore/ports/i_tunnel_iface.hpp"

namespace awgcore::awg {

inline constexpr std::int64_t kDefaultSuspendGapMs = 5000;
inline constexpr std::int64_t kInitialHandshakeTimeoutMs = 15000;
inline constexpr std::int64_t kVpnSettleAfterSwitchMs = 45000;
inline constexpr std::uint32_t kDefaultUnansweredTickLimit = 2U;

struct WatchdogCounters {
    std::uint64_t prev_tx_bytes{0};
    std::uint64_t prev_rx_bytes{0};
    std::uint32_t unanswered_tx_ticks{0};
    std::int64_t last_tick_mono_ms{0};
    std::int64_t last_tick_boottime_ms{0};
};

enum class WatchdogDecision : std::uint8_t {
    Continue,
    FailStale,
};

struct ZeroKeepaliveKickState {
    std::uint32_t configured_keepalive_s{0};
    bool kick_active{false};
    bool restored{false};
};

using TcpProbeFn = bool (*)(void* ctx, std::string_view ip, std::uint16_t port, std::uint32_t timeout_ms) noexcept;

WatchdogDecision evaluate_watchdog_tick(WatchdogCounters& st, std::uint64_t cur_tx, std::uint64_t cur_rx,
                                        bool has_fresh_handshake, const ports::IClock& clock,
                                        std::uint32_t unanswered_tick_limit = kDefaultUnansweredTickLimit,
                                        std::int64_t suspend_gap_threshold_ms = kDefaultSuspendGapMs) noexcept;

std::int64_t stale_handshake_threshold_ms(std::uint32_t reject_after_time_hi_s = 180U) noexcept;

bool is_within_settle_grace(std::int64_t now_mono_ms, std::int64_t last_switch_mono_ms,
                            std::int64_t grace_ms = kVpnSettleAfterSwitchMs) noexcept;

ports::HandshakeOutcome classify_handshake_outcome(const ports::IfaceStats& st, std::int64_t elapsed_ms,
                                                   std::int64_t timeout_ms = kInitialHandshakeTimeoutMs) noexcept;

std::optional<std::uint32_t> evaluate_zero_keepalive_kick(ZeroKeepaliveKickState& st,
                                                          bool has_handshake) noexcept;

ports::PathClassification classify_vpn_path(const ports::PathClassifierInput& in) noexcept;

ports::RuAllowlistProbeResult evaluate_ru_allowlist_probe(std::span<const std::string_view> ru_targets,
                                                          std::span<const std::string_view> global_targets,
                                                          TcpProbeFn probe_fn, void* ctx,
                                                          std::uint16_t port = 443U,
                                                          std::uint32_t timeout_ms = 2000U) noexcept;

ports::RuAllowlistProbeResult probe_ru_allowlist_targets(ports::IProtectFd& protect, std::uint64_t net_handle,
                                                         std::span<const std::string_view> ru_targets,
                                                         std::span<const std::string_view> global_targets,
                                                         std::uint16_t port = 443U,
                                                         std::uint32_t timeout_ms = 2000U) noexcept;

ports::RuAllowlistProbeResult probe_ru_allowlist(ports::IProtectFd& protect, std::uint64_t net_handle,
                                                 std::uint16_t port = 443U,
                                                 std::uint32_t timeout_ms = 2000U) noexcept;

}  // namespace awgcore::awg
