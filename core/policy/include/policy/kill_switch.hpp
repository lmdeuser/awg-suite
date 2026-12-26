#pragma once
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "awgcore/ports/i_clock.hpp"
#include "awgcore/ports/types.hpp"

namespace awgcore::policy {

constexpr std::int64_t kDefaultPauseTtlSec = 300;
constexpr std::int64_t kMinPauseTtlSec = 10;
constexpr std::int64_t kMaxPauseTtlSec = 86400;

enum class NetTransport : std::uint8_t {
    Other = 0,
    Wifi = 1,
    Cellular = 2,
};

enum class FirewallAction : std::uint8_t {
    Allow = 0,
    Block = 1,
    Direct = 2,
    Vpn = 3,
};

struct AppFirewallRule {
    std::int32_t uid{-1};
    FirewallAction action{FirewallAction::Allow};
    bool allow_wifi{true};
    bool allow_cellular{true};
};

struct KillSwitchInput {
    bool kill_switch_configured{false};
    bool lockdown_enabled{false};
    bool tunnel_active{false};
    bool pause_active{false};
    bool horizon_standby{false};
};

struct KillSwitchEvaluation {
    bool blocking{false};
    bool direct_passthrough{false};
    std::string reason;
};

class PauseLease {
public:
    explicit PauseLease(const ports::IClock& clock) noexcept : clock_(&clock) {}
    void start_pause(std::int64_t ttl_sec = kDefaultPauseTtlSec) noexcept;
    void resume() noexcept;
    bool is_paused() const noexcept;
    std::int64_t remaining_sec() const noexcept;
    std::int64_t expires_mono_ms() const noexcept { return expires_mono_ms_; }
private:
    const ports::IClock* clock_;
    std::int64_t expires_mono_ms_{0};
};

KillSwitchEvaluation evaluate_kill_switch(const KillSwitchInput& in);
NetTransport parse_net_transport(std::string_view raw) noexcept;
std::vector<AppFirewallRule> parse_app_firewall_json(std::string_view json_text);
std::optional<ports::Decision> evaluate_app_firewall(
    std::span<const AppFirewallRule> rules,
    std::int32_t uid,
    NetTransport transport) noexcept;

}  // namespace awgcore::policy
