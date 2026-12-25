#pragma once
#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <string_view>
#include "awgcore/ports/i_clock.hpp"
#include "resolver/unbound_ctx.hpp"

namespace awgcore::resolver {
enum class DnssecState : std::uint8_t { Enforcing, Degraded, Disabled };

struct RootKeyManager {
    static bool ensure_initialized(std::string_view asset_bytes, std::string_view dest_path, std::string* err = nullptr) noexcept;
};

class DnssecDegradeMonitor {
public:
    static constexpr std::int64_t kWindowMs = 10000;
    static constexpr std::size_t kMinSamples = 5;
    static constexpr std::size_t kBogusPercent = 20;
    static constexpr std::int64_t kMaxClockSkewMs = 300000;

    explicit DnssecDegradeMonitor(bool enabled = true) noexcept
        : state_(enabled ? DnssecState::Enforcing : DnssecState::Disabled) {}
    static bool is_time_skew_bogus(const ResolveResult& res) noexcept;
    DnssecState observe(const ResolveResult& res, const ports::IClock& clock,
                        std::int64_t trusted_ref_ms, bool platform_clock_skew = false) noexcept;
    void on_network_changed() noexcept;
    DnssecState state() const noexcept { return state_; }

private:
    struct Sample { std::int64_t mono_ms{0}; bool time_bogus{false}; };
    DnssecState state_{DnssecState::Enforcing};
    std::deque<Sample> samples_;
};

std::string_view module_config(DnssecState s) noexcept;
std::string_view status_label(DnssecState s) noexcept;
bool apply_dnssec_to_context(UnboundEventContext& ctx, DnssecState state, std::string_view root_key_path,
                             bool writable_autr = true) noexcept;
}  // namespace awgcore::resolver
