#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include "awgcore/ports/types.hpp"

namespace awgcore::ports {

struct IfaceStats {
    std::uint64_t tx_bytes{0};
    std::uint64_t rx_bytes{0};
    std::int64_t last_handshake_epoch_s{0};
    std::uint32_t handshake_attempts{0};
};

enum class HandshakeOutcome : std::uint8_t {
    InitialOk,
    RouteTxZero,
    PeerDropRxZero,
    KeyOrObfuscationMismatch,
    TimedOut,
};

struct PathClassifierInput {
    std::optional<bool> interface_up;
    std::optional<bool> is_default;
    std::optional<bool> operator_disabled;
    std::optional<bool> rolled_back;
};

struct PathClassification {
    VpnPathState state{VpnPathState::Unknown};
    std::optional<bool> in_tunnel;
    std::optional<bool> expected;
    bool missing_iface{false};
    bool missing_default{false};
    bool missing_operator{false};
};

struct RuAllowlistProbeResult {
    bool global_reachable{false};
    bool ru_reachable{false};
    bool carrier_ru_allowlist{false};
};

class ITunnelIface {
public:
    virtual ~ITunnelIface() = default;
    virtual bool up() noexcept = 0;
    virtual bool down() noexcept = 0;
    virtual bool rebind(std::uint64_t net_handle) noexcept = 0;
    virtual bool write_packet(std::span<const std::uint8_t> pkt) noexcept = 0;
    virtual std::size_t read_packet(std::span<std::uint8_t> out, std::int32_t timeout_ms) noexcept = 0;
    virtual bool set_uapi(std::string_view uapi) noexcept = 0;
    virtual bool get_uapi(std::string& out) const noexcept = 0;
    virtual bool stats(IfaceStats& out) const noexcept = 0;
    virtual std::uint16_t mtu() const noexcept = 0;
};

}  // namespace awgcore::ports
