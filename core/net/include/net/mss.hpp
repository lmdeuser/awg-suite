#pragma once
#include <cstdint>
#include <span>
#include "awgcore/ports/i_mss_clamper.hpp"

namespace awgcore::net {

inline constexpr std::uint16_t kDefaultTunMtu = 1280;
inline constexpr std::uint16_t kDefaultMssClamp = 1240;
inline constexpr std::uint16_t kTwoHopMssClamp = 1160;

std::uint16_t effective_mss_clamp(std::uint16_t mtu,
                                  std::uint16_t configured_mss = kDefaultMssClamp,
                                  bool two_hop = false) noexcept;

class MssClamper final : public ports::IMssClamper {
public:
    bool clamp_tcp_syn_mss(std::span<std::uint8_t> ipv4_pkt, std::uint16_t max_mss) const noexcept override;
};

}  // namespace awgcore::net
