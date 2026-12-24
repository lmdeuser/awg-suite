#pragma once
#include <cstdint>
#include <span>

namespace awgcore::ports {
class IMssClamper {
public:
    virtual ~IMssClamper() = default;
    virtual bool clamp_tcp_syn_mss(std::span<std::uint8_t> ipv4_pkt, std::uint16_t max_mss) const noexcept = 0;
};
}  // namespace awgcore::ports
