#pragma once
#include <cstdint>
#include <span>

namespace awgcore::ports {
class IPacketSink {
public:
    virtual ~IPacketSink() = default;
    virtual bool write_packet(std::span<const std::uint8_t> pkt) noexcept = 0;
};
}  // namespace awgcore::ports
