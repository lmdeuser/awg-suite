#pragma once
#include <cstdint>
#include <span>
#include <string_view>

namespace awgcore::ports {
class IProtoSink {
public:
    virtual ~IProtoSink() = default;
    virtual bool send_frame(std::string_view tag, std::span<const std::uint8_t> payload) noexcept = 0;
};
}  // namespace awgcore::ports
