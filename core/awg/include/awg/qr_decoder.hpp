#pragma once
#include <cstdint>
#include <span>
#include <string>
#include "awg/profile.hpp"

namespace awgcore::awg {

inline constexpr int kMaxQrImageDim = 4096;

Result<std::string> decode_qr_luma(std::span<const std::uint8_t> gray, int width, int height);
Result<std::string> decode_qr_rgba(std::span<const std::uint8_t> rgba, int width, int height);
Result<AwgProfile> import_qr_luma(std::span<const std::uint8_t> gray, int width, int height,
                                  const ParseOptions& opts = {});
Result<AwgProfile> import_qr_rgba(std::span<const std::uint8_t> rgba, int width, int height,
                                  const ParseOptions& opts = {});

}  // namespace awgcore::awg
