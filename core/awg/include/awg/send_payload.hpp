#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include "awgcore/ports/i_clock.hpp"
#include "awgcore/ports/i_protect_fd.hpp"
#include "awgcore/ports/i_rng.hpp"

namespace awgcore::awg {

inline constexpr std::uint16_t kMaxSendPayloadRandomLen = 1000U;
inline constexpr std::size_t kMaxSendPayloadExpandedBytes = 8192U;

struct SendPayloadStep {
    std::string protocol{"udp"};
    std::string resolved_ip;
    std::uint16_t port{0};
    std::uint32_t timeout_ms{2000U};
    std::string payload_expr;
    std::string expected_response_expr;
};

bool expand_send_payload_tokens(std::string_view expr, ports::IRng& rng,
                                std::vector<std::uint8_t>& bytes_out,
                                std::string& error_out) noexcept;

bool parse_expected_response_bytes(std::string_view expected_response, ports::IRng& rng,
                                   std::vector<std::uint8_t>& bytes_out,
                                   std::string& error_out) noexcept;

bool execute_send_payload_step(const SendPayloadStep& step, ports::IProtectFd& protect,
                               ports::IRng& rng, const ports::IClock& clock,
                               std::uint64_t net_handle, std::string& error_out) noexcept;

}  // namespace awgcore::awg
