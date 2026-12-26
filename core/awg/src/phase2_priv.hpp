#pragma once
#include <cstdint>
#include <string>
#include <string_view>
#include "awg/phase2_codec.hpp"

namespace awgcore::awg::detail {

bool has_ctrl(std::string_view sv) noexcept;
std::string lower_ascii(std::string_view sv);
std::string_view trim_ws(std::string_view sv) noexcept;
int hex_val(char c) noexcept;
bool percent_decode(std::string_view in, std::string& out);
bool base64_decode_any(std::string_view in, std::string& out);
bool parse_port(std::string_view s, std::uint16_t& port) noexcept;

}  // namespace awgcore::awg::detail

namespace awgcore::awg {
Phase2ParseResult validate_phase2_spec(Phase2TransportSpec spec);
}  // namespace awgcore::awg
