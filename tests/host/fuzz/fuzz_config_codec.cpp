#include "awg/codec.hpp"
#include "awg/profile.hpp"
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    constexpr std::size_t kMaxFuzzBytes = 256U * 1024U;
    if (data == nullptr || size == 0U || size > kMaxFuzzBytes) {
        return 0;
    }
    const std::string_view text(reinterpret_cast<const char*>(data), size);
    const std::span<const std::uint8_t> bytes(data, size);

    (void)awgcore::awg::import_profile_auto(text);
    (void)awgcore::awg::decode_vpn_uri(text);
    (void)awgcore::awg::quncompress(bytes);
    (void)awgcore::awg::parse_conf(text);
    (void)awgcore::awg::parse_conf(text, awgcore::awg::ParseOptions{.awg_go_cps_strict = true});
    (void)awgcore::awg::parse_vpn_json(text);
    (void)awgcore::awg::parse_backup_json(text);
    if (size <= 32768U) {
        (void)awgcore::awg::parse_cps_tags(text);
    }
    return 0;
}
