#pragma once
#include <cstdint>
#include <span>
#include <string_view>

namespace awgcore::resolver {

enum class CacheProfile : std::uint8_t {
    Primary4m8m,
    PrimaryCompact2m4m,
    Secondary256k512k,
};

struct UnboundOption {
    std::string_view key;
    std::string_view val;
};

struct VendorSmokeReport {
    std::string_view version;
    bool event_ctx_created{false};
    int protect_cb_before_finalize{-1};
    int protect_cb_after_finalize{-1};
    int options_applied{0};
    int options_failed{0};
};

std::string_view unbound_version() noexcept;
std::span<const UnboundOption> baseline_options(CacheProfile profile, bool disable_ipv6) noexcept;
VendorSmokeReport run_vendor_unbound_smoke(CacheProfile profile, bool disable_ipv6) noexcept;

}  // namespace awgcore::resolver
