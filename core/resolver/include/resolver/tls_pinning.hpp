#pragma once
#include <cstdint>
#include <string>

namespace awgcore::resolver {
enum class PinningMode : std::uint8_t { PinnedBundle, SystemCa };
struct TlsPinningConfig {
    std::string bundle_path;
    std::string system_ca_bundle_path;
    bool allow_system_fallback{true};
};
struct TlsPinningResult {
    bool ok{false};
    PinningMode mode{PinningMode::SystemCa};
    std::string mode_label;
    std::string resolved_cert_bundle_path;
    bool use_tls_system_cert{false};
    int cert_count{0};
    std::string error;
};
TlsPinningResult resolve_tls_pinning(const TlsPinningConfig& cfg) noexcept;
std::string render_tls_pinning_server_options(const TlsPinningResult& pin) noexcept;
}  // namespace awgcore::resolver
