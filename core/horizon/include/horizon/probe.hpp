#pragma once
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include "awgcore/ports/i_clock.hpp"
#include "awgcore/ports/i_protect_fd.hpp"

namespace awgcore::horizon {

constexpr std::int64_t kHomeDotRecheckIntervalMs = 60000;
constexpr int kHorizonProbeTimeoutMs = 3000;
constexpr int kHomeDotProbeTimeoutMs = 1000;

struct HorizonProfile {
    std::string name{"home"};
    std::vector<std::string> subnets;
    std::string gateway;
    std::string tls_host;
    std::uint16_t tls_port{443};
    std::vector<std::string> spki_sha256;  // lowercase 64-char hex pins
    std::string local_zone{"home.arpa"};
    std::vector<std::string> local_dns_servers;
    bool standby_vpn{true};
    std::string tls_server_name;
};

struct HorizonConfResult {
    bool ok{false};
    HorizonProfile profile;
    std::string error;
};

struct UplinkSnapshot {
    std::string interface;
    std::vector<std::string> local_ips;  // IPv4/IPv6 addresses on this interface
    std::string gateway_v4;
    std::string gateway_v6;
    bool is_primary_default{false};
};

struct HorizonEvaluation {
    bool trusted{false};
    bool standby_home_gateway{false};
    std::string matched_horizon;
    std::string local_zone;
    std::vector<std::string> local_dns_servers;
    std::vector<std::string> sealed_zones;
    std::string observed_spki_sha256;
    std::string reason;
    std::string root_fallback_gateway;
};

struct SpkiProbeResult {
    bool ok{false};
    std::string spki_sha256_hex;
    std::string error;
};

// Normalize 64-hex (with optional colons) or sha256//base64 SPKI pin to lowercase 64-hex.
std::optional<std::string> normalize_spki_pin(std::string_view raw);

// Parse a single horizons.d/*.conf file.
HorizonConfResult parse_horizon_conf(std::string_view text, std::string_view default_name = "home");

// Extract SubjectPublicKeyInfo DER bytes and compute (hex, "sha256//" + base64).
std::optional<std::vector<std::uint8_t>> extract_spki_der_from_cert(std::span<const std::uint8_t> cert_der);
std::optional<std::pair<std::string, std::string>> compute_spki_sha256_pins(std::span<const std::uint8_t> cert_der);

// Real CERT_NONE TLS SPKI probe over protect_fd.protect_and_bind(fd, net_handle).
SpkiProbeResult probe_tls_spki_pin(
    std::string_view host,
    std::uint16_t port,
    std::string_view server_name,
    ports::IProtectFd& protect_fd,
    std::uint64_t net_handle,
    int timeout_ms = kHorizonProbeTimeoutMs);

// Verified TLS probe (SSL_VERIFY_PEER + hostname/SAN check) for DoT liveness recheck.
bool probe_tls_verified(
    std::string_view host,
    std::uint16_t port,
    std::string_view verify_host,
    std::string_view ca_bundle_path,
    ports::IProtectFd& protect_fd,
    std::uint64_t net_handle,
    int timeout_ms = kHomeDotProbeTimeoutMs);

// Evaluate configured horizon profiles against current uplinks with standby decoupling.
using SpkiProberFn = std::function<SpkiProbeResult(std::string_view host, std::uint16_t port, std::string_view sni, int timeout_ms)>;
HorizonEvaluation evaluate_horizons(
    std::span<const HorizonProfile> profiles,
    std::span<const UplinkSnapshot> uplinks,
    bool auto_home_horizon,
    const SpkiProberFn& prober,
    int timeout_ms = kHorizonProbeTimeoutMs);

std::string evaluation_to_json(const HorizonEvaluation& eval);

// Home-gateway root fallback + 60s DoT recheck state machine (SPEC 6.4).
class HomeDotRecheck {
public:
    explicit HomeDotRecheck(ports::IClock& clock) noexcept;
    bool update(const HorizonEvaluation& eval, bool tunnel_active, const std::function<bool()>& dot_probe_ok);
    bool fallback_active() const noexcept;
    std::string_view fallback_gateway() const noexcept;
    std::int64_t next_recheck_ms() const noexcept;
private:
    ports::IClock& clock_;
    bool fallback_active_{false};
    std::string fallback_gw_;
    std::int64_t next_recheck_ms_{0};
};

}  // namespace awgcore::horizon
