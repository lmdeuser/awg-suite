#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace awgcore::resolver {
inline constexpr std::array<std::string_view, 15> CLOUDFLARE_IPV4_NETWORKS{{
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22"}};

struct DohCidr {
    std::uint32_t network_host{0};
    std::uint32_t mask_host{0};
    std::uint8_t prefix{32};
    std::string canonical;
};

class DohEndpointSet {
public:
    void add(DohCidr c);
    bool contains(std::uint32_t ipv4_host_order) const noexcept;
    std::size_t size() const noexcept { return entries_.size(); }
    const std::vector<DohCidr>& entries() const noexcept { return entries_; }
private:
    std::vector<DohCidr> entries_;
};

struct DohParseResult { bool ok{false}; DohEndpointSet set; std::string error; };
std::string_view default_doh_endpoints_text() noexcept;
DohParseResult parse_doh_endpoints(std::string_view text) noexcept;
}  // namespace awgcore::resolver
