#pragma once
#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "awgcore/ports/i_protect_fd.hpp"

namespace awgcore::bootstrap {
inline constexpr std::array<std::string_view, 2> DEFAULT_BOOTSTRAP_SERVERS{{"1.1.1.1", "9.9.9.9"}};
inline constexpr std::uint16_t DEFAULT_DOT_PORT = 853;
inline constexpr std::array<std::pair<std::string_view, std::string_view>, 10> DEFAULT_DOT_SNI{{
    {"1.1.1.1", "cloudflare-dns.com"}, {"1.0.0.1", "cloudflare-dns.com"},
    {"2606:4700:4700::1111", "cloudflare-dns.com"}, {"2606:4700:4700::1001", "cloudflare-dns.com"},
    {"9.9.9.9", "dns.quad9.net"}, {"149.112.112.112", "dns.quad9.net"},
    {"2620:fe::fe", "dns.quad9.net"}, {"2620:fe::9", "dns.quad9.net"},
    {"8.8.8.8", "dns.google"}, {"8.8.4.4", "dns.google"}}};
struct DnsResponseResult { std::vector<std::string> ips; bool definitive_reply{false}; };
struct DotQueryOptions { std::uint16_t qtype{1}, port{DEFAULT_DOT_PORT}; std::uint32_t timeout_ms{3000}; std::string server_hostname, ca_bundle_path; };
struct BootstrapOptions {
    std::vector<std::string> servers; bool os_fallback{true}, block_wan_plaintext_dns{true}, disable_ipv6{false};
    std::string cache_path, ca_bundle_path; std::uint16_t dot_port{DEFAULT_DOT_PORT}; std::uint32_t timeout_ms{3000};
    std::function<std::vector<std::string>(std::string_view, bool)> os_resolver;
};
struct BootstrapResult { bool ok{false}; std::vector<std::string> ips; std::string source, error; };
std::string_view default_dot_sni(std::string_view ip) noexcept;
std::optional<std::string> normalize_bootstrap_host(std::string_view raw);
std::vector<std::string> parse_bootstrap_servers(std::string_view raw, bool include_defaults = true);
std::vector<std::string> parse_bootstrap_servers(std::span<const std::string_view> tokens, bool include_defaults = true);
std::vector<std::uint8_t> build_dns_query(std::uint16_t txid, std::string_view host, std::uint16_t qtype = 1);
DnsResponseResult parse_dns_response(std::span<const std::uint8_t> pkt, std::uint16_t expected_id, std::uint16_t qtype = 1, std::string_view expected_host = {});
std::vector<std::string> resolve_via_server(std::string_view host, std::string_view server, ports::IProtectFd& protect_fd, std::uint64_t net_handle, const DotQueryOptions& opts = {});
std::map<std::string, std::vector<std::string>> read_endpoint_cache(std::string_view cache_path);
bool write_endpoint_cache(std::string_view cache_path, std::string_view host, const std::vector<std::string>& addresses);
BootstrapResult resolve_endpoint_bootstrap(std::string_view host, ports::IProtectFd& protect_fd, std::uint64_t net_handle, const BootstrapOptions& opts = {});
}  // namespace awgcore::bootstrap
