#pragma once
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace awgcore::resolver {
inline constexpr std::uint32_t MIN_RELATIVE_TTL = 60, MAX_RELATIVE_TTL = 86400;
inline constexpr std::uint32_t DEFAULT_TTL = 3600, MAX_RU_TLD_TTL = 900;
struct IpAddr {
    std::uint8_t family{0}; std::array<std::uint8_t, 16> bytes{};
    constexpr std::uint32_t v4_host() const noexcept { return (std::uint32_t{bytes[0]} << 24) | (std::uint32_t{bytes[1]} << 16) | (std::uint32_t{bytes[2]} << 8) | bytes[3]; }
    static constexpr IpAddr from_v4(std::uint32_t h) noexcept { return {4, {std::uint8_t(h >> 24), std::uint8_t(h >> 16), std::uint8_t(h >> 8), std::uint8_t(h)}}; }
    static constexpr IpAddr from_v6(std::array<std::uint8_t, 16> raw) noexcept { return {6, raw}; }
    bool operator==(const IpAddr&) const noexcept = default;
};
struct Ipv4Interval { std::uint32_t first{}, last{}; };
struct ExtractedIps { std::vector<IpAddr> ips; std::uint32_t ttl{DEFAULT_TTL}; };
enum class LearnDirection : std::uint8_t { None = 0, RuTld = 1, Direct = 2, Vpn = 3 };
std::uint32_t clamp_relative_ttl(std::uint32_t ttl) noexcept;
ExtractedIps extract_ips_from_wire(std::span<const std::uint8_t> wire, std::uint32_t default_ttl = DEFAULT_TTL) noexcept;
bool is_routable_domain_ip(const IpAddr& ip) noexcept;
bool is_public_ru_tld_ipv4(std::uint32_t ipv4, std::span<const Ipv4Interval> covered = {}) noexcept;
template <typename Pred> requires std::predicate<Pred, std::uint32_t>
bool is_public_ru_tld_ipv4(std::uint32_t ipv4, Pred&& covered) noexcept { return is_public_ru_tld_ipv4(ipv4) && !covered(ipv4); }
class SuffixTrie {
public:
    static constexpr std::size_t kMaxNodes = 65536;
    explicit SuffixTrie(bool with_static_ru_tlds = true);
    bool insert(std::string_view domain, LearnDirection dir);
    LearnDirection match(std::string_view qname) const noexcept;
    std::size_t node_count() const noexcept { return nodes_.size(); }
private:
    struct Child { std::string label; std::uint32_t node{}; };
    struct Node { LearnDirection dir{LearnDirection::None}; std::vector<Child> children; };
    std::vector<Node> nodes_;
};
class ILearnSink {
public:
    virtual ~ILearnSink() = default;
    virtual bool on_learned(LearnDirection dir, std::uint32_t ttl, std::span<const IpAddr> ips) noexcept = 0;
};
class LearnEngine {
public:
    explicit LearnEngine(SuffixTrie trie = SuffixTrie{}, std::uint32_t default_ttl = DEFAULT_TTL, std::vector<Ipv4Interval> covered = {}) noexcept;
    std::size_t on_wire_reply(std::string_view qname, std::span<std::uint8_t> wire_mutable, bool kill_switch, ILearnSink& sink) const noexcept;
private:
    SuffixTrie trie_; std::uint32_t default_ttl_{DEFAULT_TTL}; std::vector<Ipv4Interval> covered_;
};
}  // namespace awgcore::resolver
