#pragma once
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace awgcore::feed {

struct DnsProbeAnswer {
    std::string name;
    bool ok{false};
    int rcode{-1};
    std::vector<std::string> ipv4_answers;
    std::string error;
};

struct AdblockProbeResult {
    bool ok{false};
    std::string verdict;
    DnsProbeAnswer blocked;
    DnsProbeAnswer control;
    std::string error;
};

DnsProbeAnswer inspect_dns_a_reply(std::string_view qname, std::span<const std::uint8_t> wire_reply);

AdblockProbeResult evaluate_adblock_probe(
    std::string_view blocked_domain,
    std::span<const std::uint8_t> blocked_wire_reply,
    std::string_view control_domain,
    std::span<const std::uint8_t> control_wire_reply,
    std::string_view verdict = "always_null");

std::string adblock_probe_to_json(const AdblockProbeResult& res);

}  // namespace awgcore::feed
