#pragma once
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>
#include "awgcore/ports/i_clock.hpp"
#include "awgcore/ports/i_protect_fd.hpp"

namespace awgcore::net {
struct LatencyTarget {
    std::string id;
    std::string host;
    std::uint16_t port{443};
    bool in_tunnel{false};
};

using HostResolveFn = std::function<std::string(std::string_view host, std::uint64_t net_handle)>;

std::vector<LatencyTarget> parse_latency_targets_json(std::string_view json);
std::string probe_latencies_json(
    std::string_view targets_json,
    ports::IProtectFd& protect,
    std::uint64_t net_handle,
    const ports::IClock& clock,
    int timeout_ms = 1600,
    HostResolveFn resolver_fn = {});
}  // namespace awgcore::net
