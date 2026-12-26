#pragma once
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include "awgcore/ports/i_async_resolver.hpp"
#include "awgcore/ports/i_decider.hpp"
#include "awgcore/ports/i_protect_fd.hpp"
#include "awgcore/ports/i_tunnel_iface.hpp"

namespace awgcore::jni_rt {

struct TunnelProtectPort : ports::IProtectFd {
    virtual void update_net_handle(std::uint64_t net_handle) noexcept = 0;
    virtual int protected_fd_count() const noexcept = 0;
    virtual bool was_setsocknetwork_skipped() const noexcept = 0;
};

using PostFn = std::function<bool(std::function<void()>)>;
using MakeResolverFn = std::function<std::unique_ptr<ports::IAsyncResolver>(PostFn post_to_tun)>;
using UidResolverFn = std::function<std::int32_t(
    std::uint8_t proto,
    std::uint32_t src_ip,
    std::uint16_t src_port,
    std::uint32_t dst_ip,
    std::uint16_t dst_port)>;

struct TunnelConfig {
    int tun_fd{-1};
    std::string uapi;
    std::uint64_t net_handle{0};
    std::string split_mode{"ru-bypass"};
    std::string dns_upstream;
    std::uint16_t mtu{1280};
    std::uint32_t tun_ipv4_host{0x0AFF0002u};
    std::uint32_t dns_ipv4_host{0x0AFF0001u};
    bool direct_standby{false};
};

int start_tunnel(const TunnelConfig& cfg,
                 std::unique_ptr<TunnelProtectPort> protect,
                 MakeResolverFn make_resolver,
                 PostFn post_to_resolver,
                 std::shared_ptr<ports::IDecider> external_decider = nullptr,
                 UidResolverFn uid_resolver = nullptr) noexcept;
void stop_tunnel() noexcept;
void on_tunnel_network_changed(std::uint64_t net_handle) noexcept;
bool is_tunnel_active() noexcept;
bool watchdog_stats(bool& active_out, ports::IfaceStats& stats_out) noexcept;
std::string tunnel_stats_json(std::uint64_t resolver_flushes,
                              int resolver_protected_fds,
                              bool resolver_skipped_net,
                              std::uint64_t path_changes) noexcept;

}  // namespace awgcore::jni_rt
