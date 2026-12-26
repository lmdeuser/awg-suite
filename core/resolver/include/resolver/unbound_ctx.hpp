#pragma once
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>
#include "awgcore/ports/i_protect_fd.hpp"
#include "resolver/event_loop.hpp"
#include "resolver/unbound_opts.hpp"

namespace awgcore::resolver {
enum class ProtectMode : std::uint8_t { TunnelLoopback, DirectProtected };
struct ResolveResult { int rcode{0}; std::vector<std::uint8_t> packet; int sec{0}; std::string why_bogus; bool ratelimited{false}; };
using ResolveCallback = std::function<void(ResolveResult)>;

class UnboundEventContext {
public:
    static constexpr std::size_t kMaxContexts = 4;
    UnboundEventContext(EventLoop& loop, CacheProfile profile, bool disable_ipv6, ProtectMode protect_mode,
                        ports::IProtectFd* protect_fd = nullptr, std::uint64_t net_handle = 0) noexcept;
    ~UnboundEventContext() noexcept;
    UnboundEventContext(const UnboundEventContext&) = delete;
    UnboundEventContext& operator=(const UnboundEventContext&) = delete;
    bool ok() const noexcept;
    static std::size_t active_contexts() noexcept;
    bool set_option(std::string_view key, std::string_view val) noexcept;
    bool zone_add(std::string_view zone, std::string_view type) noexcept;
    bool add_ta_autr(std::string_view path) noexcept;
    bool add_ta_file(std::string_view path) noexcept;
    bool configure_from_text(std::string_view config_text, std::string_view state_dir) noexcept;
    bool reconfigure_from_text(std::string_view config_text, std::string_view state_dir) noexcept;
    bool resolve_event(std::string_view qname, int rrtype, int rrclass, ResolveCallback cb) noexcept;
    bool flush_negative() noexcept;
    bool flush_infra_all() noexcept;
    void set_net_handle(std::uint64_t net_handle) noexcept;
    std::uint64_t flush_count() const noexcept;
private:
    struct Impl; std::shared_ptr<Impl> impl_;
};
}  // namespace awgcore::resolver
