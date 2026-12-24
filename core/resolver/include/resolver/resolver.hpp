#pragma once
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>
#include "awgcore/ports/i_async_resolver.hpp"
#include "awgcore/ports/i_clock.hpp"
#include "awgcore/ports/i_resolver.hpp"

namespace awgcore::resolver {
class ILearnSink;
class LearnEngine;
class UnboundEventContext;

class DnsFront {
public:
    DnsFront(ports::IResolver& backend, ports::IClock& clock) noexcept;
    std::size_t handle_query(std::span<const std::uint8_t> query, std::span<std::uint8_t> reply) noexcept;
    std::int64_t last_query_ms() const noexcept;
private:
    ports::IResolver& backend_; ports::IClock& clock_; std::int64_t last_ms_{0};
};

struct DnsQueryView {
    std::uint16_t txid{0};
    bool rd{false};
    std::string qname;
    std::uint16_t qtype{0};
    std::uint16_t qclass{0};
    std::size_t qd_end{0};
};

std::optional<DnsQueryView> parse_dns_query(std::span<const std::uint8_t> query) noexcept;
std::vector<std::uint8_t> make_dns_error_reply(
    std::span<const std::uint8_t> query, int rcode, const DnsQueryView* qv = nullptr) noexcept;

class AsyncDnsFront {
public:
    using WireReplyCallback = std::function<void(std::vector<std::uint8_t>)>;
    AsyncDnsFront(UnboundEventContext& ctx, const LearnEngine* learn = nullptr,
                  ILearnSink* sink = nullptr, bool kill_switch = false) noexcept;
    void set_kill_switch(bool enabled) noexcept { kill_switch_ = enabled; }
    bool resolve_wire_async(std::span<const std::uint8_t> query, WireReplyCallback cb) noexcept;
private:
    UnboundEventContext& ctx_;
    const LearnEngine* learn_{nullptr};
    ILearnSink* sink_{nullptr};
    bool kill_switch_{false};
};

class CrossLoopAsyncResolver final : public ports::IAsyncResolver {
public:
    using PostFn = std::function<bool(std::function<void()>)>;
    CrossLoopAsyncResolver(AsyncDnsFront& front, PostFn post_to_resolver, PostFn post_to_caller) noexcept;
    ~CrossLoopAsyncResolver() override;
    bool resolve_wire_async(std::span<const std::uint8_t> query, WireCb cb) noexcept override;
private:
    AsyncDnsFront& front_;
    PostFn post_to_resolver_;
    PostFn post_to_caller_;
    std::shared_ptr<int> alive_{std::make_shared<int>(1)};
};
}  // namespace awgcore::resolver
