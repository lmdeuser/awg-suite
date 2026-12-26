#include "tun_bridge_priv.hpp"
#include <vector>

namespace awgcore::netstack {

TunBridge::Impl::Impl(ports::NetstackConfig c, ports::IDecider& d, ports::IPacketSink& ts,
                      ports::IPacketSink& vs, ports::IProtectFd& pf,
                      ports::IMssClamper& mc, ports::IAsyncResolver& ar) noexcept
    : cfg(c), decider(d), tun_sink(ts), vpn_sink(vs), protect(pf), mss_clamper(mc), resolver(ar),
      net_handle_atomic(c.net_handle) {
    lwip_ready = init_lwip();
}

TunBridge::Impl::~Impl() noexcept {
    alive.reset();
    teardown_lwip();
}

void TunBridge::Impl::drain_cmds() noexcept {
    std::vector<std::function<void()>> todo;
    {
        std::lock_guard<std::mutex> lk(dispatch_mu);
        todo.swap(pending_cmds);
    }
    for (auto& fn : todo) {
        if (fn) fn();
    }
}

void TunBridge::Impl::post_tun_task(std::function<void()> fn) noexcept {
    if (!fn) return;
    PostFn p;
    {
        std::lock_guard<std::mutex> lk(dispatch_mu);
        p = post_to_tun;
        if (!p) {
            pending_cmds.push_back(std::move(fn));
            return;
        }
    }
    (void)p(std::move(fn));
}

void TunBridge::Impl::post_listener_task(std::function<void()> fn) noexcept {
    if (!fn) return;
    PostFn p;
    {
        std::lock_guard<std::mutex> lk(dispatch_mu);
        p = post_to_listener;
    }
    if (p) {
        (void)p(std::move(fn));
    } else {
        fn();
    }
}

void TunBridge::Impl::handle_local_udp_dns(std::span<const std::uint8_t> pkt, const ParsedIpv4& p) noexcept {
    ++stats_data.local_dns_udp;
    const auto query = pkt.subspan(p.payload_off, p.payload_len);
    std::weak_ptr<int> weak = alive;
    const std::uint32_t src_ip = p.src_ip, dst_ip = p.dst_ip;
    const std::uint16_t src_port = p.src_port, dst_port = p.dst_port;
    (void)resolver.resolve_wire_async(query, [this, weak, src_ip, src_port, dst_ip, dst_port](std::vector<std::uint8_t> rep) {
        if (rep.empty()) return;
        if (weak.expired()) return;
        const auto udp = build_ipv4_udp(dst_ip, dst_port, src_ip, src_port, rep);
        if (!udp.empty()) (void)tun_sink.write_packet(udp);
    });
}

TunBridge::TunBridge(ports::NetstackConfig cfg, ports::IDecider& decider, ports::IPacketSink& tun_sink,
                     ports::IPacketSink& vpn_sink, ports::IProtectFd& protect,
                     ports::IMssClamper& mss_clamper, ports::IAsyncResolver& resolver) noexcept
    : impl_(std::make_unique<Impl>(cfg, decider, tun_sink, vpn_sink, protect, mss_clamper, resolver)) {}

TunBridge::~TunBridge() = default;

bool TunBridge::ok() const noexcept { return impl_ && impl_->lwip_ready; }

void TunBridge::set_net_handle(std::uint64_t net_handle) noexcept {
    if (impl_) impl_->net_handle_atomic.store(net_handle, std::memory_order_release);
}

std::uint64_t TunBridge::net_handle() const noexcept {
    return impl_ ? impl_->net_handle_atomic.load(std::memory_order_acquire) : 0ULL;
}

void TunBridge::set_cross_loop_dispatch(PostFn post_to_tun, PostFn post_to_listener) noexcept {
    if (!impl_) return;
    std::lock_guard<std::mutex> lk(impl_->dispatch_mu);
    impl_->post_to_tun = std::move(post_to_tun);
    impl_->post_to_listener = std::move(post_to_listener);
}

void TunBridge::set_uid_resolver(UidResolverFn resolver) noexcept {
    if (!impl_) return;
    std::lock_guard<std::mutex> lk(impl_->dispatch_mu);
    impl_->uid_resolver = std::move(resolver);
}

std::int32_t TunBridge::Impl::lookup_flow_uid(const ParsedIpv4& p) noexcept {
    if (p.proto != 6U && p.proto != 17U) {
        return -1;
    }
    UidResolverFn fn;
    {
        std::lock_guard<std::mutex> lk(dispatch_mu);
        fn = uid_resolver;
    }
    if (!fn) {
        return -1;
    }
    const std::int64_t now = monotonic_ms_now();
    for (const auto& entry : uid_cache) {
        if (entry.proto == p.proto &&
            entry.src_ip == p.src_ip &&
            entry.src_port == p.src_port &&
            entry.dst_ip == p.dst_ip &&
            entry.dst_port == p.dst_port &&
            entry.expires_ms > now) {
            return entry.uid;
        }
    }
    const std::int32_t uid = fn(p.proto, p.src_ip, p.src_port, p.dst_ip, p.dst_port);
    const std::int64_t ttl_ms = (uid >= 0) ? kUidCacheTtlMs : 500LL;
    const UidCacheEntry rec{
        p.proto, p.src_ip, p.src_port, p.dst_ip, p.dst_port, uid, now + ttl_ms
    };
    if (uid_cache.size() < kUidCacheCap) {
        uid_cache.push_back(rec);
    } else {
        uid_cache[uid_cache_next % kUidCacheCap] = rec;
        uid_cache_next = (uid_cache_next + 1U) % kUidCacheCap;
    }
    return uid;
}

void TunBridge::on_tun_packet(std::span<const std::uint8_t> pkt) noexcept {
    if (!impl_ || !impl_->lwip_ready || pkt.size() < 20U) {
        if (impl_) ++impl_->stats_data.dropped_malformed;
        return;
    }
    const std::uint8_t ver = pkt[0] >> 4U;
    if (ver == 6U) { ++impl_->stats_data.dropped_ipv6; return; }
    ParsedIpv4 p{};
    if (!parse_ipv4_packet(pkt, p)) { ++impl_->stats_data.dropped_malformed; return; }

    const auto proto = (p.proto == 6U) ? ports::Proto::Tcp
                     : (p.proto == 17U) ? ports::Proto::Udp
                                        : ports::Proto::Icmp;
    const bool is_local_dns = (p.dst_ip == impl_->cfg.dns_ipv4_host && p.dst_port == 53U);
    const std::int32_t uid = is_local_dns ? -1 : impl_->lookup_flow_uid(p);
    auto dec = impl_->decider.decide({p.dst_ip, p.dst_port, proto, uid});
    if (p.dst_ip == impl_->cfg.dns_ipv4_host && p.dst_port == 853U && (p.proto == 17U || p.proto == 6U)) {
        dec.dir = ports::Direction::Block;
    } else if (p.dst_ip == impl_->cfg.dns_ipv4_host && p.dst_port == 53U &&
               (p.proto == 17U || p.proto == 6U) && dec.dir != ports::Direction::Block) {
        dec.dir = ports::Direction::Local;
    }
    if (dec.dir == ports::Direction::Block) {
        ++impl_->stats_data.blocked_packets;
        const auto rsp = (p.proto == 6U) ? build_ipv4_tcp_rst(pkt, p)
                       : (p.proto == 17U) ? build_ipv4_icmp_unreach(pkt, p, 3U)
                                          : std::vector<std::uint8_t>{};
        if (!rsp.empty()) (void)impl_->tun_sink.write_packet(rsp);
        return;
    }
    if (dec.dir == ports::Direction::Local) {
        if (p.dst_ip == impl_->cfg.dns_ipv4_host && p.dst_port == 53U) {
            if (p.proto == 17U) impl_->handle_local_udp_dns(pkt, p);
            else if (p.proto == 6U) impl_->handle_local_tcp_dns(pkt);
            return;
        }
        const auto rsp = (p.proto == 6U) ? build_ipv4_tcp_rst(pkt, p)
                       : (p.proto == 17U) ? build_ipv4_icmp_unreach(pkt, p, 3U)
                                          : std::vector<std::uint8_t>{};
        if (!rsp.empty()) (void)impl_->tun_sink.write_packet(rsp);
        return;
    }
    if (dec.dir == ports::Direction::Vpn) {
        ++impl_->stats_data.vpn_tx_packets;
        if (p.proto == 6U && (p.tcp_flags & 0x02U) != 0U) {
            std::vector<std::uint8_t> buf(pkt.begin(), pkt.begin() + static_cast<std::ptrdiff_t>(p.total_len));
            (void)impl_->mss_clamper.clamp_tcp_syn_mss(buf, impl_->cfg.mss_clamp);
            (void)impl_->vpn_sink.write_packet(buf);
            return;
        }
        (void)impl_->vpn_sink.write_packet(pkt.subspan(0U, p.total_len));
        return;
    }
    if (p.proto == 6U) impl_->handle_direct_tcp(pkt, p);
    else if (p.proto == 17U) impl_->handle_direct_udp(pkt, p);
    else if (p.proto == 1U) impl_->handle_direct_icmp(pkt, p);
}

void TunBridge::on_tun_rx_from_vpn(std::span<const std::uint8_t> pkt) noexcept {
    if (!impl_ || !impl_->lwip_ready || pkt.size() < 20U) return;
    if ((pkt[0] >> 4U) == 6U) { ++impl_->stats_data.dropped_ipv6; return; }
    ParsedIpv4 p{};
    if (!parse_ipv4_packet(pkt, p)) { ++impl_->stats_data.dropped_malformed; return; }
    if (p.proto == 6U && p.dst_ip == impl_->cfg.tun_ipv4_host && impl_->try_input_tun_tcp_from_vpn(pkt, p)) {
        return;
    }
    ++impl_->stats_data.vpn_rx_packets;
    if (p.proto == 6U && (p.tcp_flags & 0x02U) != 0U) {
        std::vector<std::uint8_t> buf(pkt.begin(), pkt.begin() + static_cast<std::ptrdiff_t>(p.total_len));
        (void)impl_->mss_clamper.clamp_tcp_syn_mss(buf, impl_->cfg.mss_clamp);
        (void)impl_->tun_sink.write_packet(buf);
        return;
    }
    (void)impl_->tun_sink.write_packet(pkt.subspan(0U, p.total_len));
}

void TunBridge::collect_poll_fds(std::vector<PollFdEntry>& out) const noexcept {
    out.clear();
    if (impl_) impl_->collect_direct_poll_fds(out);
}

void TunBridge::on_fd_event(int fd, bool readable, bool writable, bool err) noexcept {
    if (impl_) impl_->on_direct_fd_event(fd, readable, writable, err);
}

NetstackStats TunBridge::stats() const noexcept {
    return impl_ ? impl_->stats_data : NetstackStats{};
}

std::unique_ptr<ports::ITunnelStream> TunBridge::open_tcp_stream(
    std::string_view ip, std::uint16_t port, ports::ITunnelStreamListener& listener) noexcept {
    if (!impl_ || !impl_->lwip_ready) return nullptr;
    return impl_->open_tun_tcp_stream(ip, port, listener);
}

}  // namespace awgcore::netstack
