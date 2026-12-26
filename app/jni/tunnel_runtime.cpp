#include "tunnel_runtime.hpp"
#include <array>
#include <atomic>
#include <cerrno>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <poll.h>
#include <sys/eventfd.h>
#include <thread>
#include <unistd.h>
#include <vector>
#include "awg/iface.hpp"
#include "net/mss.hpp"
#include "policy/policy.hpp"
#include "netstack/netstack.hpp"
#include "resolver/guards.hpp"

extern "C" {
#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wc99-extensions"
#endif
#include "libawgbridge.h"
#ifdef __clang__
#pragma clang diagnostic pop
#endif
}

namespace awgcore::jni_rt {
namespace {

struct NoopResolver final : ports::IAsyncResolver {
    bool resolve_wire_async(std::span<const std::uint8_t>, WireCb) noexcept override { return false; }
};

struct TunDecider final : ports::IDecider {
    policy::PolicyEngine engine;
    std::shared_ptr<ports::IDecider> external;
    std::uint32_t dns_ipv4_host{0x0AFF0001u};
    resolver::DohEndpointSet doh_set{};
    TunDecider(std::string_view mode, std::shared_ptr<ports::IDecider> ext, std::uint32_t dns_ip)
        : engine([mode] {
              policy::Rules rules;
              rules.tunnel_active = true;
              rules.default_vpn = mode != "direct";
              return rules;
          }()),
          external(std::move(ext)),
          dns_ipv4_host(dns_ip) {}
    ports::Decision decide(const ports::FlowKey& flow) const noexcept override {
        if (flow.dst_ipv4 == dns_ipv4_host && flow.dst_port == 53U &&
            (flow.proto == ports::Proto::Tcp || flow.proto == ports::Proto::Udp)) {
            return {ports::Direction::Local, "tun_dns"};
        }
        if (flow.dst_ipv4 == dns_ipv4_host && flow.dst_port == 853U &&
            (flow.proto == ports::Proto::Tcp || flow.proto == ports::Proto::Udp)) {
            return {ports::Direction::Block, "tun_dot_reject"};
        }
        const auto dec = external ? external->decide(flow) : engine.decide(flow);
        if (dec.dir == ports::Direction::Direct &&
            std::string_view(dec.rule) != "horizon_lan_dns" &&
            (flow.proto == ports::Proto::Tcp || flow.proto == ports::Proto::Udp) &&
            (flow.dst_port == 53U || flow.dst_port == 853U)) {
            resolver::GuardConfig gcfg{};
            gcfg.tun_dns_ipv4_host = dns_ipv4_host;
            gcfg.enforce_local_dns = true;
            gcfg.block_wan_plaintext_dns = true;
            const auto gproto = (flow.proto == ports::Proto::Tcp) ? resolver::GuardProto::Tcp : resolver::GuardProto::Udp;
            if (resolver::evaluate_dns_egress_guard({gproto, flow.dst_ipv4, flow.dst_port, false}, gcfg, doh_set) !=
                resolver::GuardAction::Allow) {
                return {ports::Direction::Block, "dns_egress_guard"};
            }
        }
        return dec;
    }
};

struct TunFdSink final : ports::IPacketSink {
    int fd;
    explicit TunFdSink(int f) noexcept : fd(f) {}
    bool write_packet(std::span<const std::uint8_t> pkt) noexcept override {
        return fd >= 0 && !pkt.empty() && ::write(fd, pkt.data(), pkt.size()) == static_cast<ssize_t>(pkt.size());
    }
};

struct DropPacketSink final : ports::IPacketSink {
    bool write_packet(std::span<const std::uint8_t>) noexcept override { return false; }
};

struct VpnIfaceSink final : ports::IPacketSink {
    awg::GoAwgIface& iface;
    std::atomic<std::uint64_t>& tx_bytes;
    VpnIfaceSink(awg::GoAwgIface& i, std::atomic<std::uint64_t>& tb) noexcept : iface(i), tx_bytes(tb) {}
    bool write_packet(std::span<const std::uint8_t> pkt) noexcept override {
        if (!iface.write_packet(pkt)) return false;
        tx_bytes.fetch_add(static_cast<std::uint64_t>(pkt.size()), std::memory_order_relaxed);
        return true;
    }
};

awg::AwgBridgeApi make_api() noexcept {
    return awg::AwgBridgeApi{
        &awgbridge_awg_create, &awgbridge_awg_set_uapi, &awgbridge_awg_get_uapi,
        &awgbridge_awg_up, &awgbridge_awg_down, &awgbridge_awg_rebind,
        &awgbridge_awg_write_packet, &awgbridge_awg_read_packet, &awgbridge_awg_stats,
        &awgbridge_awg_close, &awgbridge_free_str,
    };
}

constexpr std::size_t kRxPoolSlots = 256;
constexpr std::size_t kMinRxSlotSize = 2048;

struct RxSlot { std::vector<std::uint8_t> buf; };
struct RxReadyEntry { std::uint16_t slot_idx{0}; std::uint16_t len{0}; };

struct Session {
    int tun_fd{-1}, wakeup_fd{-1};
    std::uint16_t mtu{1280}, mss_clamp{1240};
    std::size_t rx_slot_cap{kMinRxSlotSize};
    std::atomic<bool> stop{false};
    bool standby_direct{false};
    std::atomic<std::uint64_t> net_handle{0};
    std::atomic<std::uint64_t> vpn_rx_bytes{0}, vpn_tx_bytes{0}, rx_pool_drops{0};
    std::mutex q_mu, stats_mu, iface_mu, rx_mu;
    std::vector<std::function<void()>> q;
    std::array<RxSlot, kRxPoolSlots> rx_pool{};
    std::array<std::uint16_t, kRxPoolSlots> rx_free{};
    std::size_t rx_free_top{kRxPoolSlots};
    std::array<RxReadyEntry, kRxPoolSlots> rx_ready{};
    std::size_t rx_ready_head{0}, rx_ready_tail{0}, rx_ready_count{0};
    std::unique_ptr<TunnelProtectPort> protect;
    std::unique_ptr<awg::GoAwgIface> iface;
    netstack::NetstackStats last_stats{};
    std::thread tun_thread, rx_thread;

    explicit Session(std::size_t slot_cap = kMinRxSlotSize)
        : rx_slot_cap(std::max<std::size_t>(kMinRxSlotSize, slot_cap)) {
        for (std::size_t i = 0; i < kRxPoolSlots; ++i) {
            rx_pool[i].buf.resize(rx_slot_cap);
            rx_free[i] = static_cast<std::uint16_t>(kRxPoolSlots - 1U - i);
        }
    }
    bool acquire_rx_slot(std::uint16_t& idx_out) noexcept {
        std::lock_guard<std::mutex> lk(rx_mu);
        if (rx_free_top == 0U) return false;
        idx_out = rx_free[--rx_free_top];
        return true;
    }
    void release_rx_slot(std::uint16_t idx) noexcept {
        std::lock_guard<std::mutex> lk(rx_mu);
        if (idx < kRxPoolSlots && rx_free_top < kRxPoolSlots) rx_free[rx_free_top++] = idx;
    }
    bool post_rx(std::uint16_t slot_idx, std::uint16_t len) noexcept {
        if (stop.load(std::memory_order_acquire) || wakeup_fd < 0) return false;
        {
            std::lock_guard<std::mutex> lk(rx_mu);
            if (rx_ready_count >= kRxPoolSlots) return false;
            rx_ready[rx_ready_tail] = RxReadyEntry{slot_idx, len};
            rx_ready_tail = (rx_ready_tail + 1U) % kRxPoolSlots;
            ++rx_ready_count;
        }
        const std::uint64_t one = 1;
        (void)::write(wakeup_fd, &one, sizeof(one));
        return true;
    }
    bool post(std::function<void()> fn) noexcept {
        if (!fn || stop.load(std::memory_order_acquire) || wakeup_fd < 0) return false;
        { std::lock_guard<std::mutex> lk(q_mu); q.push_back(std::move(fn)); }
        const std::uint64_t one = 1;
        return ::write(wakeup_fd, &one, sizeof(one)) == static_cast<ssize_t>(sizeof(one));
    }
};

std::mutex g_lifecycle_mu;
std::mutex g_mu;
std::shared_ptr<Session> g_rt;

void stop_tunnel_locked() noexcept {
    std::shared_ptr<Session> s;
    { std::lock_guard<std::mutex> lk(g_mu); s = std::move(g_rt); }
    if (!s) return;
    s->stop.store(true, std::memory_order_release);
    { std::lock_guard<std::mutex> ilk(s->iface_mu); if (s->iface) (void)s->iface->down(); }
    if (s->wakeup_fd >= 0) { const std::uint64_t one = 1; (void)::write(s->wakeup_fd, &one, sizeof(one)); }
    if (s->rx_thread.joinable()) s->rx_thread.join();
    if (s->tun_thread.joinable()) s->tun_thread.join();
    { std::lock_guard<std::mutex> lk(s->q_mu); s->q.clear(); }
    { std::lock_guard<std::mutex> ilk(s->iface_mu); s->iface.reset(); }
    if (s->wakeup_fd >= 0) { ::close(s->wakeup_fd); s->wakeup_fd = -1; }
    if (s->tun_fd >= 0) { ::close(s->tun_fd); s->tun_fd = -1; }
}

void drain_wakeup_fd(Session& s) noexcept {
    std::uint64_t val = 0;
    while (::read(s.wakeup_fd, &val, sizeof(val)) == static_cast<ssize_t>(sizeof(val))) {}
}

void drain_rx_queue(Session& s, netstack::TunBridge& bridge) noexcept {
    std::array<RxReadyEntry, 32> batch{};
    for (;;) {
        std::size_t count = 0;
        {
            std::lock_guard<std::mutex> lk(s.rx_mu);
            while (count < batch.size() && s.rx_ready_count > 0U) {
                batch[count++] = s.rx_ready[s.rx_ready_head];
                s.rx_ready_head = (s.rx_ready_head + 1U) % kRxPoolSlots;
                --s.rx_ready_count;
            }
        }
        if (count == 0U) break;
        for (std::size_t i = 0; i < count; ++i) {
            const auto& e = batch[i];
            if (e.slot_idx < kRxPoolSlots && e.len > 0U && e.len <= s.rx_slot_cap) {
                bridge.on_tun_rx_from_vpn(std::span<const std::uint8_t>(s.rx_pool[e.slot_idx].buf.data(), e.len));
            }
        }
        std::lock_guard<std::mutex> lk(s.rx_mu);
        for (std::size_t i = 0; i < count; ++i) {
            if (batch[i].slot_idx < kRxPoolSlots && s.rx_free_top < kRxPoolSlots) {
                s.rx_free[s.rx_free_top++] = batch[i].slot_idx;
            }
        }
    }
}

void drain_tun_queue(Session& s) noexcept {
    std::vector<std::function<void()>> todo;
    { std::lock_guard<std::mutex> lk(s.q_mu); todo.swap(s.q); }
    for (auto& fn : todo) if (fn) fn();
}

}  // namespace

int start_tunnel(const TunnelConfig& cfg, std::unique_ptr<TunnelProtectPort> protect,
                 MakeResolverFn make_resolver, PostFn post_to_resolver,
                 std::shared_ptr<ports::IDecider> external_decider,
                 UidResolverFn uid_resolver) noexcept {
    std::lock_guard<std::mutex> lclk(g_lifecycle_mu);
    stop_tunnel_locked();
    if (cfg.tun_fd < 0 || (!cfg.direct_standby && cfg.uapi.empty()) || !protect) {
        if (cfg.tun_fd >= 0) ::close(cfg.tun_fd);
        return -EINVAL;
    }
    const int flags = ::fcntl(cfg.tun_fd, F_GETFL, 0);
    if (flags >= 0) (void)::fcntl(cfg.tun_fd, F_SETFL, flags | O_NONBLOCK);

    const std::uint16_t eff_mtu = (cfg.mtu >= 576U && cfg.mtu <= 9000U) ? cfg.mtu : 1280U;
    const std::uint16_t eff_mss = eff_mtu > 40U ? static_cast<std::uint16_t>(eff_mtu - 40U) : 1240U;
    const std::size_t slot_cap = std::max<std::size_t>(kMinRxSlotSize, static_cast<std::size_t>(eff_mtu) + 64U);
    auto s = std::make_shared<Session>(slot_cap);
    s->tun_fd = cfg.tun_fd;
    s->standby_direct = cfg.direct_standby;
    s->wakeup_fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    s->net_handle.store(cfg.net_handle, std::memory_order_release);
    s->protect = std::move(protect);
    if (s->wakeup_fd < 0) { ::close(s->tun_fd); return -errno; }

    const std::uint32_t eff_tun_ip = cfg.tun_ipv4_host ? cfg.tun_ipv4_host : 0x0AFF0002u;
    const std::uint32_t eff_dns_ip = cfg.dns_ipv4_host ? cfg.dns_ipv4_host : 0x0AFF0001u;
    s->mtu = eff_mtu;
    s->mss_clamp = eff_mss;
    if (!cfg.direct_standby) {
        s->iface = std::make_unique<awg::GoAwgIface>(make_api(), *s->protect, cfg.net_handle, eff_mtu);
        if (!s->iface->set_uapi(cfg.uapi) || !s->iface->up()) {
            s->iface.reset();
            ::close(s->wakeup_fd);
            ::close(s->tun_fd);
            return -EIO;
        }
    }

    PostFn post_to_tun = [wk = std::weak_ptr<Session>(s)](std::function<void()> fn) {
        auto sp = wk.lock(); return sp && sp->post(std::move(fn));
    };
    std::unique_ptr<ports::IAsyncResolver> owned_res = make_resolver ? make_resolver(post_to_tun) : nullptr;
    if (!owned_res) owned_res = std::make_unique<NoopResolver>();
    auto shared_res = std::shared_ptr<ports::IAsyncResolver>(std::move(owned_res));
    const std::string mode = cfg.split_mode;

    s->tun_thread = std::thread([s, shared_res, post_to_tun, post_to_resolver, mode, nh = cfg.net_handle,
                                 eff_mtu, eff_mss, eff_tun_ip, eff_dns_ip, ext = std::move(external_decider),
                                 uid_res = std::move(uid_resolver)]() mutable {
        TunDecider dec(mode, ext, eff_dns_ip);
        TunFdSink tun_sink(s->tun_fd);
        DropPacketSink drop_sink;
        std::unique_ptr<VpnIfaceSink> iface_sink;
        if (s->iface) iface_sink = std::make_unique<VpnIfaceSink>(*s->iface, s->vpn_tx_bytes);
        ports::IPacketSink& vpn_sink = iface_sink ? static_cast<ports::IPacketSink&>(*iface_sink)
                                                  : static_cast<ports::IPacketSink&>(drop_sink);
        net::MssClamper mss;
        ports::NetstackConfig ncfg{}; ncfg.mtu = eff_mtu; ncfg.mss_clamp = eff_mss; ncfg.tun_ipv4_host = eff_tun_ip; ncfg.dns_ipv4_host = eff_dns_ip; ncfg.net_handle = nh;
        netstack::TunBridge bridge(ncfg, dec, tun_sink, vpn_sink, *s->protect, mss, *shared_res);
        if (post_to_resolver) bridge.set_cross_loop_dispatch(post_to_tun, post_to_resolver);
        if (uid_res) bridge.set_uid_resolver(std::move(uid_res));

        std::vector<netstack::PollFdEntry> dfds; std::vector<pollfd> pfds; std::vector<std::uint8_t> buf(s->rx_slot_cap);
        while (!s->stop.load(std::memory_order_acquire)) {
            drain_wakeup_fd(*s);
            drain_rx_queue(*s, bridge);
            drain_tun_queue(*s);
            bridge.set_net_handle(s->net_handle.load(std::memory_order_acquire));
            bridge.poll_timers();
            { std::lock_guard<std::mutex> lk(s->stats_mu); s->last_stats = bridge.stats(); }

            dfds.clear(); bridge.collect_poll_fds(dfds);
            pfds.clear(); pfds.push_back({s->tun_fd, POLLIN, 0}); pfds.push_back({s->wakeup_fd, POLLIN, 0});
            for (const auto& e : dfds) {
                short ev = 0; if (e.want_read) ev |= POLLIN; if (e.want_write) ev |= POLLOUT;
                pfds.push_back({e.fd, ev, 0});
            }
            const std::uint32_t tmo = std::min<std::uint32_t>(bridge.next_timeout_ms(), 50U);
            if (::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), static_cast<int>(tmo)) > 0) {
                if ((pfds[0].revents & POLLIN) != 0) {
                    for (int k = 0; k < 32; ++k) {
                        const ssize_t n = ::read(s->tun_fd, buf.data(), buf.size());
                        if (n <= 0) break;
                        bridge.on_tun_packet({buf.data(), static_cast<std::size_t>(n)});
                    }
                }
                if ((pfds[1].revents & POLLIN) != 0) {
                    drain_wakeup_fd(*s);
                    drain_rx_queue(*s, bridge);
                    drain_tun_queue(*s);
                }
                for (std::size_t i = 2; i < pfds.size(); ++i) {
                    if (pfds[i].revents != 0) {
                        bridge.on_fd_event(pfds[i].fd, (pfds[i].revents & (POLLIN | POLLHUP)) != 0,
                                           (pfds[i].revents & POLLOUT) != 0, (pfds[i].revents & (POLLERR | POLLNVAL)) != 0);
                    }
                }
            }
        }
    });

    if (!cfg.direct_standby) {
        s->rx_thread = std::thread([s]() {
            std::vector<std::uint8_t> scratch(s->rx_slot_cap);
            while (!s->stop.load(std::memory_order_acquire)) {
                std::uint16_t slot_idx = 0;
                if (!s->acquire_rx_slot(slot_idx)) {
                    const std::size_t n = s->iface->read_packet(scratch, 50);
                    if (n > 0U) s->rx_pool_drops.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                const std::size_t n = s->iface->read_packet(s->rx_pool[slot_idx].buf, 50);
                if (n > 0U && n <= s->rx_slot_cap && !s->stop.load(std::memory_order_acquire)) {
                    s->vpn_rx_bytes.fetch_add(static_cast<std::uint64_t>(n), std::memory_order_relaxed);
                    if (!s->post_rx(slot_idx, static_cast<std::uint16_t>(n))) {
                        s->release_rx_slot(slot_idx);
                        s->rx_pool_drops.fetch_add(1, std::memory_order_relaxed);
                    }
                } else {
                    s->release_rx_slot(slot_idx);
                }
            }
        });
    }

    { std::lock_guard<std::mutex> lk(g_mu); g_rt = std::move(s); }
    return 0;
}

void stop_tunnel() noexcept {
    std::lock_guard<std::mutex> lclk(g_lifecycle_mu);
    stop_tunnel_locked();
}

void on_tunnel_network_changed(std::uint64_t net_handle) noexcept {
    std::shared_ptr<Session> s; { std::lock_guard<std::mutex> lk(g_mu); s = g_rt; }
    if (!s || s->stop.load(std::memory_order_acquire)) return;
    s->net_handle.store(net_handle, std::memory_order_release);
    if (s->protect) s->protect->update_net_handle(net_handle);
    std::lock_guard<std::mutex> ilk(s->iface_mu);
    if (!s->stop.load(std::memory_order_acquire) && s->iface) (void)s->iface->rebind(net_handle);
}

bool is_tunnel_active() noexcept {
    std::lock_guard<std::mutex> lk(g_mu);
    return g_rt != nullptr && !g_rt->stop.load(std::memory_order_acquire) && !g_rt->standby_direct;
}

bool watchdog_stats(bool& active_out, ports::IfaceStats& stats_out) noexcept {
    active_out = false;
    stats_out = {};
    std::shared_ptr<Session> s; { std::lock_guard<std::mutex> lk(g_mu); s = g_rt; }
    if (!s || s->stop.load(std::memory_order_acquire)) return false;
    std::lock_guard<std::mutex> ilk(s->iface_mu);
    if (!s->iface) return false;
    active_out = true;
    (void)s->iface->stats(stats_out);
    stats_out.tx_bytes = s->vpn_tx_bytes.load(std::memory_order_relaxed);
    stats_out.rx_bytes = s->vpn_rx_bytes.load(std::memory_order_relaxed);
    return true;
}

std::string tunnel_stats_json(std::uint64_t resolver_flushes, int resolver_protected_fds,
                              bool resolver_skipped_net, std::uint64_t path_changes) noexcept {
    std::shared_ptr<Session> s; { std::lock_guard<std::mutex> lk(g_mu); s = g_rt; }
    if (!s) {
        return "{\"active\":false,\"standby_direct\":false,\"mtu\":1280,\"mss_clamp\":1240,\"protected_fds\":" + std::to_string(resolver_protected_fds) +
               ",\"setsocknetwork_skipped\":" + (resolver_skipped_net ? "true" : "false") +
               ",\"resolver_flush_count\":" + std::to_string(resolver_flushes) +
               ",\"path_changes\":" + std::to_string(path_changes) +
               ",\"vpn_rx_bytes\":0,\"vpn_tx_bytes\":0,\"rx_pool_drops\":0}";
    }
    netstack::NetstackStats st{}; { std::lock_guard<std::mutex> lk(s->stats_mu); st = s->last_stats; }
    const int p_fds = (s->protect ? s->protect->protected_fd_count() : 0) + resolver_protected_fds;
    const bool sk = s->protect ? s->protect->was_setsocknetwork_skipped() : resolver_skipped_net;
    return std::string("{\"active\":") + (s->standby_direct ? "false" : "true") +
           ",\"standby_direct\":" + (s->standby_direct ? "true" : "false") +
           ",\"mtu\":" + std::to_string(s->mtu) + ",\"mss_clamp\":" + std::to_string(s->mss_clamp) + ",\"net_handle\":" +
           std::to_string(s->net_handle.load(std::memory_order_acquire)) +
           ",\"protected_fds\":" + std::to_string(p_fds) + ",\"setsocknetwork_skipped\":" + (sk ? "true" : "false") +
           ",\"path_changes\":" + std::to_string(path_changes) + ",\"vpn_tx_packets\":" + std::to_string(st.vpn_tx_packets) +
           ",\"vpn_rx_packets\":" + std::to_string(st.vpn_rx_packets) +
           ",\"vpn_tx_bytes\":" + std::to_string(s->vpn_tx_bytes.load(std::memory_order_relaxed)) +
           ",\"vpn_rx_bytes\":" + std::to_string(s->vpn_rx_bytes.load(std::memory_order_relaxed)) +
           ",\"rx_pool_drops\":" + std::to_string(s->rx_pool_drops.load(std::memory_order_relaxed)) +
           ",\"local_dns_udp\":" + std::to_string(st.local_dns_udp) +
           ",\"local_dns_tcp\":" + std::to_string(st.local_dns_tcp) + ",\"direct_tcp_flows\":" + std::to_string(st.direct_tcp_flows) +
           ",\"direct_udp_flows\":" + std::to_string(st.direct_udp_flows) + ",\"blocked_packets\":" + std::to_string(st.blocked_packets) +
           ",\"dropped_ipv6\":" + std::to_string(st.dropped_ipv6) + ",\"resolver_flush_count\":" + std::to_string(resolver_flushes) + "}";
}

}  // namespace awgcore::jni_rt
