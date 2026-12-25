#include "tun_bridge_priv.hpp"
#include <algorithm>
#include <cerrno>
#include <mutex>
#include <unistd.h>
#include <vector>
#include "lwip/init.h"
#include "lwip/ip4.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"

extern "C" {
typedef struct netif* (*awg_route_src_fn)(const struct ip4_addr* src, const struct ip4_addr* dest, void* ctx);
void awg_lwip_set_route_src_hook(awg_route_src_fn fn, void* ctx);
}

namespace awgcore::netstack {
namespace {

std::once_flag g_lwip_init_once;

constexpr std::uint16_t rd_u16(std::span<const std::uint8_t> b, std::size_t o) noexcept {
    return static_cast<std::uint16_t>((std::uint16_t{b[o]} << 8U) | b[o + 1U]);
}

struct netif* route_src_cb(const ip4_addr_t* src, const ip4_addr_t*, void* ctx) noexcept {
    auto* impl = static_cast<TunBridge::Impl*>(ctx);
    if (!impl || !src) return nullptr;
    const std::uint32_t s = lwip_ntohl(src->addr);
    if (s == impl->cfg.dns_ipv4_host) return &impl->direct_netif;
    if (s == impl->cfg.tun_ipv4_host) return &impl->tun_tcp_netif;
    return nullptr;
}

err_t direct_netif_output(netif* nf, pbuf* p, const ip4_addr_t*) noexcept {
    auto* impl = static_cast<TunBridge::Impl*>(nf->state);
    if (!impl || !p || p->tot_len < 40U) return ERR_OK;
    std::vector<std::uint8_t> pkt(p->tot_len);
    pbuf_copy_partial(p, pkt.data(), p->tot_len, 0U);
    const std::size_t ihl = static_cast<std::size_t>(pkt[0] & 0x0FU) * 4U;
    if (ihl < 20U || pkt.size() < ihl + 20U || pkt[9] != 6U) return ERR_OK;
    const std::uint16_t sp = rd_u16(pkt, ihl);
    const std::uint16_t dp = rd_u16(pkt, ihl + 2U);
    if (sp == impl->direct_listen_port && impl->direct_listen_port != 0U) {
        for (const auto& f : impl->direct_tcp) {
            if (f && f->nat_src_port == dp) {
                (void)rewrite_ipv4_tcp_nat(pkt, ihl, f->orig_dst_ip, f->orig_dst_port, f->orig_src_ip, f->orig_src_port);
                (void)impl->tun_sink.write_packet(pkt);
                break;
            }
        }
        return ERR_OK;
    }
    (void)impl->tun_sink.write_packet(pkt);
    return ERR_OK;
}

err_t tun_tcp_netif_output(netif* nf, pbuf* p, const ip4_addr_t*) noexcept {
    auto* impl = static_cast<TunBridge::Impl*>(nf->state);
    if (!impl || !p || p->tot_len < 40U) return ERR_OK;
    std::vector<std::uint8_t> pkt(p->tot_len);
    pbuf_copy_partial(p, pkt.data(), p->tot_len, 0U);
    (void)impl->mss_clamper.clamp_tcp_syn_mss(pkt, impl->cfg.mss_clamp);
    (void)impl->vpn_sink.write_packet(pkt);
    return ERR_OK;
}

err_t common_netif_init(netif* nf, netif_output_fn out_fn, std::uint16_t mtu, char n0, char n1) noexcept {
    nf->name[0] = n0; nf->name[1] = n1;
    nf->mtu = mtu;
    nf->flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP;
    nf->output = out_fn;
    return ERR_OK;
}
err_t direct_netif_init(netif* nf) noexcept {
    auto* impl = static_cast<TunBridge::Impl*>(nf->state);
    return common_netif_init(nf, &direct_netif_output, impl ? impl->cfg.mtu : 1280U, 'd', 'n');
}
err_t tun_tcp_netif_init(netif* nf) noexcept {
    auto* impl = static_cast<TunBridge::Impl*>(nf->state);
    return common_netif_init(nf, &tun_tcp_netif_output, impl ? impl->cfg.mtu : 1280U, 't', 't');
}

void dns_tcp_flush(LocalDnsTcpConn* c) noexcept {
    if (!c || !c->pcb || c->closing) return;
    while (!c->tx_buf.empty()) {
        const u16_t snd = tcp_sndbuf(c->pcb);
        if (snd == 0U) break;
        const std::size_t n = std::min<std::size_t>(c->tx_buf.size(), snd);
        if (tcp_write(c->pcb, c->tx_buf.data(), static_cast<u16_t>(n), TCP_WRITE_FLAG_COPY) != ERR_OK) break;
        c->tx_buf.erase(c->tx_buf.begin(), c->tx_buf.begin() + static_cast<std::ptrdiff_t>(n));
    }
    (void)tcp_output(c->pcb);
}

void dns_tcp_close(LocalDnsTcpConn* c) noexcept {
    if (!c || c->closing) return;
    c->closing = true;
    if (c->pcb) {
        tcp_arg(c->pcb, nullptr); tcp_recv(c->pcb, nullptr); tcp_sent(c->pcb, nullptr); tcp_err(c->pcb, nullptr);
        (void)tcp_close(c->pcb);
        c->pcb = nullptr;
    }
    if (c->owner) {
        auto& v = c->owner->dns_tcp_conns;
        v.erase(std::remove_if(v.begin(), v.end(), [c](const auto& sp) { return sp.get() == c; }), v.end());
    }
}

err_t dns_tcp_recv(void* arg, tcp_pcb* tpcb, pbuf* p, err_t err) noexcept {
    auto* c = static_cast<LocalDnsTcpConn*>(arg);
    if (!c || !c->owner || err != ERR_OK) { if (p) pbuf_free(p); if (c) dns_tcp_close(c); return ERR_OK; }
    if (!p) { c->client_eof = true; if (c->pending_queries == 0U && c->tx_buf.empty()) dns_tcp_close(c); return ERR_OK; }
    const u16_t len = p->tot_len;
    const std::size_t prev = c->rx_buf.size();
    c->rx_buf.resize(prev + len);
    pbuf_copy_partial(p, c->rx_buf.data() + prev, len, 0U);
    pbuf_free(p);
    tcp_recved(tpcb, len);

    while (c->rx_buf.size() >= 2U) {
        const std::size_t qlen = (std::size_t{c->rx_buf[0]} << 8U) | c->rx_buf[1];
        if (qlen == 0U || qlen > 4096U) { dns_tcp_close(c); return ERR_OK; }
        if (c->rx_buf.size() < 2U + qlen) break;
        std::vector<std::uint8_t> q(c->rx_buf.begin() + 2, c->rx_buf.begin() + 2 + static_cast<std::ptrdiff_t>(qlen));
        c->rx_buf.erase(c->rx_buf.begin(), c->rx_buf.begin() + 2 + static_cast<std::ptrdiff_t>(qlen));
        std::shared_ptr<LocalDnsTcpConn> self_sp;
        for (const auto& sp : c->owner->dns_tcp_conns) if (sp.get() == c) { self_sp = sp; break; }
        if (!self_sp) break;
        ++self_sp->pending_queries;
        std::weak_ptr<LocalDnsTcpConn> weak_c = self_sp;
        std::weak_ptr<int> weak_alive = c->owner->alive;
        if (!c->owner->resolver.resolve_wire_async(q, [weak_c, weak_alive](std::vector<std::uint8_t> rep) {
                if (weak_alive.expired()) return;
                auto sp = weak_c.lock();
                if (!sp || sp->closing || !sp->pcb) return;
                if (sp->pending_queries > 0U) --sp->pending_queries;
                if (!rep.empty() && rep.size() <= 65535U) {
                    sp->tx_buf.push_back(static_cast<std::uint8_t>(rep.size() >> 8U));
                    sp->tx_buf.push_back(static_cast<std::uint8_t>(rep.size() & 0xFFU));
                    sp->tx_buf.insert(sp->tx_buf.end(), rep.begin(), rep.end());
                    dns_tcp_flush(sp.get());
                }
                if (sp->client_eof && sp->pending_queries == 0U && sp->tx_buf.empty()) dns_tcp_close(sp.get());
            })) {
            if (self_sp->pending_queries > 0U) --self_sp->pending_queries;
        }
    }
    return ERR_OK;
}

err_t dns_tcp_sent(void* arg, tcp_pcb*, u16_t) noexcept {
    auto* c = static_cast<LocalDnsTcpConn*>(arg);
    dns_tcp_flush(c);
    if (c && !c->closing && c->client_eof && c->pending_queries == 0U && c->tx_buf.empty()) dns_tcp_close(c);
    return ERR_OK;
}
void dns_tcp_err(void* arg, err_t) noexcept {
    auto* c = static_cast<LocalDnsTcpConn*>(arg);
    if (c) { c->pcb = nullptr; dns_tcp_close(c); }
}
err_t dns_tcp_accept(void* arg, tcp_pcb* newpcb, err_t err) noexcept {
    auto* impl = static_cast<TunBridge::Impl*>(arg);
    if (!impl || err != ERR_OK || !newpcb) return ERR_VAL;
    if (impl->dns_tcp_conns.size() >= 64U) { tcp_abort(newpcb); return ERR_ABRT; }
    auto c = std::make_shared<LocalDnsTcpConn>();
    c->pcb = newpcb; c->owner = impl;
    impl->dns_tcp_conns.push_back(c);
    tcp_arg(newpcb, c.get());
    tcp_recv(newpcb, &dns_tcp_recv);
    tcp_sent(newpcb, &dns_tcp_sent);
    tcp_err(newpcb, &dns_tcp_err);
    return ERR_OK;
}

}  // namespace

bool TunBridge::Impl::init_lwip() noexcept {
    std::call_once(g_lwip_init_once, []() { lwip_init(); });
    ip4_addr_t d_ip{}, d_mask{}, d_gw{}, t_ip{}, t_mask{}, t_gw{};
    d_ip.addr = lwip_htonl(cfg.dns_ipv4_host); d_mask.addr = lwip_htonl(0xFFFFFFFFu);
    t_ip.addr = lwip_htonl(cfg.tun_ipv4_host); t_mask.addr = lwip_htonl(0xFFFFFFFFu);
    if (!netif_add(&direct_netif, &d_ip, &d_mask, &d_gw, this, &direct_netif_init, &ip4_input) ||
        !netif_add(&tun_tcp_netif, &t_ip, &t_mask, &t_gw, this, &tun_tcp_netif_init, &ip4_input)) return false;
    netif_set_up(&direct_netif); netif_set_link_up(&direct_netif);
    netif_set_up(&tun_tcp_netif); netif_set_link_up(&tun_tcp_netif);
    awg_lwip_set_route_src_hook(&route_src_cb, this);

    auto bind_listen = [&](std::uint16_t port, tcp_accept_fn fn, std::uint16_t* out_port) -> tcp_pcb* {
        tcp_pcb* p = tcp_new(); if (!p) return nullptr;
        ip_set_option(p, SOF_REUSEADDR); tcp_bind_netif(p, &direct_netif);
        ip_addr_t ba{}; ip_addr_copy_from_ip4(ba, d_ip);
        if (tcp_bind(p, &ba, port) != ERR_OK) { tcp_close(p); return nullptr; }
        tcp_pcb* lp = tcp_listen_with_backlog(p, 16); if (!lp) { tcp_close(p); return nullptr; }
        if (out_port) *out_port = lp->local_port;
        tcp_arg(lp, this); tcp_accept(lp, fn);
        return lp;
    };
    dns53_lpcb = bind_listen(53U, &dns_tcp_accept, nullptr);
    direct_lpcb = bind_listen(0U, nullptr, &direct_listen_port);
    init_direct_tcp_listener();
    return dns53_lpcb && direct_lpcb && direct_listen_port != 0U;
}

void TunBridge::Impl::teardown_lwip() noexcept {
    for (auto& f : direct_tcp) { if (f && f->pcb) { tcp_arg(f->pcb, nullptr); tcp_abort(f->pcb); f->pcb = nullptr; } if (f && f->fd >= 0) { ::close(f->fd); f->fd = -1; } }
    direct_tcp.clear();
    for (auto& u : direct_udp) if (u && u->fd >= 0) { ::close(u->fd); u->fd = -1; }
    direct_udp.clear();
    for (auto& ic : direct_icmp) if (ic && ic->fd >= 0) { ::close(ic->fd); ic->fd = -1; }
    direct_icmp.clear();
    auto conns = std::move(dns_tcp_conns);
    for (auto& c : conns) if (c && c->pcb) { tcp_arg(c->pcb, nullptr); tcp_abort(c->pcb); c->pcb = nullptr; }
    teardown_tun_streams();
    for (tcp_pcb** lp : {&dns53_lpcb, &direct_lpcb}) {
        if (*lp) { tcp_arg(*lp, nullptr); tcp_accept(*lp, nullptr); (void)tcp_close(*lp); *lp = nullptr; }
    }
    awg_lwip_set_route_src_hook(nullptr, nullptr);
    if (lwip_ready) { netif_remove(&direct_netif); netif_remove(&tun_tcp_netif); lwip_ready = false; }
}

void TunBridge::Impl::handle_local_tcp_dns(std::span<const std::uint8_t> pkt) noexcept {
    ++stats_data.local_dns_tcp;
    pbuf* p = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(pkt.size()), PBUF_RAM);
    if (!p) return;
    pbuf_take(p, pkt.data(), static_cast<u16_t>(pkt.size()));
    if (direct_netif.input(p, &direct_netif) != ERR_OK) pbuf_free(p);
}

std::uint32_t TunBridge::next_timeout_ms() const noexcept {
    if (!impl_ || !impl_->lwip_ready) return 0xFFFFFFFFU;
    std::uint32_t ms = sys_timeouts_sleeptime();
    if (!impl_->direct_tcp.empty() || !impl_->direct_udp.empty() || !impl_->direct_icmp.empty()) {
        ms = std::min<std::uint32_t>(ms, 250U);
    }
    return ms;
}

void TunBridge::poll_timers() noexcept {
    if (!impl_ || !impl_->lwip_ready) return;
    impl_->drain_cmds();
    sys_check_timeouts();
    impl_->poll_direct_sockets(true);
}

}  // namespace awgcore::netstack
