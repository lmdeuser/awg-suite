#include "tun_bridge_priv.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <mutex>
#include "lwip/ip4.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"

namespace awgcore::netstack {

struct TunTcpStreamShared {
    static constexpr std::size_t kMaxBuf = 65536U;
    std::mutex mu;
    ports::ITunnelStreamListener* listener{nullptr};
    TunBridge::Impl* owner{nullptr};
    std::weak_ptr<int> owner_alive;
    std::weak_ptr<TunTcpStreamShared> self;
    tcp_pcb* pcb{nullptr};
    std::uint32_t remote_ip_host{0};
    std::uint16_t remote_port{0};
    std::uint16_t local_port{0};
    bool connected{false};
    bool eof{false};
    bool closed{false};
    bool shut_wr{false};
    bool read_paused{false};
    std::size_t pending_recved{0};
    std::vector<std::uint8_t> rx_buf;
    std::vector<std::uint8_t> tx_buf;
};

namespace {

void close_tun_stream_pcb(TunBridge::Impl* impl, const std::shared_ptr<TunTcpStreamShared>& st, int err_code, bool notify) noexcept {
    if (!st) return;
    tcp_pcb* pcb = nullptr;
    {
        std::lock_guard<std::mutex> lk(st->mu);
        pcb = st->pcb; st->pcb = nullptr;
        if (err_code != 0 || !st->eof) st->closed = true;
    }
    if (pcb) {
        tcp_arg(pcb, nullptr); tcp_recv(pcb, nullptr); tcp_sent(pcb, nullptr); tcp_err(pcb, nullptr);
        tcp_abort(pcb);
    }
    if (impl) {
        auto& v = impl->tun_streams;
        v.erase(std::remove(v.begin(), v.end(), st), v.end());
        if (notify) {
            impl->post_listener_task([st, err_code]() {
                ports::ITunnelStreamListener* lst = nullptr;
                { std::lock_guard<std::mutex> lk(st->mu); lst = st->listener; st->listener = nullptr; }
                if (lst) lst->on_stream_closed(err_code);
            });
        }
    }
}

void flush_tun_stream_pcb(TunBridge::Impl* impl, const std::shared_ptr<TunTcpStreamShared>& st) noexcept {
    if (!st) return;
    tcp_pcb* pcb = nullptr;
    bool do_shut = false, notify_wr = false;
    {
        std::lock_guard<std::mutex> lk(st->mu);
        pcb = st->pcb;
        if (!pcb || !st->connected || st->closed) return;
        const std::size_t before = st->tx_buf.size();
        while (!st->tx_buf.empty()) {
            const u16_t snd = tcp_sndbuf(pcb);
            if (snd == 0U) break;
            const std::size_t n = std::min<std::size_t>(st->tx_buf.size(), snd);
            if (tcp_write(pcb, st->tx_buf.data(), static_cast<u16_t>(n), TCP_WRITE_FLAG_COPY) != ERR_OK) break;
            st->tx_buf.erase(st->tx_buf.begin(), st->tx_buf.begin() + static_cast<std::ptrdiff_t>(n));
        }
        (void)tcp_output(pcb);
        if (before >= TunTcpStreamShared::kMaxBuf && st->tx_buf.size() < TunTcpStreamShared::kMaxBuf) notify_wr = true;
        if (st->tx_buf.empty() && st->shut_wr) { do_shut = true; st->shut_wr = false; }
    }
    if (do_shut && pcb) (void)tcp_shutdown(pcb, 0, 1);
    if (notify_wr && impl) {
        impl->post_listener_task([st]() {
            ports::ITunnelStreamListener* lst = nullptr;
            { std::lock_guard<std::mutex> lk(st->mu); if (!st->closed) lst = st->listener; }
            if (lst) lst->on_stream_writable();
        });
    }
}

err_t tun_pcb_connected(void* arg, tcp_pcb*, err_t err) noexcept {
    auto* raw = static_cast<TunTcpStreamShared*>(arg);
    auto sp = raw ? raw->self.lock() : nullptr;
    if (!sp || !sp->owner) return ERR_OK;
    if (err != ERR_OK) { close_tun_stream_pcb(sp->owner, sp, ECONNREFUSED, true); return ERR_ABRT; }
    { std::lock_guard<std::mutex> lk(sp->mu); sp->connected = true; }
    sp->owner->post_listener_task([sp]() {
        ports::ITunnelStreamListener* lst = nullptr;
        { std::lock_guard<std::mutex> lk(sp->mu); if (!sp->closed) lst = sp->listener; }
        if (lst) lst->on_stream_connected();
    });
    flush_tun_stream_pcb(sp->owner, sp);
    return ERR_OK;
}

err_t tun_pcb_recv(void* arg, tcp_pcb* tpcb, pbuf* p, err_t err) noexcept {
    auto* raw = static_cast<TunTcpStreamShared*>(arg);
    auto sp = raw ? raw->self.lock() : nullptr;
    if (!sp || !sp->owner || err != ERR_OK) { if (p) pbuf_free(p); return ERR_OK; }
    if (!p) {
        { std::lock_guard<std::mutex> lk(sp->mu); sp->eof = true; }
        sp->owner->post_listener_task([sp]() {
            ports::ITunnelStreamListener* lst = nullptr;
            { std::lock_guard<std::mutex> lk(sp->mu); if (!sp->closed) lst = sp->listener; }
            if (lst) lst->on_stream_eof();
        });
        return ERR_OK;
    }
    const u16_t len = p->tot_len;
    bool paused = false;
    {
        std::lock_guard<std::mutex> lk(sp->mu);
        const std::size_t prev = sp->rx_buf.size();
        sp->rx_buf.resize(prev + len);
        pbuf_copy_partial(p, sp->rx_buf.data() + prev, len, 0U);
        paused = sp->read_paused || sp->rx_buf.size() >= TunTcpStreamShared::kMaxBuf;
        if (paused) sp->pending_recved += len;
    }
    pbuf_free(p);
    if (!paused) tcp_recved(tpcb, len);
    sp->owner->post_listener_task([sp]() {
        ports::ITunnelStreamListener* lst = nullptr;
        { std::lock_guard<std::mutex> lk(sp->mu); if (!sp->closed) lst = sp->listener; }
        if (lst) lst->on_stream_readable();
    });
    return ERR_OK;
}

err_t tun_pcb_sent(void* arg, tcp_pcb*, u16_t) noexcept {
    auto* raw = static_cast<TunTcpStreamShared*>(arg);
    if (auto sp = raw ? raw->self.lock() : nullptr; sp && sp->owner) flush_tun_stream_pcb(sp->owner, sp);
    return ERR_OK;
}

void tun_pcb_err(void* arg, err_t) noexcept {
    auto* raw = static_cast<TunTcpStreamShared*>(arg);
    if (auto sp = raw ? raw->self.lock() : nullptr; sp && sp->owner) {
        { std::lock_guard<std::mutex> lk(sp->mu); sp->pcb = nullptr; }
        close_tun_stream_pcb(sp->owner, sp, ECONNRESET, true);
    }
}

struct TunTcpStreamHandle final : ports::ITunnelStream {
    std::shared_ptr<TunTcpStreamShared> st;
    explicit TunTcpStreamHandle(std::shared_ptr<TunTcpStreamShared> s) noexcept : st(std::move(s)) {}
    ~TunTcpStreamHandle() override { close(); }
    void post_recved(std::size_t n) noexcept {
        if (n == 0U || !st->owner) return;
        st->owner->post_tun_task([wk = st->owner_alive, sp = st, n]() {
            if (wk.expired()) return;
            std::lock_guard<std::mutex> lk(sp->mu);
            if (sp->pcb && !sp->closed) tcp_recved(sp->pcb, static_cast<u16_t>(std::min<std::size_t>(n, 65535U)));
        });
    }
    int read(std::span<std::uint8_t> dst, bool& wb, bool& eof) noexcept override {
        wb = eof = false;
        std::size_t recved = 0;
        int ret = 0;
        {
            std::lock_guard<std::mutex> lk(st->mu);
            if (st->closed) return -1;
            if (!st->rx_buf.empty()) {
                const std::size_t n = std::min(dst.size(), st->rx_buf.size());
                std::copy_n(st->rx_buf.begin(), n, dst.begin());
                st->rx_buf.erase(st->rx_buf.begin(), st->rx_buf.begin() + static_cast<std::ptrdiff_t>(n));
                if (!st->read_paused && st->rx_buf.size() < TunTcpStreamShared::kMaxBuf && st->pending_recved > 0U) {
                    recved = st->pending_recved; st->pending_recved = 0U;
                }
                ret = static_cast<int>(n);
            } else if (st->eof) {
                eof = true;
                return 0;
            } else {
                wb = true;
                return 0;
            }
        }
        post_recved(recved);
        return ret;
    }
    int write(std::span<const std::uint8_t> src, bool& wb) noexcept override {
        wb = false;
        std::weak_ptr<int> wk; TunBridge::Impl* ow = nullptr; int n = 0;
        {
            std::lock_guard<std::mutex> lk(st->mu);
            if (st->closed || st->shut_wr) return -1;
            if (st->tx_buf.size() >= TunTcpStreamShared::kMaxBuf) { wb = true; return 0; }
            n = static_cast<int>(std::min(src.size(), TunTcpStreamShared::kMaxBuf - st->tx_buf.size()));
            st->tx_buf.insert(st->tx_buf.end(), src.data(), src.data() + n);
            wk = st->owner_alive; ow = st->owner;
        }
        if (n > 0 && ow) ow->post_tun_task([wk, ow, sp = st]() { if (!wk.expired()) flush_tun_stream_pcb(ow, sp); });
        return n;
    }
    void shutdown_write() noexcept override {
        std::weak_ptr<int> wk; TunBridge::Impl* ow = nullptr;
        { std::lock_guard<std::mutex> lk(st->mu); if (st->closed) return; st->shut_wr = true; wk = st->owner_alive; ow = st->owner; }
        if (ow) ow->post_tun_task([wk, ow, sp = st]() { if (!wk.expired()) flush_tun_stream_pcb(ow, sp); });
    }
    void set_read_paused(bool paused) noexcept override {
        std::size_t recved = 0;
        {
            std::lock_guard<std::mutex> lk(st->mu);
            st->read_paused = paused;
            if (!paused && st->pending_recved > 0U && st->rx_buf.size() < TunTcpStreamShared::kMaxBuf) {
                recved = st->pending_recved; st->pending_recved = 0U;
            }
        }
        post_recved(recved);
    }
    void close() noexcept override {
        std::weak_ptr<int> wk; TunBridge::Impl* ow = nullptr;
        { std::lock_guard<std::mutex> lk(st->mu); if (st->closed && !st->pcb) { st->listener = nullptr; return; } st->closed = true; st->listener = nullptr; wk = st->owner_alive; ow = st->owner; }
        if (ow) ow->post_tun_task([wk, ow, sp = st]() { if (!wk.expired()) close_tun_stream_pcb(ow, sp, 0, false); });
    }
};

}  // namespace

void TunBridge::Impl::teardown_tun_streams() noexcept {
    auto tstreams = std::move(tun_streams);
    for (auto& st : tstreams) close_tun_stream_pcb(nullptr, st, 0, false);
}

bool TunBridge::Impl::try_input_tun_tcp_from_vpn(std::span<const std::uint8_t> pkt, const ParsedIpv4& pr) noexcept {
    bool match = false;
    for (const auto& st : tun_streams) {
        if (st && st->remote_ip_host == pr.src_ip && st->remote_port == pr.src_port && st->local_port == pr.dst_port) { match = true; break; }
    }
    if (!match) return false;
    pbuf* p = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(pr.total_len), PBUF_RAM);
    if (!p) return true;
    pbuf_take(p, pkt.data(), static_cast<u16_t>(pr.total_len));
    if (tun_tcp_netif.input(p, &tun_tcp_netif) != ERR_OK) pbuf_free(p);
    return true;
}

std::unique_ptr<ports::ITunnelStream> TunBridge::Impl::open_tun_tcp_stream(
    std::string_view ip, std::uint16_t port, ports::ITunnelStreamListener& listener) noexcept {
    in_addr ia{};
    const std::string ip_s(ip);
    if (port == 0U || ::inet_pton(AF_INET, ip_s.c_str(), &ia) != 1) return nullptr;
    auto st = std::make_shared<TunTcpStreamShared>();
    st->self = st; st->listener = &listener; st->owner = this; st->owner_alive = alive;
    st->remote_ip_host = ntohl(ia.s_addr); st->remote_port = port;
    auto start_fn = [wk = std::weak_ptr<int>(alive), this, st]() {
        if (wk.expired()) return;
        ++stats_data.tunnel_streams_opened;
        tcp_pcb* pcb = tcp_new();
        if (!pcb) { close_tun_stream_pcb(this, st, ENOMEM, true); return; }
        tcp_bind_netif(pcb, &tun_tcp_netif);
        ip_addr_t lip{}; ip_addr_copy_from_ip4(lip, *netif_ip4_addr(&tun_tcp_netif));
        if (tcp_bind(pcb, &lip, 0U) != ERR_OK) { tcp_abort(pcb); close_tun_stream_pcb(this, st, EADDRNOTAVAIL, true); return; }
        { std::lock_guard<std::mutex> lk(st->mu); if (st->closed) { tcp_abort(pcb); return; } st->pcb = pcb; st->local_port = pcb->local_port; }
        tun_streams.push_back(st);
        tcp_arg(pcb, st.get()); tcp_recv(pcb, &tun_pcb_recv); tcp_sent(pcb, &tun_pcb_sent); tcp_err(pcb, &tun_pcb_err);
        ip_addr_t rip{}; IP_ADDR4(&rip, (st->remote_ip_host >> 24U) & 0xFFU, (st->remote_ip_host >> 16U) & 0xFFU, (st->remote_ip_host >> 8U) & 0xFFU, st->remote_ip_host & 0xFFU);
        if (tcp_connect(pcb, &rip, st->remote_port, &tun_pcb_connected) != ERR_OK) close_tun_stream_pcb(this, st, ECONNREFUSED, true);
    };
    bool has_post = false;
    { std::lock_guard<std::mutex> lk(dispatch_mu); has_post = static_cast<bool>(post_to_tun); }
    if (has_post) post_tun_task(std::move(start_fn)); else start_fn();
    return std::make_unique<TunTcpStreamHandle>(std::move(st));
}

}  // namespace awgcore::netstack
