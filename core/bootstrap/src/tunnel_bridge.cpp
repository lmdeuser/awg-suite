#include "bootstrap/tunnel_bridge.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <event2/event.h>
#include <netinet/in.h>
#include <new>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace awgcore::bootstrap {
namespace { void del_ev(event*& e) noexcept { if (e) { event_del(e); event_free(e); e = nullptr; } } }
std::unique_ptr<resolver::UnboundEventContext> DirectContextFactory::create(resolver::EventLoop& loop, resolver::CacheProfile profile, bool disable_ipv6, ports::IProtectFd& protect_fd, std::uint64_t net_handle) noexcept {
    if (net_handle == 0) return nullptr;
    auto ctx = std::unique_ptr<resolver::UnboundEventContext>(new (std::nothrow) resolver::UnboundEventContext(loop, profile, disable_ipv6, resolver::ProtectMode::DirectProtected, &protect_fd, net_handle));
    return (ctx && ctx->ok()) ? std::move(ctx) : nullptr;
}
struct LoopbackTunnelBridge::Impl {
    struct Session final : ports::ITunnelStreamListener {
        struct CallGuard {
            Session* s; explicit CallGuard(Session* p) noexcept : s(p) { ++s->in_call; }
            ~CallGuard() noexcept { if (--s->in_call == 0 && s->closing && s->owner) s->owner->erase(s); }
        };
        Impl* owner; int cfd; event *ev_r{nullptr}, *ev_w{nullptr}, *ev_tm{nullptr};
        std::unique_ptr<ports::ITunnelStream> tunnel; std::vector<std::uint8_t> to_tunnel, to_client;
        int in_call{0}; bool connected{false}, c_eof{false}, c_wr_shut{false}, t_eof{false}, t_wr_shut{false}, c_paused{false}, t_paused{false}, closing{false};
        Session(Impl* o, int fd) noexcept : owner(o), cfd(fd) {}
        ~Session() override { del_ev(ev_r); del_ev(ev_w); del_ev(ev_tm); if (tunnel) { tunnel->close(); tunnel.reset(); } if (cfd >= 0) { ::close(cfd); cfd = -1; } }
        void arm(std::uint32_t ms) noexcept { if (!closing && ev_tm) { timeval tv{long(ms / 1000), long((ms % 1000) * 1000)}; event_add(ev_tm, &tv); } }
        void close_self() noexcept {
            if (closing) return; closing = true;
            del_ev(ev_r); del_ev(ev_w); del_ev(ev_tm);
            if (cfd >= 0) { ::close(cfd); cfd = -1; }
            if (tunnel) tunnel->close();
            if (in_call == 0 && owner) owner->erase(this);
        }
        void check_done() noexcept { if (!closing && c_wr_shut && t_wr_shut) close_self(); }
        void on_stream_connected() noexcept override { CallGuard cg(this); if (!closing) { connected = true; arm(owner->idle_ms); flush_to_tunnel(); } }
        void on_stream_writable() noexcept override { CallGuard cg(this); if (!closing) flush_to_tunnel(); }
        void on_stream_eof() noexcept override { CallGuard cg(this); if (!closing) { t_eof = true; on_stream_readable(); } }
        void on_stream_closed(int) noexcept override { close_self(); }
        void on_stream_readable() noexcept override {
            CallGuard cg(this); if (closing || !tunnel) return; std::array<std::uint8_t, 4096> tmp{};
            while (to_client.size() < kMaxStreamBuf) {
                bool wb = false, eof = false; const int n = tunnel->read({tmp.data(), std::min(tmp.size(), kMaxStreamBuf - to_client.size())}, wb, eof);
                if (closing) return;
                if (n > 0) { to_client.insert(to_client.end(), tmp.data(), tmp.data() + n); arm(owner->idle_ms); if (ev_w) event_add(ev_w, nullptr); }
                if (eof) { t_eof = true; break; } if (wb || n == 0) break; if (n < 0) { close_self(); return; }
            }
            if (!t_eof && to_client.size() >= kMaxStreamBuf && !t_paused) { t_paused = true; tunnel->set_read_paused(true); if (closing) return; }
            if (t_eof && to_client.empty() && !c_wr_shut) { ::shutdown(cfd, SHUT_WR); c_wr_shut = true; check_done(); }
        }
        void flush_to_tunnel() noexcept {
            CallGuard cg(this); if (closing || !connected || !tunnel) return;
            while (!to_tunnel.empty()) {
                bool wb = false; const int n = tunnel->write(to_tunnel, wb); if (closing) return;
                if (n > 0) { to_tunnel.erase(to_tunnel.begin(), to_tunnel.begin() + n); arm(owner->idle_ms); }
                else if (wb) break; else { close_self(); return; }
            }
            if (c_paused && !c_eof && to_tunnel.size() < kMaxStreamBuf && ev_r) { c_paused = false; event_add(ev_r, nullptr); }
            if (to_tunnel.empty() && c_eof && !t_wr_shut) { t_wr_shut = true; tunnel->shutdown_write(); if (closing) return; check_done(); }
        }
        static void on_c_read(int, short, void* a) noexcept {
            auto* s = static_cast<Session*>(a); CallGuard cg(s); if (s->closing) return; std::array<std::uint8_t, 4096> tmp{};
            while (s->to_tunnel.size() < kMaxStreamBuf) {
                const ssize_t n = ::recv(s->cfd, tmp.data(), std::min(tmp.size(), kMaxStreamBuf - s->to_tunnel.size()), 0);
                if (n > 0) { s->to_tunnel.insert(s->to_tunnel.end(), tmp.data(), tmp.data() + n); s->arm(s->connected ? s->owner->idle_ms : s->owner->conn_ms); }
                else if (n == 0) { s->c_eof = true; if (s->ev_r) event_del(s->ev_r); break; }
                else if (errno == EAGAIN || errno == EWOULDBLOCK) break; else { s->close_self(); return; }
            }
            if (!s->c_eof && s->to_tunnel.size() >= kMaxStreamBuf && !s->c_paused && s->ev_r) { s->c_paused = true; event_del(s->ev_r); }
            s->flush_to_tunnel();
        }
        static void on_c_write(int, short, void* a) noexcept {
            auto* s = static_cast<Session*>(a); CallGuard cg(s); if (s->closing) return;
            while (!s->to_client.empty()) {
                const ssize_t n = ::send(s->cfd, s->to_client.data(), s->to_client.size(), MSG_NOSIGNAL);
                if (n > 0) { s->to_client.erase(s->to_client.begin(), s->to_client.begin() + n); s->arm(s->owner->idle_ms); }
                else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break; else { s->close_self(); return; }
            }
            if (s->t_paused && !s->t_eof && s->to_client.size() < kMaxStreamBuf && s->tunnel) { s->t_paused = false; s->tunnel->set_read_paused(false); if (s->closing) return; }
            if (s->to_client.empty()) { if (s->ev_w) event_del(s->ev_w); if (s->t_eof && !s->c_wr_shut) { ::shutdown(s->cfd, SHUT_WR); s->c_wr_shut = true; s->check_done(); } }
        }
        static void on_tm(int, short, void* a) noexcept { static_cast<Session*>(a)->close_self(); }
    };
    event_base* base; ports::ITunnelStreamTransport& transport; std::string up_ip; std::uint16_t up_port;
    std::uint32_t conn_ms, idle_ms; int lfd{-1}; std::uint16_t port{0}; event* ev_listen{nullptr}; std::uint64_t rejected{0}; std::vector<std::unique_ptr<Session>> sessions;
    Impl(resolver::EventLoop& l, ports::ITunnelStreamTransport& tr, std::string ip, std::uint16_t p, std::uint32_t c_ms, std::uint32_t i_ms) noexcept
        : base(static_cast<event_base*>(l.native_handle())), transport(tr), up_ip(std::move(ip)), up_port(p), conn_ms(c_ms), idle_ms(i_ms) {
        if (!base || !l.on_loop_thread()) return;
        lfd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0); if (lfd < 0) return;
        sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); socklen_t sl = sizeof(sa);
        if (::bind(lfd, reinterpret_cast<const sockaddr*>(&sa), sl) != 0 || ::listen(lfd, int(kMaxStreams)) != 0 || ::getsockname(lfd, reinterpret_cast<sockaddr*>(&sa), &sl) != 0) { ::close(lfd); lfd = -1; return; }
        port = ntohs(sa.sin_port); ev_listen = event_new(base, lfd, EV_READ | EV_PERSIST, &on_accept, this);
        if (!ev_listen || event_add(ev_listen, nullptr) != 0) { del_ev(ev_listen); ::close(lfd); lfd = -1; port = 0; }
    }
    ~Impl() noexcept {
        del_ev(ev_listen); if (lfd >= 0) { ::close(lfd); lfd = -1; }
        auto doomed = std::move(sessions); sessions.clear();
        for (auto& s : doomed) { s->closing = true; s->owner = nullptr; del_ev(s->ev_r); del_ev(s->ev_w); del_ev(s->ev_tm); if (s->tunnel) s->tunnel->close(); }
    }
    void erase(Session* s) noexcept { sessions.erase(std::remove_if(sessions.begin(), sessions.end(), [&](const auto& p) { return p.get() == s; }), sessions.end()); }
    static void on_accept(int fd, short, void* a) noexcept {
        auto* self = static_cast<Impl*>(a);
        for (int cfd; (cfd = ::accept4(fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC)) >= 0;) {
            if (self->sessions.size() >= kMaxStreams) { ::close(cfd); ++self->rejected; continue; }
            auto s = std::unique_ptr<Session>(new (std::nothrow) Session(self, cfd)); if (!s) { ::close(cfd); continue; }
            s->ev_r = event_new(self->base, cfd, EV_READ | EV_PERSIST, &Session::on_c_read, s.get()); s->ev_w = event_new(self->base, cfd, EV_WRITE | EV_PERSIST, &Session::on_c_write, s.get()); s->ev_tm = evtimer_new(self->base, &Session::on_tm, s.get());
            if (!s->ev_r || !s->ev_w || !s->ev_tm) continue;
            Session* raw = s.get(); self->sessions.push_back(std::move(s));
            Session::CallGuard cg(raw);
            auto opened = self->transport.open_tcp_stream(self->up_ip, self->up_port, *raw);
            if (raw->closing) { if (opened) opened->close(); }
            else if (!opened) raw->close_self();
            else { raw->tunnel = std::move(opened); raw->arm(raw->connected ? self->idle_ms : self->conn_ms); event_add(raw->ev_r, nullptr); }
        }
    }
};
LoopbackTunnelBridge::LoopbackTunnelBridge(resolver::EventLoop& loop, ports::ITunnelStreamTransport& transport, std::string upstream_ip, std::uint16_t upstream_port, std::uint32_t connect_timeout_ms, std::uint32_t idle_timeout_ms) noexcept
    : impl_(new (std::nothrow) Impl(loop, transport, std::move(upstream_ip), upstream_port, connect_timeout_ms, idle_timeout_ms)) {}
LoopbackTunnelBridge::~LoopbackTunnelBridge() noexcept { delete impl_; }
bool LoopbackTunnelBridge::ok() const noexcept { return impl_ && impl_->ev_listen && impl_->port != 0; }
std::uint16_t LoopbackTunnelBridge::listen_port() const noexcept { return impl_ ? impl_->port : 0; }
std::size_t LoopbackTunnelBridge::active_streams() const noexcept { return impl_ ? impl_->sessions.size() : 0; }
std::uint64_t LoopbackTunnelBridge::rejected_over_cap() const noexcept { return impl_ ? impl_->rejected : 0; }
std::string LoopbackTunnelBridge::forward_addr(std::string_view tls_sni) const { return ok() ? ("127.0.0.1@" + std::to_string(impl_->port) + (tls_sni.empty() ? "" : "#" + std::string(tls_sni))) : std::string{}; }
std::unique_ptr<resolver::UnboundEventContext> LoopbackTunnelBridge::create_tunnel_context(resolver::EventLoop& loop, resolver::CacheProfile profile, bool disable_ipv6) noexcept {
    auto ctx = std::unique_ptr<resolver::UnboundEventContext>(new (std::nothrow) resolver::UnboundEventContext(loop, profile, disable_ipv6, resolver::ProtectMode::TunnelLoopback));
    return (ctx && ctx->ok()) ? std::move(ctx) : nullptr;
}
}  // namespace awgcore::bootstrap
