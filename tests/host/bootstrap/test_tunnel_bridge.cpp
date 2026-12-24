#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <event2/event.h>
#include <filesystem>
#include <memory>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>
#include <gtest/gtest.h>
#include "awgcore/ports/i_protect_fd.hpp"
#include "awgcore/ports/i_tunnel_stream.hpp"
#include "bootstrap/tunnel_bridge.hpp"
#include "resolver/event_loop.hpp"
#include "resolver/resolver.hpp"

namespace {
using namespace awgcore;
struct MockProtect final : ports::IProtectFd { int calls{0}; bool protect_and_bind(int fd, std::uint64_t nh) noexcept override { ++calls; return fd >= 0 && nh != 0; } };
bool run_until(resolver::EventLoop& loop, const std::function<bool()>& pred, int ms = 1500) {
    if (pred()) return true; bool to = false;
    event* tm = event_new(static_cast<event_base*>(loop.native_handle()), -1, 0, [](evutil_socket_t, short, void* a) { *static_cast<bool*>(a) = true; }, &to);
    timeval tv{ms / 1000, (ms % 1000) * 1000}; event_add(tm, &tv);
    while (!pred() && !to) loop.run_once(); event_del(tm); event_free(tm); return pred();
}
struct TcpDnsSrv {
    struct Conn { int fd; TcpDnsSrv* s; event* ev{nullptr}; std::vector<std::uint8_t> buf; Conn(int f, TcpDnsSrv* sr) : fd(f), s(sr) {} ~Conn() { if (ev) { event_del(ev); event_free(ev); } if (fd >= 0) ::close(fd); } };
    event_base* base; int lfd{-1}; std::uint16_t port{0}; event* ev{nullptr}; int hits{0}; std::vector<std::unique_ptr<Conn>> conns;
    explicit TcpDnsSrv(resolver::EventLoop& l) : base(static_cast<event_base*>(l.native_handle())) {
        lfd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0); sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); socklen_t sl = sizeof(sa);
        EXPECT_EQ(::bind(lfd, reinterpret_cast<sockaddr*>(&sa), sl), 0); EXPECT_EQ(::listen(lfd, 8), 0); ::getsockname(lfd, reinterpret_cast<sockaddr*>(&sa), &sl);
        port = ntohs(sa.sin_port); ev = event_new(base, lfd, EV_READ | EV_PERSIST, &on_accept, this); event_add(ev, nullptr);
    }
    ~TcpDnsSrv() { conns.clear(); if (ev) { event_del(ev); event_free(ev); } if (lfd >= 0) ::close(lfd); }
    static void on_accept(int fd, short, void* a) { auto* s = static_cast<TcpDnsSrv*>(a); int c = ::accept4(fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC); if (c < 0) return; auto cn = std::make_unique<Conn>(c, s); cn->ev = event_new(s->base, c, EV_READ | EV_PERSIST, &on_read, cn.get()); event_add(cn->ev, nullptr); s->conns.push_back(std::move(cn)); }
    static void on_read(int fd, short, void* a) {
        auto* c = static_cast<Conn*>(a); std::array<std::uint8_t, 514> tmp{}; ssize_t n = ::recv(fd, tmp.data(), tmp.size(), 0);
        if (n <= 0) { c->s->conns.erase(std::remove_if(c->s->conns.begin(), c->s->conns.end(), [c](auto& p) { return p.get() == c; }), c->s->conns.end()); return; }
        c->buf.insert(c->buf.end(), tmp.data(), tmp.data() + n); if (c->buf.size() < 2) return; std::size_t ql = (std::size_t{c->buf[0]} << 8) | c->buf[1]; if (c->buf.size() < 2 + ql) return;
        if (auto qv = resolver::parse_dns_query({c->buf.data() + 2, ql})) { ++c->s->hits; std::vector<std::uint8_t> r(c->buf.begin() + 2, c->buf.begin() + 2 + qv->qd_end); r[2] = std::uint8_t(0x80U | (r[2] & 1U)); r[3] = 0x80; r[6] = 0; r[7] = 1; r[8] = r[9] = r[10] = r[11] = 0; r.insert(r.end(), {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 93, 184, 216, 34}); std::vector<std::uint8_t> f{std::uint8_t(r.size() >> 8), std::uint8_t(r.size())}; f.insert(f.end(), r.begin(), r.end()); (void)::send(fd, f.data(), f.size(), MSG_NOSIGNAL); ::shutdown(fd, SHUT_WR); }
    }
};
struct FakeLoopbackTransport final : ports::ITunnelStreamTransport {
    struct Stream final : ports::ITunnelStream {
        event_base* base; ports::ITunnelStreamListener& l; int fd{-1}; event *ev_r{nullptr}, *ev_w{nullptr}; bool conn{false}, closed{false};
        Stream(event_base* b, ports::ITunnelStreamListener& lst, std::string_view ip, std::uint16_t port) : base(b), l(lst) {
            fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0); sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_port = htons(port); ::inet_pton(AF_INET, std::string(ip).c_str(), &sa.sin_addr);
            if (::connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0) conn = true;
            ev_r = event_new(base, fd, EV_READ | EV_PERSIST, &on_ev, this); ev_w = event_new(base, fd, EV_WRITE, &on_ev, this); event_add(ev_r, nullptr); event_add(ev_w, nullptr);
        }
        ~Stream() override { close(); }
        static void on_ev(int, short what, void* a) {
            auto* s = static_cast<Stream*>(a); if (s->closed) return;
            if ((what & EV_WRITE) && !s->conn) { int e = 0; socklen_t sl = sizeof(e); if (::getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &e, &sl) != 0 || e != 0) { s->l.on_stream_closed(e ? e : ECONNREFUSED); return; } s->conn = true; s->l.on_stream_connected(); } else if (what & EV_WRITE) s->l.on_stream_writable();
            if (!s->closed && (what & EV_READ)) s->l.on_stream_readable();
        }
        int read(std::span<std::uint8_t> d, bool& wb, bool& eof) noexcept override { wb = eof = false; ssize_t n = ::recv(fd, d.data(), d.size(), 0); if (n > 0) return int(n); if (n == 0) { eof = true; return 0; } if (errno == EAGAIN || errno == EWOULDBLOCK) { wb = true; return 0; } return -1; }
        int write(std::span<const std::uint8_t> s, bool& wb) noexcept override { wb = false; ssize_t n = ::send(fd, s.data(), s.size(), MSG_NOSIGNAL); if (n >= 0) return int(n); if (errno == EAGAIN || errno == EWOULDBLOCK) { wb = true; event_add(ev_w, nullptr); return 0; } return -1; }
        void shutdown_write() noexcept override { if (fd >= 0) ::shutdown(fd, SHUT_WR); } void set_read_paused(bool p) noexcept override { if (ev_r) { if (p) event_del(ev_r); else event_add(ev_r, nullptr); } }
        void close() noexcept override { closed = true; if (ev_r) { event_del(ev_r); event_free(ev_r); ev_r = nullptr; } if (ev_w) { event_del(ev_w); event_free(ev_w); ev_w = nullptr; } if (fd >= 0) { ::close(fd); fd = -1; } }
    };
    event_base* base; int opened{0}; explicit FakeLoopbackTransport(resolver::EventLoop& l) : base(static_cast<event_base*>(l.native_handle())) {}
    std::unique_ptr<ports::ITunnelStream> open_tcp_stream(std::string_view ip, std::uint16_t port, ports::ITunnelStreamListener& lst) noexcept override { ++opened; return std::make_unique<Stream>(base, lst, ip, port); }
};
struct HoldTransport final : ports::ITunnelStreamTransport {
    struct St final : ports::ITunnelStream {
        ports::ITunnelStreamListener& l; bool &shut_ref, &paused_ref, close_on_write, fire_on_close; std::vector<std::uint8_t> rx; bool eof_pend{false};
        St(ports::ITunnelStreamListener& lst, bool& sr, bool& pr, bool cw, bool fc) : l(lst), shut_ref(sr), paused_ref(pr), close_on_write(cw), fire_on_close(fc) {}
        ~St() override { if (fire_on_close) l.on_stream_closed(0); }
        int read(std::span<std::uint8_t> d, bool& wb, bool& eof) noexcept override { wb = eof = false; if (!rx.empty()) { std::size_t n = std::min(d.size(), rx.size()); std::copy_n(rx.begin(), n, d.begin()); rx.erase(rx.begin(), rx.begin() + std::ptrdiff_t(n)); return int(n); } if (eof_pend) { eof = true; return 0; } wb = true; return 0; }
        int write(std::span<const std::uint8_t> s, bool& wb) noexcept override { wb = false; if (close_on_write) { l.on_stream_closed(ECONNRESET); return -1; } return int(s.size()); }
        void shutdown_write() noexcept override { shut_ref = true; } void set_read_paused(bool p) noexcept override { paused_ref = p; if (!p && (!rx.empty() || eof_pend)) l.on_stream_readable(); } void close() noexcept override { if (fire_on_close) l.on_stream_closed(0); }
    };
    std::vector<St*> streams; bool auto_connect{false}, last_shut_wr{false}, last_paused{false}, fail_open{false}, sync_close_open{false}, sync_close_write{false}, fire_on_close{false};
    std::unique_ptr<ports::ITunnelStream> open_tcp_stream(std::string_view, std::uint16_t, ports::ITunnelStreamListener& lst) noexcept override {
        if (sync_close_open) { lst.on_stream_closed(ECONNREFUSED); return std::make_unique<St>(lst, last_shut_wr, last_paused, false, false); }
        if (fail_open) return nullptr; auto s = std::make_unique<St>(lst, last_shut_wr, last_paused, sync_close_write, fire_on_close); streams.push_back(s.get()); if (auto_connect) lst.on_stream_connected(); return s;
    }
};
TEST(TunnelBridgeTest, DirectFactoryAndTunnelLoopbackEndToEnd) {
    resolver::EventLoop loop; ASSERT_TRUE(loop.ok()); TcpDnsSrv srv(loop); MockProtect prot; const auto dir = std::filesystem::path("/var/tmp") / ("awg-suite-tb-" + std::to_string(::getpid())); std::filesystem::create_directories(dir);
    EXPECT_EQ(bootstrap::DirectContextFactory::create(loop, resolver::CacheProfile::Secondary256k512k, true, prot, 0ULL), nullptr);
    auto dctx = bootstrap::DirectContextFactory::create(loop, resolver::CacheProfile::Secondary256k512k, true, prot, 77ULL); ASSERT_TRUE(dctx && dctx->ok());
    ASSERT_TRUE(dctx->configure_from_text("server:\n    do-not-query-localhost: no\n    tcp-upstream: yes\nforward-zone:\n    name: \".\"\n    forward-addr: 127.0.0.1@" + std::to_string(srv.port) + "\n", dir.string()));
    resolver::AsyncDnsFront dfront(*dctx); bool d_ok = false; std::vector<std::uint8_t> rep; const std::array<std::uint8_t, 29> q1{0x11,0x22,0x01,0x00,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
    ASSERT_TRUE(dfront.resolve_wire_async(q1, [&](auto p) { rep = std::move(p); d_ok = true; })); ASSERT_TRUE(run_until(loop, [&] { return d_ok; })); EXPECT_GT(prot.calls, 0); dctx.reset();
    const int prot_before = prot.calls; FakeLoopbackTransport tr(loop); bootstrap::LoopbackTunnelBridge bridge(loop, tr, "127.0.0.1", srv.port); ASSERT_TRUE(bridge.ok() && bridge.listen_port() != 0);
    EXPECT_EQ(bridge.forward_addr("dns.quad9.net"), "127.0.0.1@" + std::to_string(bridge.listen_port()) + "#dns.quad9.net");
    auto tctx = bootstrap::LoopbackTunnelBridge::create_tunnel_context(loop, resolver::CacheProfile::Secondary256k512k, true); ASSERT_TRUE(tctx && tctx->ok());
    ASSERT_TRUE(tctx->configure_from_text("server:\n    do-not-query-localhost: no\n    tcp-upstream: yes\nforward-zone:\n    name: \".\"\n    forward-addr: " + bridge.forward_addr() + "\n", dir.string()));
    resolver::AsyncDnsFront tfront(*tctx); bool t_ok = false; rep.clear(); const std::array<std::uint8_t, 29> q2{0x33,0x44,0x01,0x00,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
    ASSERT_TRUE(tfront.resolve_wire_async(q2, [&](auto p) { rep = std::move(p); t_ok = true; })); ASSERT_TRUE(run_until(loop, [&] { return t_ok; }));
    ASSERT_GE(rep.size(), 12U); EXPECT_EQ(rep[0], 0x33); EXPECT_EQ(rep[3] & 0x0FU, 0U); EXPECT_EQ(prot.calls, prot_before); EXPECT_GE(tr.opened, 1); EXPECT_GE(srv.hits, 2); std::filesystem::remove_all(dir);
}
TEST(TunnelBridgeTest, HardCapsBackpressureHalfCloseTimeoutsAndReentrancy) {
    resolver::EventLoop loop; ASSERT_TRUE(loop.ok()); HoldTransport tr; tr.auto_connect = true; bootstrap::LoopbackTunnelBridge br(loop, tr, "10.0.0.1", 853, 50, 50); ASSERT_TRUE(br.ok());
    sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_port = htons(br.listen_port()); sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    std::vector<int> fds; for (std::size_t i = 0; i < bootstrap::LoopbackTunnelBridge::kMaxStreams; ++i) { int fd = ::socket(AF_INET, SOCK_STREAM, 0); ASSERT_EQ(::connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)), 0); fds.push_back(fd); }
    ASSERT_TRUE(run_until(loop, [&] { return br.active_streams() == bootstrap::LoopbackTunnelBridge::kMaxStreams; }));
    int over = ::socket(AF_INET, SOCK_STREAM, 0); ASSERT_EQ(::connect(over, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)), 0); ASSERT_TRUE(run_until(loop, [&] { return br.rejected_over_cap() >= 1; }));
    char b = 0; EXPECT_LE(::recv(over, &b, 1, 0), 0); ::close(over); for (int fd : fds) ::close(fd); ASSERT_TRUE(run_until(loop, [&] { return br.active_streams() == 0; })); tr.streams.clear();
    int hc = ::socket(AF_INET, SOCK_STREAM, 0); ASSERT_EQ(::connect(hc, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)), 0); ASSERT_TRUE(run_until(loop, [&] { return tr.streams.size() == 1; }));
    auto* st = tr.streams[0]; st->rx.assign(bootstrap::LoopbackTunnelBridge::kMaxStreamBuf + 16, 'A'); st->eof_pend = true; st->l.on_stream_readable(); EXPECT_TRUE(tr.last_paused);
    ::shutdown(hc, SHUT_WR); std::string got; char buf[4096];
    ASSERT_TRUE(run_until(loop, [&] { loop.run_nonblock(); ssize_t n = ::recv(hc, buf, sizeof(buf), MSG_DONTWAIT); if (n > 0) got.append(buf, std::size_t(n)); return tr.last_shut_wr && br.active_streams() == 0; }));
    for (ssize_t n; (n = ::recv(hc, buf, sizeof(buf), MSG_DONTWAIT)) > 0;) got.append(buf, std::size_t(n)); EXPECT_EQ(got.size(), bootstrap::LoopbackTunnelBridge::kMaxStreamBuf + 16); ::close(hc);
    tr.streams.clear(); tr.fail_open = true; int nf = ::socket(AF_INET, SOCK_STREAM, 0); ASSERT_EQ(::connect(nf, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)), 0); ASSERT_TRUE(run_until(loop, [&] { return ::recv(nf, &b, 1, MSG_DONTWAIT) == 0; })); ::close(nf);
    HoldTransport idle_tr; bootstrap::LoopbackTunnelBridge to_br(loop, idle_tr, "10.0.0.1", 853, 40, 40); sockaddr_in sa2 = sa; sa2.sin_port = htons(to_br.listen_port());
    int c1 = ::socket(AF_INET, SOCK_STREAM, 0); ASSERT_EQ(::connect(c1, reinterpret_cast<sockaddr*>(&sa2), sizeof(sa2)), 0); ASSERT_TRUE(run_until(loop, [&] { return to_br.active_streams() == 1; })); ASSERT_TRUE(run_until(loop, [&] { return to_br.active_streams() == 0; }, 500)); ::close(c1);
    HoldTransport conn_idle_tr; conn_idle_tr.auto_connect = true; bootstrap::LoopbackTunnelBridge ci_br(loop, conn_idle_tr, "10.0.0.1", 853, 5000, 40); sa2.sin_port = htons(ci_br.listen_port());
    int c2 = ::socket(AF_INET, SOCK_STREAM, 0); ASSERT_EQ(::connect(c2, reinterpret_cast<sockaddr*>(&sa2), sizeof(sa2)), 0); ASSERT_TRUE(run_until(loop, [&] { return ci_br.active_streams() == 1; })); ASSERT_TRUE(run_until(loop, [&] { return ci_br.active_streams() == 0; }, 400)); ::close(c2);
    HoldTransport re_tr; re_tr.sync_close_open = true; bootstrap::LoopbackTunnelBridge re_br(loop, re_tr, "10.0.0.1", 853, 5000, 5000); sa2.sin_port = htons(re_br.listen_port());
    int c3 = ::socket(AF_INET, SOCK_STREAM, 0); ASSERT_EQ(::connect(c3, reinterpret_cast<sockaddr*>(&sa2), sizeof(sa2)), 0); ASSERT_TRUE(run_until(loop, [&] { return ::recv(c3, &b, 1, MSG_DONTWAIT) == 0 && re_br.active_streams() == 0; })); ::close(c3);
    re_tr.sync_close_open = false; re_tr.auto_connect = true; re_tr.sync_close_write = true; int c4 = ::socket(AF_INET, SOCK_STREAM, 0); ASSERT_EQ(::connect(c4, reinterpret_cast<sockaddr*>(&sa2), sizeof(sa2)), 0);
    ASSERT_TRUE(run_until(loop, [&] { return re_br.active_streams() == 1; })); (void)::send(c4, "PING", 4, MSG_NOSIGNAL); ASSERT_TRUE(run_until(loop, [&] { return ::recv(c4, &b, 1, MSG_DONTWAIT) == 0 && re_br.active_streams() == 0; })); ::close(c4);
    HoldTransport dtr; dtr.auto_connect = true; dtr.fire_on_close = true; int c5 = ::socket(AF_INET, SOCK_STREAM, 0);
    { bootstrap::LoopbackTunnelBridge dbr(loop, dtr, "10.0.0.1", 853, 5000, 5000); sa2.sin_port = htons(dbr.listen_port()); ASSERT_EQ(::connect(c5, reinterpret_cast<sockaddr*>(&sa2), sizeof(sa2)), 0); ASSERT_TRUE(run_until(loop, [&] { return dbr.active_streams() == 1; })); }
    ::close(c5);
}
}  // namespace
