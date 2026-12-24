#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <event2/event.h>
#include <filesystem>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>
#include <gtest/gtest.h>
#include "awgcore/ports/i_decider.hpp"
#include "awgcore/ports/i_packet_sink.hpp"
#include "awgcore/ports/i_protect_fd.hpp"
#include "bootstrap/tunnel_bridge.hpp"
#include "net/mss.hpp"
#include "netstack/netstack.hpp"
#include "resolver/event_loop.hpp"
#include "resolver/learn.hpp"
#include "resolver/resolver.hpp"
#include "resolver/unbound_ctx.hpp"

namespace {
using namespace awgcore::resolver;
struct MockProtect final : awgcore::ports::IProtectFd {
    int calls{0}; bool allow{true}; std::uint64_t last_nh{0};
    bool protect_and_bind(int fd, std::uint64_t nh) noexcept override { ++calls; last_nh = nh; return allow && fd >= 0 && nh != 0; }
};
struct MockSink final : ILearnSink {
    bool ok{true}; int calls{0}; LearnDirection dir{LearnDirection::None}; std::uint32_t ttl{0}; std::vector<IpAddr> ips;
    bool on_learned(LearnDirection d, std::uint32_t t, std::span<const IpAddr> xs) noexcept override {
        ++calls; dir = d; ttl = t; ips.assign(xs.begin(), xs.end()); return ok;
    }
};
std::vector<std::uint8_t> build_a_query(std::uint16_t txid, std::string_view qname) {
    std::vector<std::uint8_t> q{std::uint8_t(txid >> 8), std::uint8_t(txid), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
    for (std::size_t pos = 0; pos < qname.size();) {
        auto dot = qname.find('.', pos); if (dot == std::string_view::npos) dot = qname.size();
        if (dot > pos) { q.push_back(std::uint8_t(dot - pos)); q.insert(q.end(), qname.begin() + pos, qname.begin() + dot); }
        pos = dot + 1;
    }
    q.insert(q.end(), {0, 0, 1, 0, 1}); return q;
}
std::vector<std::uint8_t> make_mock_reply(std::span<const std::uint8_t> req) {
    auto qv = parse_dns_query(req); if (!qv) return {};
    std::vector<std::uint8_t> r(req.begin(), req.begin() + qv->qd_end);
    r[2] = std::uint8_t(0x80U | (req[2] & 0x01U)); r[3] = 0x80; r[8] = 0; r[9] = 0; r[10] = 0; r[11] = 0;
    if (qv->qtype == 1U) {
        r[6] = 0; r[7] = 1;
        r.insert(r.end(), {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 93, 184, 216, 34});
    } else {
        r[6] = 0; r[7] = 0;
    }
    return r;
}
bool wait_done(EventLoop& loop, const bool& done) {
    if (done) return true;
    bool timed_out = false; auto* base = static_cast<event_base*>(loop.native_handle());
    event* tm = event_new(base, -1, 0, [](evutil_socket_t, short, void* a) { *static_cast<bool*>(a) = true; }, &timed_out);
    timeval tv{2, 0}; event_add(tm, &tv);
    while (!done && !timed_out) loop.run_once();
    event_del(tm); event_free(tm); return done;
}
struct LoopbackDnsServer {
    struct TcpConn {
        LoopbackDnsServer* srv; int fd; event* ev{nullptr}; std::vector<std::uint8_t> buf;
        TcpConn(LoopbackDnsServer* s, int f) : srv(s), fd(f) {}
        TcpConn(const TcpConn&) = delete; TcpConn& operator=(const TcpConn&) = delete;
        static void on_read(int fd, short, void* arg) {
            auto* tc = static_cast<TcpConn*>(arg); std::array<std::uint8_t, 514> tmp{};
            const ssize_t n = ::recv(fd, tmp.data(), tmp.size(), 0);
            if (n <= 0) { if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return; tc->close_self(); return; }
            tc->buf.insert(tc->buf.end(), tmp.data(), tmp.data() + n);
            if (tc->buf.size() >= 2) {
                const std::size_t qlen = (std::size_t{tc->buf[0]} << 8) | tc->buf[1];
                if (tc->buf.size() >= 2 + qlen) {
                    ++tc->srv->hits; auto r = make_mock_reply({tc->buf.data() + 2, qlen});
                    std::vector<std::uint8_t> f{std::uint8_t(r.size() >> 8), std::uint8_t(r.size())};
                    f.insert(f.end(), r.begin(), r.end()); (void)::send(fd, f.data(), f.size(), MSG_NOSIGNAL); tc->close_self();
                }
            }
        }
        void close_self() {
            if (ev) { event_del(ev); event_free(ev); ev = nullptr; } if (fd >= 0) { ::close(fd); fd = -1; }
            srv->conns.erase(std::remove_if(srv->conns.begin(), srv->conns.end(), [this](const auto& p) { return p.get() == this; }), srv->conns.end());
        }
        ~TcpConn() { if (ev) { event_del(ev); event_free(ev); } if (fd >= 0) ::close(fd); }
    };
    event_base* base{nullptr}; int udp_fd{-1}, tcp_fd{-1}; std::uint16_t port{0}; event *ev_u{nullptr}, *ev_t{nullptr}; int hits{0};
    std::vector<std::unique_ptr<TcpConn>> conns;
    explicit LoopbackDnsServer(EventLoop& loop) : base(static_cast<event_base*>(loop.native_handle())) {
        for (int a = 0; a < 8; ++a) {
            int tf = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), uf = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (tf >= 0 && uf >= 0 && ::bind(tf, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0) {
                socklen_t sl = sizeof(sa); ::getsockname(tf, reinterpret_cast<sockaddr*>(&sa), &sl);
                if (::bind(uf, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0 && ::listen(tf, 8) == 0) { tcp_fd = tf; udp_fd = uf; port = ntohs(sa.sin_port); break; }
            }
            if (tf >= 0) ::close(tf); if (uf >= 0) ::close(uf);
        }
        ev_u = event_new(base, udp_fd, EV_READ | EV_PERSIST, &on_udp, this); ev_t = event_new(base, tcp_fd, EV_READ | EV_PERSIST, &on_tcp, this);
        event_add(ev_u, nullptr); event_add(ev_t, nullptr);
    }
    ~LoopbackDnsServer() { conns.clear(); if (ev_u) { event_del(ev_u); event_free(ev_u); } if (ev_t) { event_del(ev_t); event_free(ev_t); } if (udp_fd >= 0) ::close(udp_fd); if (tcp_fd >= 0) ::close(tcp_fd); }
    static void on_udp(int fd, short, void* arg) {
        auto* s = static_cast<LoopbackDnsServer*>(arg); std::array<std::uint8_t, 512> buf{}; sockaddr_in peer{}; socklen_t pl = sizeof(peer);
        const ssize_t n = ::recvfrom(fd, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&peer), &pl);
        if (n >= 17) { ++s->hits; auto r = make_mock_reply({buf.data(), std::size_t(n)}); ::sendto(fd, r.data(), r.size(), 0, reinterpret_cast<sockaddr*>(&peer), pl); }
    }
    static void on_tcp(int fd, short, void* arg) {
        auto* s = static_cast<LoopbackDnsServer*>(arg); int c = ::accept4(fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (c < 0) return; auto tc = std::make_unique<TcpConn>(s, c);
        tc->ev = event_new(s->base, c, EV_READ | EV_PERSIST, &TcpConn::on_read, tc.get()); event_add(tc->ev, nullptr); s->conns.push_back(std::move(tc));
    }
};
TEST(UnboundEventFacade, EndToEndUdpTcpProtectLearnAndKillSwitch) {
    EventLoop loop; ASSERT_TRUE(loop.ok()); LoopbackDnsServer srv(loop); ASSERT_NE(srv.port, 0);
    const auto dir = std::filesystem::path("/var/tmp") / ("awg-suite-ubfac-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    SuffixTrie trie; trie.insert("example.com", LearnDirection::Vpn); LearnEngine learn(trie); MockSink sink; MockProtect prot;
    const std::string cfg = "server:\n    do-not-query-localhost: no\nforward-zone:\n    name: \".\"\n    forward-addr: 127.0.0.1@" + std::to_string(srv.port) + "\n";
    {
        UnboundEventContext ctx(loop, CacheProfile::Secondary256k512k, true, ProtectMode::DirectProtected, &prot, 77ULL);
        ASSERT_TRUE(ctx.ok() && ctx.configure_from_text(cfg, dir.string()) && ctx.zone_add("use-application-dns.net.", "always_nxdomain"));
        AsyncDnsFront front(ctx, &learn, &sink, true);
        std::vector<std::uint8_t> r_bad, r1, r_nx, r_ks; bool d1 = false, d_nx = false, d_ks = false;
        EXPECT_FALSE(front.resolve_wire_async(std::array<std::uint8_t, 4>{1, 2, 3, 4}, [&](auto p) { r_bad = std::move(p); })); EXPECT_TRUE(r_bad.empty());
        EXPECT_FALSE(front.resolve_wire_async(std::array<std::uint8_t, 12>{0x11, 0x22, 0x80, 0, 0, 1}, [&](auto p) { r_bad = std::move(p); }));
        ASSERT_EQ(r_bad.size(), 12U); EXPECT_EQ(r_bad[3] & 0x0FU, 1U);
        ASSERT_TRUE(front.resolve_wire_async(build_a_query(0x4242, "example.com."), [&](auto p) { r1 = std::move(p); d1 = true; }));
        ASSERT_TRUE(wait_done(loop, d1)); ASSERT_GE(r1.size(), 12U); EXPECT_EQ(r1[0], 0x42); EXPECT_EQ(r1[1], 0x42); EXPECT_EQ(r1[3] & 0x0FU, 0U);
        EXPECT_GT(prot.calls, 0); EXPECT_EQ(sink.calls, 1); EXPECT_EQ(sink.dir, LearnDirection::Vpn); EXPECT_EQ(sink.ttl, 300U);
        ASSERT_TRUE(front.resolve_wire_async(build_a_query(0x1337, "use-application-dns.net."), [&](auto p) { r_nx = std::move(p); d_nx = true; }));
        ASSERT_TRUE(wait_done(loop, d_nx)); ASSERT_GE(r_nx.size(), 12U); EXPECT_EQ(r_nx[3] & 0x0FU, 3U);
        sink.ok = false;
        ASSERT_TRUE(front.resolve_wire_async(build_a_query(0x5555, "example.com."), [&](auto p) { r_ks = std::move(p); d_ks = true; }));
        ASSERT_TRUE(wait_done(loop, d_ks)); ASSERT_GE(r_ks.size(), 12U); EXPECT_EQ(r_ks[3] & 0x0FU, 2U);
    }
    {
        const int prev_prot = prot.calls;
        UnboundEventContext tctx(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
        ASSERT_TRUE(tctx.ok() && tctx.configure_from_text("server:\n    tcp-upstream: yes\n" + cfg, dir.string()));
        AsyncDnsFront tfront(tctx); bool d_tcp = false, d_err = false; std::vector<std::uint8_t> r_tcp, r_err;
        ASSERT_TRUE(tfront.resolve_wire_async(build_a_query(0x7777, "example.com."), [&](auto p) { r_tcp = std::move(p); d_tcp = true; }));
        ASSERT_TRUE(wait_done(loop, d_tcp)); ASSERT_GE(r_tcp.size(), 12U); EXPECT_EQ(r_tcp[0], 0x77); EXPECT_EQ(r_tcp[3] & 0x0FU, 0U); EXPECT_EQ(prot.calls, prev_prot);
        prot.allow = false;
        UnboundEventContext fctx(loop, CacheProfile::Secondary256k512k, true, ProtectMode::DirectProtected, &prot, 77ULL);
        ASSERT_TRUE(fctx.ok() && fctx.configure_from_text(cfg, dir.string()));
        AsyncDnsFront ffront(fctx);
        ASSERT_TRUE(ffront.resolve_wire_async(build_a_query(0x9999, "example.com."), [&](auto p) { r_err = std::move(p); d_err = true; }));
        ASSERT_TRUE(wait_done(loop, d_err)); ASSERT_GE(r_err.size(), 12U); EXPECT_EQ(r_err[0], 0x99); EXPECT_EQ(r_err[3] & 0x0FU, 2U);
    }
    EXPECT_GE(srv.hits, 2); std::filesystem::remove_all(dir);
}

TEST(UnboundEventFacade, DnssecBogusAnswerReturnsServfail) {
    EventLoop loop; ASSERT_TRUE(loop.ok()); LoopbackDnsServer srv(loop); ASSERT_NE(srv.port, 0);
    const auto dir = std::filesystem::path("/var/tmp") / ("awg-suite-ubbogus-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    const std::string cfg =
        "server:\n    do-not-query-localhost: no\n    module-config: \"validator iterator\"\n"
        "    trust-anchor: \"bogus.example. IN DS 12345 13 2 0000000000000000000000000000000000000000000000000000000000000000\"\n"
        "forward-zone:\n    name: \".\"\n    forward-addr: 127.0.0.1@" + std::to_string(srv.port) + "\n";
    {
        UnboundEventContext ctx(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
        ASSERT_TRUE(ctx.ok() && ctx.configure_from_text(cfg, dir.string()));
        bool raw_done = false; ResolveResult raw_res;
        ASSERT_TRUE(ctx.resolve_event("bogus.example.", 1, 1, [&](ResolveResult r) { raw_res = std::move(r); raw_done = true; }));
        ASSERT_TRUE(wait_done(loop, raw_done));
        EXPECT_EQ(raw_res.sec, 1);

        AsyncDnsFront front(ctx);
        bool front_done = false; std::vector<std::uint8_t> front_rep;
        ASSERT_TRUE(front.resolve_wire_async(build_a_query(0x3131, "bogus.example."), [&](auto p) { front_rep = std::move(p); front_done = true; }));
        ASSERT_TRUE(wait_done(loop, front_done));
        ASSERT_GE(front_rep.size(), 12U);
        EXPECT_EQ(front_rep[3] & 0x0FU, 2U);
        EXPECT_EQ((front_rep[6] << 8) | front_rep[7], 0);
    }
    std::filesystem::remove_all(dir);
}

TEST(UnboundEventFacade, PathChangeFlushesNegativeAndInfraCaches) {
    EventLoop loop; ASSERT_TRUE(loop.ok()); LoopbackDnsServer srv(loop); ASSERT_NE(srv.port, 0);
    const auto dir = std::filesystem::path("/var/tmp") / ("awg-suite-ubflush-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    MockProtect prot;
    const std::string cfg = "server:\n    do-not-query-localhost: no\n    infra-cache-min-rtt: 1000\nforward-zone:\n    name: \".\"\n    forward-addr: 127.0.0.1@" + std::to_string(srv.port) + "\n";
    {
        UnboundEventContext ctx(loop, CacheProfile::Secondary256k512k, true, ProtectMode::DirectProtected, &prot, 77ULL);
        ASSERT_TRUE(ctx.ok() && ctx.configure_from_text(cfg, dir.string()));
        AsyncDnsFront front(ctx);
        // Prime an answer, then switch net_handle and verify flush_negative + flush_infra_all recreates context.
        bool d1 = false; std::vector<std::uint8_t> r1;
        ASSERT_TRUE(front.resolve_wire_async(build_a_query(0x1111, "flush.example."), [&](auto p) { r1 = std::move(p); d1 = true; }));
        ASSERT_TRUE(wait_done(loop, d1));
        EXPECT_EQ(prot.last_nh, 77ULL);
        const int hits_before = srv.hits;
        bool d2 = false; std::vector<std::uint8_t> r2;
        ASSERT_TRUE(front.resolve_wire_async(build_a_query(0x1112, "flush.example."), [&](auto p) { r2 = std::move(p); d2 = true; }));
        ASSERT_TRUE(wait_done(loop, d2));
        EXPECT_EQ(srv.hits, hits_before);

        ctx.set_net_handle(88ULL);
        ASSERT_TRUE(ctx.flush_negative());
        ASSERT_TRUE(ctx.flush_infra_all());
        EXPECT_GE(ctx.flush_count(), 2U);

        bool d3 = false; std::vector<std::uint8_t> r3;
        ASSERT_TRUE(front.resolve_wire_async(build_a_query(0x1113, "flush.example."), [&](auto p) { r3 = std::move(p); d3 = true; }));
        ASSERT_TRUE(wait_done(loop, d3));
        EXPECT_GT(srv.hits, hits_before);
        EXPECT_EQ(prot.last_nh, 88ULL);
        EXPECT_EQ(r3[3] & 0x0FU, 0U);
    }
    std::filesystem::remove_all(dir);
}

TEST(UnboundEventFacade, CrossLoopAsyncResolverAndTunBridgeDeadlockFree) {
    struct SyncQueue {
        std::mutex mu; std::vector<std::function<void()>> q;
        bool post(std::function<void()> fn) { std::lock_guard<std::mutex> lk(mu); q.push_back(std::move(fn)); return true; }
        void drain() { std::vector<std::function<void()>> t; { std::lock_guard<std::mutex> lk(mu); t.swap(q); } for (auto& f : t) if (f) f(); }
    } tun_q;
    struct LocalDec final : awgcore::ports::IDecider {
        awgcore::ports::Decision decide(const awgcore::ports::FlowKey&) const noexcept override { return {awgcore::ports::Direction::Local, "l"}; }
    } dec;
    struct RecSink final : awgcore::ports::IPacketSink {
        std::mutex mu; std::vector<std::vector<std::uint8_t>> pkts;
        bool write_packet(std::span<const std::uint8_t> pkt) noexcept override { std::lock_guard<std::mutex> lk(mu); pkts.emplace_back(pkt.begin(), pkt.end()); return true; }
    } tun_sink, vpn_sink;
    MockProtect prot; awgcore::net::MssClamper mss;

    const auto dir = std::filesystem::path("/var/tmp") / ("awg-suite-ubxloop-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    std::unique_ptr<EventLoop> rloop; std::unique_ptr<LoopbackDnsServer> srv;
    std::unique_ptr<UnboundEventContext> ctx; std::unique_ptr<AsyncDnsFront> front;
    std::atomic<bool> ready{false};
    std::thread rthread([&]() {
        rloop = std::make_unique<EventLoop>();
        srv = std::make_unique<LoopbackDnsServer>(*rloop);
        ctx = std::make_unique<UnboundEventContext>(*rloop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
        const std::string cfg = "server:\n    do-not-query-localhost: no\nforward-zone:\n    name: \".\"\n    forward-addr: 127.0.0.1@" + std::to_string(srv->port) + "\n";
        if (ctx->ok() && ctx->configure_from_text(cfg, dir.string())) front = std::make_unique<AsyncDnsFront>(*ctx);
        ready.store(true, std::memory_order_release);
        rloop->run_until_stopped();
        front.reset(); ctx.reset(); srv.reset(); rloop.reset();
    });
    while (!ready.load(std::memory_order_acquire)) std::this_thread::sleep_for(std::chrono::milliseconds(2));
    ASSERT_NE(front, nullptr);
    {
        CrossLoopAsyncResolver xres(*front, [&](std::function<void()> fn) { return rloop->post(std::move(fn)); },
                                    [&](std::function<void()> fn) { return tun_q.post(std::move(fn)); });
        awgcore::netstack::TunBridge bridge({}, dec, tun_sink, vpn_sink, prot, mss, xres);
        bridge.set_cross_loop_dispatch([&](std::function<void()> fn) { return tun_q.post(std::move(fn)); },
                                       [&](std::function<void()> fn) { return rloop->post(std::move(fn)); });
        std::unique_ptr<awgcore::bootstrap::LoopbackTunnelBridge> lt_br;
        std::atomic<bool> br_ready{false};
        ASSERT_TRUE(rloop->post([&]() {
            lt_br = std::make_unique<awgcore::bootstrap::LoopbackTunnelBridge>(*rloop, bridge, "1.1.1.1", 853);
            br_ready.store(true, std::memory_order_release);
        }));
        while (!br_ready.load(std::memory_order_acquire)) std::this_thread::sleep_for(std::chrono::milliseconds(2));

        const auto dq = build_a_query(0x5A5A, "xloop.example.");
        std::vector<std::uint8_t> udp_pkt(28U + dq.size(), 0U);
        udp_pkt[0] = 0x45; udp_pkt[3] = static_cast<std::uint8_t>(udp_pkt.size()); udp_pkt[8] = 64; udp_pkt[9] = 17;
        udp_pkt[12] = 10; udp_pkt[13] = 255; udp_pkt[14] = 0; udp_pkt[15] = 2;
        udp_pkt[16] = 10; udp_pkt[17] = 255; udp_pkt[18] = 0; udp_pkt[19] = 1;
        udp_pkt[20] = 0xCA; udp_pkt[21] = 0xFE; udp_pkt[23] = 53;
        udp_pkt[25] = static_cast<std::uint8_t>(8U + dq.size());
        std::memcpy(udp_pkt.data() + 28U, dq.data(), dq.size());
        bridge.on_tun_packet(udp_pkt);

        const int cfd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sa.sin_port = htons(lt_br->listen_port());
        (void)::connect(cfd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa));

        for (int i = 0; i < 200; ++i) {
            tun_q.drain();
            bridge.poll_timers();
            std::lock_guard<std::mutex> lk1(tun_sink.mu);
            std::lock_guard<std::mutex> lk2(vpn_sink.mu);
            if (!tun_sink.pkts.empty() && !vpn_sink.pkts.empty()) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        ::close(cfd);
        std::atomic<bool> br_done{false};
        (void)rloop->post([&]() { lt_br.reset(); br_done.store(true, std::memory_order_release); });
        while (!br_done.load(std::memory_order_acquire)) { tun_q.drain(); bridge.poll_timers(); std::this_thread::sleep_for(std::chrono::milliseconds(2)); }
        EXPECT_FALSE(tun_sink.pkts.empty());
        EXPECT_FALSE(vpn_sink.pkts.empty());
    }
    rloop->stop(); rthread.join();
    std::filesystem::remove_all(dir);
}
}  // namespace
