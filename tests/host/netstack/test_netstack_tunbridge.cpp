#include "netstack/netstack.hpp"
#include "net/mss.hpp"
#include <arpa/inet.h>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>
#include <gtest/gtest.h>
#include "awgcore/ports/i_async_resolver.hpp"
#include "awgcore/ports/i_decider.hpp"
#include "awgcore/ports/i_mss_clamper.hpp"
#include "awgcore/ports/i_packet_sink.hpp"
#include "awgcore/ports/i_protect_fd.hpp"

namespace {
using namespace awgcore;

struct TestDecider final : ports::IDecider {
    ports::Direction dir{ports::Direction::Vpn};
    ports::Decision decide(const ports::FlowKey& f) const noexcept override {
        if (f.dst_ipv4 == 0x0AFF0001u && (f.dst_port == 53 || f.dst_port == 853)) return {ports::Direction::Local, "dns"};
        return {dir, "test"};
    }
};
struct TestSink final : ports::IPacketSink {
    std::vector<std::vector<std::uint8_t>> pkts;
    bool write_packet(std::span<const std::uint8_t> pkt) noexcept override {
        pkts.emplace_back(pkt.begin(), pkt.end());
        return true;
    }
};
struct TestProtect final : ports::IProtectFd {
    int calls{0}; bool allow{true};
    bool protect_and_bind(int fd, std::uint64_t) noexcept override { ++calls; return allow && fd >= 0; }
};
struct TestAsyncRes final : ports::IAsyncResolver {
    int calls{0};
    bool resolve_wire_async(std::span<const std::uint8_t> q, WireCb cb) noexcept override {
        ++calls;
        if (q.size() < 12) return false;
        std::vector<std::uint8_t> rep(q.begin(), q.end());
        rep[2] = static_cast<std::uint8_t>(0x80U | (q[2] & 0x01U));
        rep[3] = 0x80U;
        if (cb) cb(std::move(rep));
        return true;
    }
};

std::uint16_t rd16(std::span<const std::uint8_t> b, std::size_t o) { return static_cast<std::uint16_t>((std::uint16_t{b[o]} << 8U) | b[o + 1U]); }
std::uint32_t rd32(std::span<const std::uint8_t> b, std::size_t o) {
    return (std::uint32_t{b[o]} << 24U) | (std::uint32_t{b[o + 1U]} << 16U) | (std::uint32_t{b[o + 2U]} << 8U) | b[o + 3U];
}
std::uint16_t cksum_fold(std::uint32_t s) { while (s >> 16U) s = (s & 0xFFFFU) + (s >> 16U); return static_cast<std::uint16_t>(~s & 0xFFFFU); }
std::uint16_t ip4_cksum(std::span<const std::uint8_t> hdr) {
    std::uint32_t s = 0; for (std::size_t i = 0; i + 1 < hdr.size(); i += 2) s += rd16(hdr, i); return cksum_fold(s);
}
std::uint16_t tcp_cksum(std::uint32_t src, std::uint32_t dst, std::span<const std::uint8_t> tcp) {
    std::uint32_t s = (src >> 16U) + (src & 0xFFFFU) + (dst >> 16U) + (dst & 0xFFFFU) + 6U + static_cast<std::uint32_t>(tcp.size());
    for (std::size_t i = 0; i + 1 < tcp.size(); i += 2) s += rd16(tcp, i);
    if ((tcp.size() & 1U) != 0U) s += std::uint32_t{tcp.back()} << 8U;
    return cksum_fold(s);
}
void wr32(std::span<std::uint8_t> b, std::size_t o, std::uint32_t v) {
    b[o] = v >> 24U; b[o + 1] = (v >> 16U) & 0xFFU; b[o + 2] = (v >> 8U) & 0xFFU; b[o + 3] = v & 0xFFU;
}
void wr16(std::span<std::uint8_t> b, std::size_t o, std::uint16_t v) { b[o] = v >> 8U; b[o + 1] = v & 0xFFU; }

std::vector<std::uint8_t> make_udp_v4(std::uint32_t src, std::uint16_t sp, std::uint32_t dst, std::uint16_t dp, std::span<const std::uint8_t> pay) {
    std::vector<std::uint8_t> p(28U + pay.size(), 0U);
    p[0] = 0x45; wr16(p, 2, static_cast<std::uint16_t>(p.size())); p[8] = 64; p[9] = 17;
    wr32(p, 12, src); wr32(p, 16, dst); wr16(p, 10, ip4_cksum({p.data(), 20U}));
    wr16(p, 20, sp); wr16(p, 22, dp); wr16(p, 24, static_cast<std::uint16_t>(8U + pay.size()));
    if (!pay.empty()) std::memcpy(p.data() + 28U, pay.data(), pay.size());
    return p;
}

std::vector<std::uint8_t> make_tcp_v4(std::uint32_t src, std::uint16_t sp, std::uint32_t dst, std::uint16_t dp,
                                      std::uint32_t seq, std::uint32_t ack, std::uint8_t flags, std::uint16_t mss,
                                      std::span<const std::uint8_t> pay) {
    const std::size_t opt_len = mss ? 4U : 0U;
    std::vector<std::uint8_t> p(40U + opt_len + pay.size(), 0U);
    p[0] = 0x45; wr16(p, 2, static_cast<std::uint16_t>(p.size())); p[8] = 64; p[9] = 6;
    wr32(p, 12, src); wr32(p, 16, dst); wr16(p, 10, ip4_cksum({p.data(), 20U}));
    wr16(p, 20, sp); wr16(p, 22, dp); wr32(p, 24, seq); wr32(p, 28, ack);
    p[32] = static_cast<std::uint8_t>(((20U + opt_len) / 4U) << 4U); p[33] = flags; wr16(p, 34, 65535U);
    if (mss) { p[40] = 2; p[41] = 4; wr16(p, 42, mss); }
    if (!pay.empty()) std::memcpy(p.data() + 40U + opt_len, pay.data(), pay.size());
    wr16(p, 36, tcp_cksum(src, dst, {p.data() + 20U, p.size() - 20U}));
    return p;
}

TEST(TunBridgeTest, LocalDnsBlockAndVpnMssClamp) {
    ports::NetstackConfig cfg{};
    TestDecider dec; TestSink tun_sink, vpn_sink; TestProtect prot; net::MssClamper mss; TestAsyncRes res;
    netstack::TunBridge bridge(cfg, dec, tun_sink, vpn_sink, prot, mss, res);
    ASSERT_TRUE(bridge.ok());
    const std::array<std::uint8_t, 12> q{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
    bridge.on_tun_packet(make_udp_v4(0x0AFF0002u, 51000, 0x0AFF0001u, 53, q));
    EXPECT_EQ(res.calls, 1);
    ASSERT_EQ(tun_sink.pkts.size(), 1U);
    EXPECT_EQ(tun_sink.pkts[0][28], 0x12);

    dec.dir = ports::Direction::Block;
    bridge.on_tun_packet(make_udp_v4(0x0AFF0002u, 51001, 0x01010101u, 443, q));
    ASSERT_EQ(tun_sink.pkts.size(), 2U);
    EXPECT_EQ(tun_sink.pkts[1][9], 1U);
    EXPECT_EQ(tun_sink.pkts[1][20], 3U);

    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 51002, 0x01010101u, 443, 100, 0, 0x02U, 1460, {}));
    ASSERT_EQ(tun_sink.pkts.size(), 3U);
    EXPECT_EQ(tun_sink.pkts[2][9], 6U);
    EXPECT_EQ(tun_sink.pkts[2][33] & 0x04U, 0x04U);

    dec.dir = ports::Direction::Vpn;
    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 51003, 0x01010101u, 443, 100, 0, 0x02U, 1460, {}));
    ASSERT_EQ(vpn_sink.pkts.size(), 1U);
    EXPECT_EQ(rd16(vpn_sink.pkts[0], 42), 1240U);

    bridge.on_tun_rx_from_vpn(make_tcp_v4(0x01010101u, 443, 0x0AFF0002u, 51003, 200, 101, 0x12U, 1460, {}));
    ASSERT_EQ(tun_sink.pkts.size(), 4U);
    EXPECT_EQ(rd16(tun_sink.pkts[3], 42), 1240U);

    std::array<std::uint8_t, 40> v6{}; v6[0] = 0x60;
    bridge.on_tun_packet(v6);
    EXPECT_EQ(bridge.stats().dropped_ipv6, 1U);
}

TEST(TunBridgeTest, LocalTcpDnsAndTunnelStreamTransport) {
    ports::NetstackConfig cfg{};
    TestDecider dec; TestSink tun_sink, vpn_sink; TestProtect prot; net::MssClamper mss; TestAsyncRes res;
    netstack::TunBridge bridge(cfg, dec, tun_sink, vpn_sink, prot, mss, res);

    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 52000, 0x0AFF0001u, 53, 1000, 0, 0x02U, 1240, {}));
    ASSERT_EQ(tun_sink.pkts.size(), 1U);
    EXPECT_EQ(tun_sink.pkts[0][33] & 0x12U, 0x12U);
    const std::uint32_t srv_seq = rd32(tun_sink.pkts[0], 24) + 1U;
    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 52000, 0x0AFF0001u, 53, 1001, srv_seq, 0x10U, 0, {}));
    const std::array<std::uint8_t, 14> framed{0, 12, 0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 52000, 0x0AFF0001u, 53, 1001, srv_seq, 0x18U, 0, framed));
    EXPECT_EQ(res.calls, 1);
    ASSERT_GE(tun_sink.pkts.size(), 2U);
    bool got_dns_rep = false;
    for (const auto& p : tun_sink.pkts) {
        if (p.size() >= 54 && p[42] == 0xAB && p[43] == 0xCD) got_dns_rep = true;
    }
    EXPECT_TRUE(got_dns_rep);

    const std::size_t before_853 = tun_sink.pkts.size();
    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 52001, 0x0AFF0001u, 853, 1000, 0, 0x02U, 1240, {}));
    ASSERT_EQ(tun_sink.pkts.size(), before_853 + 1U);
    EXPECT_EQ(tun_sink.pkts.back()[9], 6U);
    EXPECT_EQ(tun_sink.pkts.back()[33] & 0x04U, 0x04U);
    bridge.on_tun_packet(make_udp_v4(0x0AFF0002u, 52002, 0x0AFF0001u, 853, std::array<std::uint8_t, 4>{1, 2, 3, 4}));
    ASSERT_EQ(tun_sink.pkts.size(), before_853 + 2U);
    EXPECT_EQ(tun_sink.pkts.back()[9], 1U);
    EXPECT_EQ(tun_sink.pkts.back()[20], 3U);

    struct Lst final : ports::ITunnelStreamListener {
        bool conn{false}, rd{false}, eof{false}; int closed{0};
        void on_stream_connected() noexcept override { conn = true; }
        void on_stream_readable() noexcept override { rd = true; }
        void on_stream_writable() noexcept override {}
        void on_stream_eof() noexcept override { eof = true; }
        void on_stream_closed(int e) noexcept override { closed = e; }
    } lst;
    auto st = bridge.open_tcp_stream("1.1.1.1", 853, lst);
    ASSERT_NE(st, nullptr);
    ASSERT_EQ(vpn_sink.pkts.size(), 1U);
    const std::uint16_t lp = rd16(vpn_sink.pkts[0], 20);
    const std::uint32_t c_seq = rd32(vpn_sink.pkts[0], 24) + 1U;
    bridge.on_tun_rx_from_vpn(make_tcp_v4(0x01010101u, 853, 0x0AFF0002u, lp, 9000, c_seq, 0x12U, 1240, {}));
    EXPECT_TRUE(lst.conn);
    bool wb = false, eof = false;
    EXPECT_EQ(st->write(std::array<std::uint8_t, 4>{'P', 'I', 'N', 'G'}, wb), 4);
    EXPECT_GE(vpn_sink.pkts.size(), 2U);
    const std::array<std::uint8_t, 4> pong{'P', 'O', 'N', 'G'};
    bridge.on_tun_rx_from_vpn(make_tcp_v4(0x01010101u, 853, 0x0AFF0002u, lp, 9001, c_seq + 4U, 0x18U, 0, pong));
    EXPECT_TRUE(lst.rd);
    std::array<std::uint8_t, 16> rb{};
    EXPECT_EQ(st->read(rb, wb, eof), 4);
    EXPECT_EQ(std::memcmp(rb.data(), "PONG", 4), 0);
    st->close();
}

TEST(TunBridgeTest, DirectTcpUdpNatAndFlowCapEviction) {
    int tcp_srv = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    int udp_srv = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    ASSERT_GE(tcp_srv, 0); ASSERT_GE(udp_srv, 0);
    sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(::bind(tcp_srv, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)), 0);
    ASSERT_EQ(::listen(tcp_srv, 8), 0);
    socklen_t sl = sizeof(sa); ::getsockname(tcp_srv, reinterpret_cast<sockaddr*>(&sa), &sl);
    const std::uint16_t tp = ntohs(sa.sin_port);
    sa.sin_port = 0; ASSERT_EQ(::bind(udp_srv, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)), 0);
    ::getsockname(udp_srv, reinterpret_cast<sockaddr*>(&sa), &sl);
    const std::uint16_t up = ntohs(sa.sin_port);

    ports::NetstackConfig cfg{}; cfg.max_flows = 4; cfg.max_per_client_flows = 2; cfg.net_handle = 99ULL;
    TestDecider dec; dec.dir = ports::Direction::Direct;
    TestSink tun_sink, vpn_sink; TestProtect prot; net::MssClamper mss; TestAsyncRes res;
    netstack::TunBridge bridge(cfg, dec, tun_sink, vpn_sink, prot, mss, res);

    bridge.on_tun_packet(make_udp_v4(0x0AFF0002u, 53000, 0x7F000001u, up, std::array<std::uint8_t, 4>{'H', 'I', '!', '!'}));
    char ub[16]{}; sockaddr_in peer{}; socklen_t pl = sizeof(peer);
    const ssize_t un = ::recvfrom(udp_srv, ub, sizeof(ub), 0, reinterpret_cast<sockaddr*>(&peer), &pl);
    ASSERT_EQ(un, 4); (void)::sendto(udp_srv, "YO", 2, 0, reinterpret_cast<sockaddr*>(&peer), pl);
    bridge.poll_timers();
    ASSERT_GE(tun_sink.pkts.size(), 1U);
    EXPECT_EQ(tun_sink.pkts.back().size(), 30U);

    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 54001, 0x7F000001u, tp, 2000, 0, 0x02U, 1240, {}));
    std::vector<netstack::PollFdEntry> fds; bridge.collect_poll_fds(fds); EXPECT_GE(fds.size(), 2U);
    int cli = -1;
    for (int i = 0; i < 20 && cli < 0; ++i) {
        bridge.poll_timers();
        cli = ::accept4(tcp_srv, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cli < 0) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ASSERT_GE(cli, 0);
    ASSERT_GE(tun_sink.pkts.size(), 2U);
    const std::uint32_t sseq = rd32(tun_sink.pkts.back(), 24) + 1U;
    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 54001, 0x7F000001u, tp, 2001, sseq, 0x10U, 0, {}));
    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 54001, 0x7F000001u, tp, 2001, sseq, 0x18U, 0, std::array<std::uint8_t, 3>{'A', 'B', 'C'}));
    char tb[16]{}; ssize_t tn = -1;
    for (int i = 0; i < 20 && tn <= 0; ++i) { bridge.poll_timers(); tn = ::recv(cli, tb, sizeof(tb), 0); std::this_thread::sleep_for(std::chrono::milliseconds(5)); }
    EXPECT_EQ(tn, 3); (void)::send(cli, "OK", 2, MSG_NOSIGNAL);
    for (int i = 0; i < 10; ++i) { bridge.poll_timers(); std::this_thread::sleep_for(std::chrono::milliseconds(5)); }
    EXPECT_GT(prot.calls, 0);

    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 54002, 0x7F000001u, tp, 3000, 0, 0x02U, 1240, {}));
    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 54003, 0x7F000001u, tp, 4000, 0, 0x02U, 1240, {}));
    EXPECT_GE(bridge.stats().direct_evictions, 1U);

    ::close(cli); ::close(tcp_srv); ::close(udp_srv);
}

TEST(TunBridgeTest, RejectsFirstAndSubsequentIpv4Fragments) {
    ports::NetstackConfig cfg{};
    TestDecider dec; TestSink tun_sink, vpn_sink; TestProtect prot; net::MssClamper mss; TestAsyncRes res;
    netstack::TunBridge bridge(cfg, dec, tun_sink, vpn_sink, prot, mss, res);
    ASSERT_TRUE(bridge.ok());

    const std::array<std::uint8_t, 12> q{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
    auto first_frag = make_udp_v4(0x0AFF0002u, 51010, 0x0AFF0001u, 53, q);
    wr16(first_frag, 6, 0x2000U); // MF=1, offset=0
    wr16(first_frag, 10, 0U);
    wr16(first_frag, 10, ip4_cksum({first_frag.data(), 20U}));
    bridge.on_tun_packet(first_frag);
    EXPECT_EQ(bridge.stats().dropped_malformed, 1U);
    EXPECT_EQ(res.calls, 0);

    auto next_frag = make_udp_v4(0x0AFF0002u, 51010, 0x0AFF0001u, 53, q);
    wr16(next_frag, 6, 0x0001U); // MF=0, offset=1
    wr16(next_frag, 10, 0U);
    wr16(next_frag, 10, ip4_cksum({next_frag.data(), 20U}));
    bridge.on_tun_packet(next_frag);
    EXPECT_EQ(bridge.stats().dropped_malformed, 2U);
    EXPECT_EQ(res.calls, 0);

    auto df_pkt = make_udp_v4(0x0AFF0002u, 51010, 0x0AFF0001u, 53, q);
    wr16(df_pkt, 6, 0x4000U); // DF=1, MF=0, offset=0
    wr16(df_pkt, 10, 0U);
    wr16(df_pkt, 10, ip4_cksum({df_pkt.data(), 20U}));
    bridge.on_tun_packet(df_pkt);
    EXPECT_EQ(bridge.stats().dropped_malformed, 2U);
    EXPECT_EQ(res.calls, 1);
}

TEST(TunBridgeTest, DirectTcpHalfCloseDisablesWantReadAndAsyncTcpDnsSurvivesClientFin) {
    int tcp_srv = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    ASSERT_GE(tcp_srv, 0);
    sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(::bind(tcp_srv, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)), 0);
    ASSERT_EQ(::listen(tcp_srv, 4), 0);
    socklen_t sl = sizeof(sa); ::getsockname(tcp_srv, reinterpret_cast<sockaddr*>(&sa), &sl);
    const std::uint16_t tp = ntohs(sa.sin_port);

    struct DeferredRes final : ports::IAsyncResolver {
        WireCb pending; std::vector<std::uint8_t> last_q;
        bool resolve_wire_async(std::span<const std::uint8_t> q, WireCb cb) noexcept override {
            last_q.assign(q.begin(), q.end()); pending = std::move(cb); return true;
        }
    } dres;
    ports::NetstackConfig cfg{};
    TestDecider dec; dec.dir = ports::Direction::Direct;
    TestSink tun_sink, vpn_sink; TestProtect prot; net::MssClamper mss;
    netstack::TunBridge bridge(cfg, dec, tun_sink, vpn_sink, prot, mss, dres);

    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 55001, 0x7F000001u, tp, 1000, 0, 0x02U, 1240, {}));
    int cli = -1;
    for (int i = 0; i < 20 && cli < 0; ++i) {
        bridge.poll_timers();
        cli = ::accept4(tcp_srv, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cli < 0) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ASSERT_GE(cli, 0);
    ::shutdown(cli, SHUT_WR);
    for (int i = 0; i < 5; ++i) { bridge.poll_timers(); std::this_thread::sleep_for(std::chrono::milliseconds(2)); }
    std::vector<netstack::PollFdEntry> fds; bridge.collect_poll_fds(fds);
    for (const auto& e : fds) EXPECT_FALSE(e.want_read) << "EOF socket still polling POLLIN";
    ::close(cli); ::close(tcp_srv);

    tun_sink.pkts.clear();
    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 55002, 0x0AFF0001u, 53, 5000, 0, 0x02U, 1240, {}));
    ASSERT_FALSE(tun_sink.pkts.empty());
    const std::uint32_t sseq = rd32(tun_sink.pkts.back(), 24) + 1U;
    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 55002, 0x0AFF0001u, 53, 5001, sseq, 0x10U, 0, {}));
    const std::array<std::uint8_t, 14> framed{0, 12, 0xCA, 0xFE, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 55002, 0x0AFF0001u, 53, 5001, sseq, 0x18U, 0, framed));
    bridge.on_tun_packet(make_tcp_v4(0x0AFF0002u, 55002, 0x0AFF0001u, 53, 5015, sseq, 0x11U, 0, {}));
    ASSERT_TRUE(static_cast<bool>(dres.pending));
    std::vector<std::uint8_t> rep = dres.last_q; rep[2] = 0x81U; rep[3] = 0x80U;
    dres.pending(std::move(rep));
    bool got_rep = false;
    for (const auto& p : tun_sink.pkts) if (p.size() >= 54 && p[42] == 0xCA && p[43] == 0xFE) got_rep = true;
    EXPECT_TRUE(got_rep);
}

TEST(TunBridgeTest, ResolvesAndCachesFlowUidForPerAppSplitDecision) {
    struct UidAwareDecider final : ports::IDecider {
        ports::Decision decide(const ports::FlowKey& flow) const noexcept override {
            if (flow.uid == 10401) {
                return {ports::Direction::Block, "app_split_block"};
            }
            return {ports::Direction::Vpn, "default_mode_vpn"};
        }
    } dec;

    ports::NetstackConfig cfg{};
    TestSink tun_sink, vpn_sink;
    TestProtect prot;
    net::MssClamper mss;
    TestAsyncRes res;
    netstack::TunBridge bridge(cfg, dec, tun_sink, vpn_sink, prot, mss, res);
    ASSERT_TRUE(bridge.ok());

    int lookups = 0;
    bridge.set_uid_resolver([&](std::uint8_t proto, std::uint32_t, std::uint16_t sport,
                                std::uint32_t, std::uint16_t) -> std::int32_t {
        ++lookups;
        if (proto == 17U && sport == 52001U) {
            return 10401;
        }
        return 10402;
    });

    const std::array<std::uint8_t, 4> payload{1, 2, 3, 4};
    const auto app_pkt = make_udp_v4(0x0AFF0002u, 52001U, 0xC6336401u, 443U, payload);
    bridge.on_tun_packet(app_pkt);
    bridge.on_tun_packet(app_pkt);  // Must hit 5-tuple UID cache.
    EXPECT_EQ(lookups, 1);
    EXPECT_EQ(bridge.stats().blocked_packets, 2U);
    EXPECT_EQ(bridge.stats().vpn_tx_packets, 0U);

    const auto other_pkt = make_udp_v4(0x0AFF0002u, 52002U, 0xC6336401u, 443U, payload);
    bridge.on_tun_packet(other_pkt);
    EXPECT_EQ(lookups, 2);
    EXPECT_EQ(bridge.stats().vpn_tx_packets, 1U);
}
}  // namespace
