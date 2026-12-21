#include "awg/iface.hpp"
#include "awg/uapi.hpp"
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <gtest/gtest.h>
#include "fakes.hpp"

namespace {

struct MockGoBridge {
    static inline MockGoBridge* active = nullptr;
    int (*protect_fn)(void*, int){nullptr};
    void* protect_ctx{nullptr};
    std::int32_t mtu{0};
    std::string last_uapi;
    std::vector<std::uint8_t> written_pkt;
    std::vector<std::uint8_t> reply_pkt{0x45, 0x00, 0x00, 0x14};
    bool is_up{false};
    bool closed{false};
    int rebinds{0};

    static std::int64_t create(std::int32_t mtu, void* pf, void* ctx) {
        active->mtu = mtu;
        active->protect_fn = reinterpret_cast<int (*)(void*, int)>(pf);
        active->protect_ctx = ctx;
        return 42;
    }
    static std::int32_t set_uapi(std::int64_t h, char* u) {
        if (h != 42 || !u) return -1;
        active->last_uapi = u;
        return 0;
    }
    static char* get_uapi(std::int64_t h) {
        if (h != 42) return nullptr;
        const std::string s = "tx_bytes=120\nrx_bytes=240\nlast_handshake_time_sec=1700000010\n";
        char* p = new char[s.size() + 1];
        std::memcpy(p, s.c_str(), s.size() + 1);
        return p;
    }
    static void free_str(char* p) { delete[] p; }
    static std::int32_t up(std::int64_t h) {
        if (h != 42) return -1;
        if (active->protect_fn(active->protect_ctx, 17) == 0) return -2;
        active->is_up = true;
        return 0;
    }
    static std::int32_t down(std::int64_t h) {
        if (h != 42) return -1;
        active->is_up = false;
        return 0;
    }
    static std::int32_t rebind(std::int64_t h) {
        if (h != 42) return -1;
        active->rebinds++;
        return active->protect_fn(active->protect_ctx, 19) != 0 ? 0 : -1;
    }
    static std::int32_t write_pkt(std::int64_t h, void* b, std::int32_t len) {
        if (h != 42 || !b || len <= 0) return -1;
        const auto* p = static_cast<const std::uint8_t*>(b);
        active->written_pkt.assign(p, p + len);
        return 0;
    }
    static std::int32_t read_pkt(std::int64_t h, void* b, std::int32_t cap, std::int32_t) {
        if (h != 42 || !b || cap < static_cast<std::int32_t>(active->reply_pkt.size())) return -1;
        std::memcpy(b, active->reply_pkt.data(), active->reply_pkt.size());
        return static_cast<std::int32_t>(active->reply_pkt.size());
    }
    static std::int32_t stats(std::int64_t h, std::uint64_t* tx, std::uint64_t* rx, std::int64_t* hs) {
        if (h != 42) return -1;
        *tx = 120;
        *rx = 240;
        *hs = 1700000010;
        return 0;
    }
    static void close(std::int64_t h) {
        if (h == 42) active->closed = true;
    }
};

TEST(AwgUapiTest, SerializesAwg31CascadeAndOmitsForbiddenKeys) {
    awgcore::awg::AwgDeviceUapi dev;
    dev.private_key_hex = std::string(64, 'a');
    dev.listen_port = 0;
    dev.jc = 4;
    dev.jmin = 12;
    dev.jmax = 64;
    dev.s1 = 16;
    dev.s2 = 20;
    dev.s3 = 24;
    dev.s4 = 28;
    dev.h1 = {1000, 2000};
    dev.h2 = {3000, 3000};
    dev.h3 = {4000, 5000};
    dev.h4 = {6000, 7000};
    dev.header_protection_key_hex = std::string(64, 'b');
    dev.random_trailers = true;
    dev.disable_cookies = true;

    awgcore::awg::AwgPeerUapi peer;
    peer.public_key_hex = std::string(64, 'c');
    peer.endpoint = "198.51.100.10:51820";
    peer.cascade_endpoint = "203.0.113.5";
    peer.cascade_port = 443;
    peer.persistent_keepalive = 25;
    peer.advanced_security = true;
    peer.allowed_ips = {"0.0.0.0/0"};
    dev.peers.push_back(peer);

    const std::string uapi = awgcore::awg::serialize_uapi(dev);
    EXPECT_NE(uapi.find("endpoint=203.0.113.5:443\n"), std::string::npos);
    EXPECT_NE(uapi.find("persistent_keepalive_interval=25\n"), std::string::npos);
    EXPECT_EQ(uapi.find("persistent_keepalive="), std::string::npos);
    EXPECT_EQ(uapi.find("advanced_security"), std::string::npos);
    EXPECT_EQ(uapi.find("fwmark"), std::string::npos);
    EXPECT_NE(uapi.find("h1=1000-2000\n"), std::string::npos);
    EXPECT_NE(uapi.find("h2=3000\n"), std::string::npos);
    EXPECT_NE(uapi.find("random_trailers=true\n"), std::string::npos);
    EXPECT_NE(uapi.find("disable_cookies=true\n"), std::string::npos);

    const std::string ka = awgcore::awg::build_keepalive_update_uapi(peer.public_key_hex, 0);
    EXPECT_NE(ka.find("persistent_keepalive_interval=0\n"), std::string::npos);
}

TEST(AwgIfaceTest, LifecycleThroughInjectedBridgeApi) {
    MockGoBridge mock;
    MockGoBridge::active = &mock;
    awgcore::fakes::FakeProtectFd pf;
    awgcore::awg::AwgBridgeApi api{
        &MockGoBridge::create, &MockGoBridge::set_uapi, &MockGoBridge::get_uapi,
        &MockGoBridge::up, &MockGoBridge::down, &MockGoBridge::rebind,
        &MockGoBridge::write_pkt, &MockGoBridge::read_pkt, &MockGoBridge::stats,
        &MockGoBridge::close, &MockGoBridge::free_str,
    };
    {
        awgcore::awg::GoAwgIface iface(api, pf, 77ULL, 1280);
        EXPECT_EQ(iface.mtu(), 1280);
        EXPECT_TRUE(iface.set_uapi("listen_port=0\n"));
        EXPECT_TRUE(iface.up());
        EXPECT_TRUE(mock.is_up);
        ASSERT_EQ(pf.calls.size(), 1U);
        EXPECT_EQ(pf.calls[0].first, 17);
        EXPECT_EQ(pf.calls[0].second, 77ULL);

        EXPECT_TRUE(iface.rebind(88ULL));
        ASSERT_EQ(pf.calls.size(), 2U);
        EXPECT_EQ(pf.calls[1].first, 19);
        EXPECT_EQ(pf.calls[1].second, 88ULL);

        const std::array<std::uint8_t, 4> tx_pkt{0x45, 0, 0, 20};
        EXPECT_TRUE(iface.write_packet(tx_pkt));
        EXPECT_EQ(mock.written_pkt.size(), 4U);

        std::array<std::uint8_t, 64> rx_buf{};
        EXPECT_EQ(iface.read_packet(rx_buf, 10), 4U);

        std::string uapi_out;
        EXPECT_TRUE(iface.get_uapi(uapi_out));
        awgcore::ports::IfaceStats st{};
        EXPECT_TRUE(awgcore::awg::parse_uapi_stats(uapi_out, st));
        EXPECT_EQ(st.tx_bytes, 120U);
        EXPECT_EQ(st.rx_bytes, 240U);
        EXPECT_EQ(st.last_handshake_epoch_s, 1700000010);

        awgcore::ports::IfaceStats st2{};
        EXPECT_TRUE(iface.stats(st2));
        EXPECT_EQ(st2.tx_bytes, 120U);
        EXPECT_TRUE(iface.down());
        EXPECT_FALSE(mock.is_up);
    }
    EXPECT_TRUE(mock.closed);
}

}  // namespace
