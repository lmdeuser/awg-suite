#include <arpa/inet.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <chrono>
#include <cstdint>
#include <string>
#include "net/latency_probe.hpp"

namespace {
struct NoopProtect final : awgcore::ports::IProtectFd {
    int count{0};
    bool protect_and_bind(int, std::uint64_t) noexcept override { ++count; return true; }
};
struct MonoClock final : awgcore::ports::IClock {
    std::int64_t monotonic_ms() const noexcept override {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now().time_since_epoch()).count();
    }
    std::int64_t boottime_ms() const noexcept override { return monotonic_ms(); }
};

TEST(LatencyProbeTest, ProbesListeningAndClosedLoopbackPortsInParallel) {
    int srv = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ASSERT_GE(srv, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0);
    socklen_t len = sizeof(addr);
    ASSERT_EQ(::getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &len), 0);
    ASSERT_EQ(::listen(srv, 4), 0);
    const std::uint16_t open_port = ntohs(addr.sin_port);

    int closed_fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ASSERT_GE(closed_fd, 0);
    sockaddr_in caddr{};
    caddr.sin_family = AF_INET;
    caddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(::bind(closed_fd, reinterpret_cast<sockaddr*>(&caddr), sizeof(caddr)), 0);
    len = sizeof(caddr);
    ASSERT_EQ(::getsockname(closed_fd, reinterpret_cast<sockaddr*>(&caddr), &len), 0);
    const std::uint16_t closed_port = ntohs(caddr.sin_port);
    ::close(closed_fd);

    const std::string req =
        "[{\"id\":\"OPEN\",\"host\":\"127.0.0.1\",\"port\":" + std::to_string(open_port) +
        ",\"in_tunnel\":false},{\"id\":\"RST\",\"host\":\"127.0.0.1\",\"port\":" + std::to_string(closed_port) +
        ",\"in_tunnel\":false}]";
    NoopProtect prot;
    MonoClock clk;
    const std::string out = awgcore::net::probe_latencies_json(req, prot, 0ULL, clk, 800);
    ::close(srv);

    EXPECT_NE(out.find("\"OPEN\":"), std::string::npos) << out;
    EXPECT_NE(out.find("\"RST\":"), std::string::npos) << out;
    EXPECT_GE(prot.count, 2);
}
}  // namespace
