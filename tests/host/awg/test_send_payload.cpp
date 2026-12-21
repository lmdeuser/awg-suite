#include "awg/send_payload.hpp"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>
#include <gtest/gtest.h>
#include "fakes.hpp"

namespace {

TEST(SendPayloadTest, ExpandsHexAndRandomWithCaps) {
    awgcore::fakes::FakeRng rng;
    std::vector<std::uint8_t> out;
    std::string err;

    ASSERT_TRUE(awgcore::awg::expand_send_payload_tokens("<b 0xdeadbeef> <b 0X0102>", rng, out, err)) << err;
    EXPECT_EQ(out, (std::vector<std::uint8_t>{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02}));

    ASSERT_TRUE(awgcore::awg::expand_send_payload_tokens("<r 16>", rng, out, err)) << err;
    EXPECT_EQ(out.size(), 16U);

    EXPECT_FALSE(awgcore::awg::expand_send_payload_tokens("<r 1001>", rng, out, err));
    EXPECT_FALSE(awgcore::awg::expand_send_payload_tokens("<r 0>", rng, out, err));
    EXPECT_FALSE(awgcore::awg::expand_send_payload_tokens("<r>", rng, out, err));
    EXPECT_FALSE(awgcore::awg::expand_send_payload_tokens("<r xy>", rng, out, err));
    EXPECT_FALSE(awgcore::awg::expand_send_payload_tokens("<t>", rng, out, err));
    EXPECT_FALSE(awgcore::awg::expand_send_payload_tokens("<b 0xabc>", rng, out, err));
    EXPECT_FALSE(awgcore::awg::expand_send_payload_tokens("<b 1234>", rng, out, err));
    EXPECT_FALSE(awgcore::awg::expand_send_payload_tokens("<b 0xzzzz>", rng, out, err));
    EXPECT_FALSE(awgcore::awg::expand_send_payload_tokens("abc", rng, out, err));
    EXPECT_FALSE(awgcore::awg::expand_send_payload_tokens("<b 0x01", rng, out, err));
    EXPECT_FALSE(awgcore::awg::expand_send_payload_tokens("<b <0x01>>", rng, out, err));
    EXPECT_FALSE(awgcore::awg::expand_send_payload_tokens("<>", rng, out, err));
    EXPECT_FALSE(awgcore::awg::expand_send_payload_tokens("   ", rng, out, err));
    std::string over;
    for (int i = 0; i < 8; ++i) over += "<r 1000>";
    over += "<r 193>";
    EXPECT_FALSE(awgcore::awg::expand_send_payload_tokens(over, rng, out, err));
    ASSERT_TRUE(awgcore::awg::parse_expected_response_bytes("PONG", rng, out, err));
    EXPECT_EQ(out.size(), 4U);
    ASSERT_TRUE(awgcore::awg::parse_expected_response_bytes("", rng, out, err));
    EXPECT_TRUE(out.empty());
}

TEST(SendPayloadTest, ExecutesTcpKnockAndRejectsInvalidSteps) {
    const int srv = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ASSERT_GE(srv, 0);
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    ASSERT_EQ(::bind(srv, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)), 0);
    ASSERT_EQ(::listen(srv, 4), 0);
    socklen_t slen = sizeof(sin);
    ASSERT_EQ(::getsockname(srv, reinterpret_cast<sockaddr*>(&sin), &slen), 0);
    const std::uint16_t port = ntohs(sin.sin_port);

    std::thread srv_thr([srv]() {
        for (int i = 0; i < 2; ++i) {
            const int cli = ::accept(srv, nullptr, nullptr);
            if (cli >= 0) {
                char buf[64]{};
                (void)::recv(cli, buf, sizeof(buf), 0);
                if (i == 0) {
                    const char ack[] = "PONG";
                    (void)::send(cli, ack, 4, 0);
                } else {
                    const char bad[] = "NOPE";
                    (void)::send(cli, bad, 4, 0);
                }
                ::close(cli);
            }
        }
    });

    awgcore::fakes::FakeProtectFd pf;
    awgcore::fakes::FakeRng rng;
    awgcore::fakes::FakeClock clk;
    awgcore::awg::SendPayloadStep step{"TCP", "127.0.0.1", port, 1000, "<b 0x50494e47>", "PONG"};
    std::string err;
    EXPECT_TRUE(awgcore::awg::execute_send_payload_step(step, pf, rng, clk, 99ULL, err)) << err;
    EXPECT_FALSE(awgcore::awg::execute_send_payload_step(step, pf, rng, clk, 99ULL, err));
    srv_thr.join();
    ::close(srv);

    step.protocol = "icmp";
    EXPECT_FALSE(awgcore::awg::execute_send_payload_step(step, pf, rng, clk, 99ULL, err));
    step.protocol = "udp";
    step.port = 0;
    EXPECT_FALSE(awgcore::awg::execute_send_payload_step(step, pf, rng, clk, 99ULL, err));
    step.port = port;
    step.timeout_ms = 30001;
    EXPECT_FALSE(awgcore::awg::execute_send_payload_step(step, pf, rng, clk, 99ULL, err));
    step.timeout_ms = 500;
    step.resolved_ip = "not-an-ip";
    EXPECT_FALSE(awgcore::awg::execute_send_payload_step(step, pf, rng, clk, 99ULL, err));
}

TEST(SendPayloadTest, ExecutesUdpAndTcpKnockViaProtectFd) {
    const int srv = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    ASSERT_GE(srv, 0);
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    ASSERT_EQ(::bind(srv, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)), 0);
    socklen_t slen = sizeof(sin);
    ASSERT_EQ(::getsockname(srv, reinterpret_cast<sockaddr*>(&sin), &slen), 0);
    const std::uint16_t port = ntohs(sin.sin_port);

    std::thread responder([srv]() {
        char buf[64]{};
        sockaddr_in peer{};
        socklen_t plen = sizeof(peer);
        const ssize_t n = ::recvfrom(srv, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&peer), &plen);
        if (n > 0) {
            const char ack[] = {0x4f, 0x4b};
            ::sendto(srv, ack, sizeof(ack), 0, reinterpret_cast<const sockaddr*>(&peer), plen);
        }
    });

    awgcore::fakes::FakeProtectFd pf;
    awgcore::fakes::FakeRng rng;
    awgcore::fakes::FakeClock clk;
    awgcore::awg::SendPayloadStep step;
    step.protocol = "udp";
    step.resolved_ip = "127.0.0.1";
    step.port = port;
    step.timeout_ms = 1000;
    step.payload_expr = "<b 0xca01> <r 4>";
    step.expected_response_expr = "<b 0x4f4b>";

    std::string err;
    EXPECT_TRUE(awgcore::awg::execute_send_payload_step(step, pf, rng, clk, 55ULL, err)) << err;
    EXPECT_EQ(pf.calls.size(), 1U);
    EXPECT_EQ(pf.calls[0].second, 55ULL);
    responder.join();
    ::close(srv);

    pf.allow = false;
    EXPECT_FALSE(awgcore::awg::execute_send_payload_step(step, pf, rng, clk, 55ULL, err));
}

}  // namespace
