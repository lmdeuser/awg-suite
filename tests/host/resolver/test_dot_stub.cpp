#include <arpa/inet.h>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <openssl/ssl.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>
#include <gtest/gtest.h>
#include "dot_stub/dot_stub.hpp"
#include "resolver/event_loop.hpp"

namespace {
using namespace awgcore::test_support;
struct TempDir {
    std::filesystem::path dir{std::filesystem::path("/var/tmp") / ("awg-suite-dotstub-" + std::to_string(::getpid()))};
    TempDir() { std::filesystem::create_directories(dir); }
    ~TempDir() { std::error_code ec; std::filesystem::remove_all(dir, ec); }
};
std::vector<std::uint8_t> build_frame(std::uint16_t txid, std::uint16_t qt) {
    std::vector<std::uint8_t> q{0, 0, std::uint8_t(txid >> 8), std::uint8_t(txid), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'o', 'r', 'g', 0, std::uint8_t(qt >> 8), std::uint8_t(qt), 0, 1};
    q[1] = static_cast<std::uint8_t>(q.size() - 2); return q;
}
bool dot_roundtrip(std::uint16_t port, const std::string& ca, const char* host, int batch, int& ok_cnt) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method()); if (!ctx) return false;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    bool ok = SSL_CTX_load_verify_locations(ctx, ca.c_str(), nullptr) == 1;
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_port = htons(port); sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ok = ok && fd >= 0 && ::connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0;
    SSL* ssl = ok ? SSL_new(ctx) : nullptr;
    if (ssl) {
        SSL_set_fd(ssl, fd); SSL_set_tlsext_host_name(ssl, host); SSL_set1_host(ssl, host); ok = SSL_connect(ssl) == 1;
        std::vector<std::uint8_t> req;
        for (int i = 0; i < batch; ++i) { auto fr = build_frame(std::uint16_t(0x1000 + i), (i % 5 == 0) ? 28 : 1); req.insert(req.end(), fr.begin(), fr.end()); }
        ok = ok && SSL_write(ssl, req.data(), int(req.size())) == int(req.size());
        for (int i = 0; ok && i < batch; ++i) {
            std::uint8_t lh[2]{}; if (SSL_read(ssl, lh, 2) != 2) { ok = false; break; }
            const std::size_t rl = (std::size_t{lh[0]} << 8) | lh[1]; std::vector<std::uint8_t> rep(rl);
            if (rl < 12 || SSL_read(ssl, rep.data(), int(rl)) != int(rl)) { ok = false; break; }
            const std::uint16_t qt = (i % 5 == 0) ? 28 : 1;
            if (rep[0] == std::uint8_t((0x1000 + i) >> 8) && (rep[3] & 0x0FU) == 0U &&
                ((qt == 1 && rep[7] == 1 && rep.back() == 42) || (qt == 28 && rep[7] == 0))) ++ok_cnt;
        }
        SSL_shutdown(ssl); SSL_free(ssl);
    }
    if (fd >= 0) ::close(fd); SSL_CTX_free(ctx); return ok;
}
TEST(DotStubServerTest, ServesPipelinedConcurrentAndEnforcesSanAndTeardown) {
    TempDir td; awgcore::resolver::EventLoop loop; ASSERT_TRUE(loop.ok());
    int dangling = ::socket(AF_INET, SOCK_STREAM, 0); ASSERT_GE(dangling, 0);
    {
        DotStubServer srv(loop, {StubCertMode::GoodSan, td.dir.string(), {}});
        ASSERT_TRUE(srv.ok() && srv.port() != 0);
        struct stat st{}; ASSERT_EQ(::lstat(srv.bundle_path().c_str(), &st), 0); EXPECT_EQ(st.st_mode & 0777U, 0600U);
        std::atomic<int> passed{0}, left{2};
        std::thread c1([&] { int c = 0; for (int i = 0; i < 6; ++i) EXPECT_TRUE(dot_roundtrip(srv.port(), srv.bundle_path(), "dot-stub.test", 10, c)); passed.fetch_add(c); left.fetch_sub(1); loop.post([] {}); });
        std::thread c2([&] { int c = 0; EXPECT_TRUE(dot_roundtrip(srv.port(), srv.bundle_path(), "dot-stub.test", 5, c)); EXPECT_FALSE(dot_roundtrip(srv.port(), srv.wrong_bundle_path(), "dot-stub.test", 1, c)); passed.fetch_add(c); left.fetch_sub(1); loop.post([] {}); });
        while (left.load() > 0) loop.run_once(); c1.join(); c2.join();
        EXPECT_EQ(passed.load(), 65); EXPECT_EQ(srv.queries_served(), 65U); EXPECT_GE(srv.tls_handshakes(), 7U);
        srv.set_cert_mode(StubCertMode::WrongSan); std::atomic<bool> done{false}; bool wrong_ok = true;
        std::thread c3([&] { int c = 0; wrong_ok = dot_roundtrip(srv.port(), srv.wrong_bundle_path(), "dot-stub.test", 1, c); done.store(true); loop.post([] {}); });
        while (!done.load()) loop.run_once(); c3.join(); EXPECT_FALSE(wrong_ok);
        sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_port = htons(srv.port()); sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ASSERT_EQ(::connect(dangling, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)), 0); loop.run_nonblock();
    }
    ::close(dangling);
}
}  // namespace
