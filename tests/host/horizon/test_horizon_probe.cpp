#include <gtest/gtest.h>
#include <csignal>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>
#include "dot_stub/dot_stub.hpp"
#include "fakes.hpp"
#include "horizon/probe.hpp"
#include "resolver/event_loop.hpp"

namespace {
using namespace awgcore::horizon;
using namespace awgcore::test_support;

struct TempDir {
    std::filesystem::path dir{
        std::filesystem::path("/var/tmp") / ("awg-suite-hprobe-" + std::to_string(::getpid()))};
    TempDir() { std::filesystem::create_directories(dir); }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

struct StubServerThread {
    std::mutex mu;
    std::condition_variable cv;
    bool ready{false};
    bool ok{false};
    std::uint16_t port{0};
    std::string bundle_path;
    std::string wrong_bundle_path;
    awgcore::resolver::EventLoop* loop_ptr{nullptr};
    DotStubServer* srv_ptr{nullptr};
    std::thread th;

    explicit StubServerThread(const std::string& temp_dir)
        : th([this, temp_dir] {
              awgcore::resolver::EventLoop loop;
              std::unique_ptr<DotStubServer> srv;
              if (loop.ok()) {
                  srv = std::make_unique<DotStubServer>(
                      loop, DotStubOptions{StubCertMode::GoodSan, temp_dir, {}});
              }
              {
                  std::lock_guard<std::mutex> lk(mu);
                  ok = loop.ok() && srv && srv->ok() && srv->port() != 0;
                  if (ok) {
                      port = srv->port();
                      bundle_path = srv->bundle_path();
                      wrong_bundle_path = srv->wrong_bundle_path();
                      loop_ptr = &loop;
                      srv_ptr = srv.get();
                  }
                  ready = true;
              }
              cv.notify_all();
              if (ok) {
                  loop.run_until_stopped();
              }
              {
                  std::lock_guard<std::mutex> lk(mu);
                  loop_ptr = nullptr;
                  srv_ptr = nullptr;
              }
          }) {
        std::unique_lock<std::mutex> lk(mu);
        cv.wait(lk, [&] { return ready; });
    }

    void set_mode(StubCertMode mode) {
        std::lock_guard<std::mutex> lk(mu);
        if (loop_ptr && srv_ptr) {
            auto* s = srv_ptr;
            loop_ptr->post([s, mode] { s->set_cert_mode(mode); });
        }
    }

    ~StubServerThread() {
        {
            std::lock_guard<std::mutex> lk(mu);
            if (loop_ptr) {
                loop_ptr->stop();
            }
        }
        if (th.joinable()) {
            th.join();
        }
    }
};

std::vector<std::uint8_t> pem_file_to_der(const std::string& path) {
    std::ifstream ifs(path);
    std::string line;
    std::string b64;
    bool in_cert = false;
    while (std::getline(ifs, line)) {
        if (line.find("BEGIN CERTIFICATE") != std::string::npos) {
            in_cert = true;
            continue;
        }
        if (line.find("END CERTIFICATE") != std::string::npos) {
            break;
        }
        if (in_cert) {
            for (char c : line) {
                if (c != '\r' && c != '\n' && c != ' ' && c != '\t') {
                    b64.push_back(c);
                }
            }
        }
    }
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<std::uint8_t> out;
    for (std::size_t i = 0; i + 3 < b64.size(); i += 4) {
        const int a = val(b64[i]);
        const int b = val(b64[i + 1]);
        const int c = (b64[i + 2] == '=') ? -1 : val(b64[i + 2]);
        const int d = (b64[i + 3] == '=') ? -1 : val(b64[i + 3]);
        if (a < 0 || b < 0) break;
        out.push_back(static_cast<std::uint8_t>((a << 2) | (b >> 4)));
        if (c >= 0) {
            out.push_back(static_cast<std::uint8_t>(((b & 0x0F) << 4) | (c >> 2)));
        }
        if (d >= 0) {
            out.push_back(static_cast<std::uint8_t>(((c & 0x03) << 6) | d));
        }
    }
    return out;
}

TEST(HorizonTlsProbeTest, ExtractsSpkiAndProbesLiveTlsCertNone) {
    (void)std::signal(SIGPIPE, SIG_IGN);
    TempDir td;
    StubServerThread stub(td.dir.string());
    ASSERT_TRUE(stub.ok);

    const auto good_der = pem_file_to_der(stub.bundle_path);
    ASSERT_FALSE(good_der.empty());
    const auto spki = extract_spki_der_from_cert(good_der);
    ASSERT_TRUE(spki.has_value());
    EXPECT_FALSE(spki->empty());

    const auto pins = compute_spki_sha256_pins(good_der);
    ASSERT_TRUE(pins.has_value());
    EXPECT_EQ(pins->first.size(), 64U);
    EXPECT_TRUE(pins->second.starts_with("sha256//"));
    EXPECT_EQ(normalize_spki_pin(pins->second), pins->first);

    // Self-signed cert + unrelated SNI still succeeds under CERT_NONE and returns exact SPKI pin.
    awgcore::fakes::FakeProtectFd protect;
    const auto probed = probe_tls_spki_pin(
        "127.0.0.1", stub.port, "unmatched-sni.home.arpa", protect, 999ULL, 3000);
    ASSERT_TRUE(probed.ok) << probed.error;
    EXPECT_EQ(probed.spki_sha256_hex, pins->first);
    ASSERT_EQ(protect.calls.size(), 1U);
    EXPECT_EQ(protect.calls[0].second, 999ULL);

    // Protect failure must fail closed without connecting.
    awgcore::fakes::FakeProtectFd deny_protect;
    deny_protect.allow = false;
    const auto denied = probe_tls_spki_pin(
        "127.0.0.1", stub.port, "", deny_protect, 999ULL, 3000);
    EXPECT_FALSE(denied.ok);
    EXPECT_EQ(deny_protect.calls.size(), 1U);

    // Invalid DER fails closed.
    const std::vector<std::uint8_t> junk = {0x30, 0x02, 0x01, 0x00};
    EXPECT_FALSE(extract_spki_der_from_cert(junk).has_value());
    EXPECT_FALSE(compute_spki_sha256_pins(junk).has_value());
}

TEST(HorizonTlsProbeTest, VerifiedTlsProbeEnforcesCaAndHostname) {
    (void)std::signal(SIGPIPE, SIG_IGN);
    TempDir td;
    StubServerThread stub(td.dir.string());
    ASSERT_TRUE(stub.ok);

    awgcore::fakes::FakeProtectFd protect;
    EXPECT_TRUE(probe_tls_verified(
        "127.0.0.1", stub.port, "dot-stub.test", stub.bundle_path, protect, 777ULL, 3000));
    EXPECT_FALSE(probe_tls_verified(
        "127.0.0.1", stub.port, "wrong.example", stub.bundle_path, protect, 777ULL, 3000));
    EXPECT_FALSE(probe_tls_verified(
        "127.0.0.1", stub.port, "dot-stub.test", stub.wrong_bundle_path, protect, 777ULL, 3000));
    EXPECT_FALSE(probe_tls_verified(
        "127.0.0.1", stub.port, "dot-stub.test", "", protect, 777ULL, 3000));
}

}  // namespace
