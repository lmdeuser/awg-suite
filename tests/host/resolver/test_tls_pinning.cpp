#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>
#include <event2/event.h>
#include <gtest/gtest.h>
#include "dot_stub/dot_stub.hpp"
#include "resolver/event_loop.hpp"
#include "resolver/tls_pinning.hpp"
#include "resolver/unbound_ctx.hpp"

namespace {
namespace fs = std::filesystem;
using namespace awgcore::resolver;
using namespace awgcore::test_support;

struct TempDir {
    fs::path dir{fs::path("/var/tmp") / ("awg-suite-tlspin-" + std::to_string(::getpid()))};
    TempDir() { fs::create_directories(dir); }
    ~TempDir() { std::error_code ec; fs::remove_all(dir, ec); }
};
bool run_until(EventLoop& loop, const std::function<bool()>& pred, int ms = 5000) {
    if (pred()) return true;
    bool to = false;
    event* tm = event_new(static_cast<event_base*>(loop.native_handle()), -1, 0,
                          [](evutil_socket_t, short, void* a) { *static_cast<bool*>(a) = true; }, &to);
    timeval tv{ms / 1000, (ms % 1000) * 1000};
    event_add(tm, &tv);
    while (!pred() && !to) loop.run_once();
    event_del(tm);
    event_free(tm);
    return pred();
}
bool packet_has_v4(const std::vector<std::uint8_t>& pkt, std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) {
    if (pkt.size() < 16 || (pkt[3] & 0x0FU) != 0U) return false;
    for (std::size_t i = 12; i + 4 <= pkt.size(); ++i)
        if (pkt[i] == a && pkt[i + 1] == b && pkt[i + 2] == c && pkt[i + 3] == d) return true;
    return false;
}

TEST(TlsPinningUnit, ValidatesBundlesSymlinksAndSystemFallback) {
    TempDir td; EventLoop loop; ASSERT_TRUE(loop.ok());
    DotStubServer stub(loop, {StubCertMode::GoodSan, td.dir.string(), {}});
    ASSERT_TRUE(stub.ok());

    const auto pinned = resolve_tls_pinning({stub.bundle_path(), {}, true});
    ASSERT_TRUE(pinned.ok);
    EXPECT_EQ(pinned.mode, PinningMode::PinnedBundle);
    EXPECT_EQ(pinned.mode_label, "pinned");
    EXPECT_EQ(pinned.resolved_cert_bundle_path, stub.bundle_path());
    EXPECT_FALSE(pinned.use_tls_system_cert);
    EXPECT_GE(pinned.cert_count, 1);
    const std::string srv_opts = render_tls_pinning_server_options(pinned);
    EXPECT_NE(srv_opts.find("tls-upstream: yes"), std::string::npos);
    EXPECT_NE(srv_opts.find("tls-cert-bundle: \"" + stub.bundle_path() + "\""), std::string::npos);

    const fs::path empty_f = td.dir / "empty.pem", bad_f = td.dir / "bad.pem", link_f = td.dir / "link.pem";
    { std::ofstream(empty_f, std::ios::binary); }
    { std::ofstream(bad_f, std::ios::binary) << "not a pem certificate\n"; }
    ASSERT_EQ(::symlink(stub.bundle_path().c_str(), link_f.c_str()), 0);
    EXPECT_FALSE(resolve_tls_pinning({(td.dir / "missing.pem").string(), {}, true}).ok);
    EXPECT_FALSE(resolve_tls_pinning({empty_f.string(), {}, true}).ok);
    EXPECT_FALSE(resolve_tls_pinning({bad_f.string(), {}, true}).ok);
    EXPECT_FALSE(resolve_tls_pinning({link_f.string(), {}, true}).ok);
    EXPECT_FALSE(resolve_tls_pinning({td.dir.string(), {}, true}).ok);
    EXPECT_FALSE(resolve_tls_pinning({stub.bundle_path() + "\n", {}, true}).ok);
    EXPECT_FALSE(resolve_tls_pinning({"-bad.pem", {}, true}).ok);
    EXPECT_FALSE(resolve_tls_pinning({{}, {}, false}).ok);

    const auto host_sys = resolve_tls_pinning({{}, {}, true});
    ASSERT_TRUE(host_sys.ok);
    EXPECT_EQ(host_sys.mode, PinningMode::SystemCa);
    EXPECT_EQ(host_sys.mode_label, "system");
    EXPECT_TRUE(host_sys.use_tls_system_cert);
    EXPECT_NE(render_tls_pinning_server_options(host_sys).find("tls-system-cert: yes"), std::string::npos);

    const auto android_sys = resolve_tls_pinning({{}, stub.bundle_path(), true});
    ASSERT_TRUE(android_sys.ok);
    EXPECT_EQ(android_sys.mode, PinningMode::SystemCa);
    EXPECT_EQ(android_sys.mode_label, "system");
    EXPECT_FALSE(android_sys.use_tls_system_cert);
    EXPECT_EQ(android_sys.resolved_cert_bundle_path, stub.bundle_path());
    EXPECT_FALSE(resolve_tls_pinning({{}, bad_f.string(), true}).ok);
}

TEST(TlsPinningUnbound, EnforcesPinnedSanAndRejectsWrongSanOrWrongBundle) {
    TempDir td; EventLoop loop; ASSERT_TRUE(loop.ok());
    DotStubServer stub(loop, {StubCertMode::GoodSan, td.dir.string(), {}});
    ASSERT_TRUE(stub.ok());
    auto make_cfg = [&](const TlsPinningResult& pin) {
        return "server:\n    do-not-query-localhost: no\n" + render_tls_pinning_server_options(pin) +
               "forward-zone:\n    name: \".\"\n    forward-addr: 127.0.0.1@" + std::to_string(stub.port()) + "#dot-stub.test\n";
    };

    const auto good_pin = resolve_tls_pinning({stub.bundle_path(), {}, true});
    ASSERT_TRUE(good_pin.ok);
    {
        UnboundEventContext ctx(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
        ASSERT_TRUE(ctx.ok() && ctx.configure_from_text(make_cfg(good_pin), td.dir.string()));
        int done = 0, ok_cnt = 0;
        for (int b = 0; b < 200; b += 20) {
            for (int i = 0; i < 20; ++i) {
                const std::string qn = "q" + std::to_string(b + i) + ".example.com";
                ASSERT_TRUE(ctx.resolve_event(qn, 1, 1, [&](ResolveResult r) {
                    ++done;
                    if (r.rcode == 0 && packet_has_v4(r.packet, 198, 51, 100, 42)) ++ok_cnt;
                }));
            }
            ASSERT_TRUE(run_until(loop, [&] { return done == b + 20; }, 10000));
        }
        EXPECT_EQ(ok_cnt, 200);
        EXPECT_EQ(stub.queries_served(), 200U);
    }

    const auto wrong_pin = resolve_tls_pinning({stub.wrong_bundle_path(), {}, true});
    ASSERT_TRUE(wrong_pin.ok);
    {
        UnboundEventContext ctx(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
        ASSERT_TRUE(ctx.ok() && ctx.configure_from_text(make_cfg(wrong_pin), td.dir.string()));
        bool done = false; ResolveResult res;
        ASSERT_TRUE(ctx.resolve_event("badbundle.example.com", 1, 1, [&](ResolveResult r) { res = std::move(r); done = true; }));
        ASSERT_TRUE(run_until(loop, [&] { return done; }));
        EXPECT_FALSE(res.rcode == 0 && packet_has_v4(res.packet, 198, 51, 100, 42));
    }

    stub.set_cert_mode(StubCertMode::WrongSan);
    for (const auto* pin : {&wrong_pin, &good_pin}) {
        UnboundEventContext ctx(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
        ASSERT_TRUE(ctx.ok() && ctx.configure_from_text(make_cfg(*pin), td.dir.string()));
        bool done = false; ResolveResult res;
        ASSERT_TRUE(ctx.resolve_event("wrongsan.example.com", 1, 1, [&](ResolveResult r) { res = std::move(r); done = true; }));
        ASSERT_TRUE(run_until(loop, [&] { return done; }));
        EXPECT_FALSE(res.rcode == 0 && packet_has_v4(res.packet, 198, 51, 100, 42));
    }
}
}  // namespace
