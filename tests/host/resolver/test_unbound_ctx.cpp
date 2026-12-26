#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <unistd.h>
#include <gtest/gtest.h>
#include "awgcore/ports/i_protect_fd.hpp"
#include "resolver/event_loop.hpp"
#include "resolver/unbound_ctx.hpp"

namespace {
using namespace awgcore::resolver;
struct MockProtect final : awgcore::ports::IProtectFd {
    int calls{0}; bool allow{true};
    bool protect_and_bind(int fd, std::uint64_t nh) noexcept override { ++calls; return allow && fd >= 0 && nh != 0; }
};
TEST(UnboundCtxTest, SyncLocalZoneNxdomainAndEventLoopPostStop) {
    EventLoop loop; ASSERT_TRUE(loop.ok() && loop.on_loop_thread());
    bool posted = false; ASSERT_TRUE(loop.post([&]() { posted = true; loop.stop(); }));
    loop.run_until_stopped(); EXPECT_TRUE(posted);
    UnboundEventContext ctx(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
    ASSERT_TRUE(ctx.ok() && ctx.zone_add("use-application-dns.net.", "always_nxdomain"));
    bool called = false; ResolveResult got;
    EXPECT_TRUE(ctx.resolve_event("use-application-dns.net.", 1, 1, [&](ResolveResult res) { called = true; got = std::move(res); }));
    EXPECT_TRUE(called); ASSERT_GE(got.packet.size(), 12U); EXPECT_EQ(got.packet[3] & 0x0FU, 3U);
    EXPECT_TRUE(ctx.flush_negative() && ctx.flush_infra_all());
}
TEST(UnboundCtxTest, ProtectModesConfigFromTextAndMaxContextsGuard) {
    EventLoop loop; ASSERT_TRUE(loop.ok()); MockProtect prot;
    EXPECT_FALSE(UnboundEventContext(loop, CacheProfile::Primary4m8m, true, ProtectMode::DirectProtected, &prot, 0).ok());
    const auto state_dir = std::filesystem::temp_directory_path() / ("ubcfg-" + std::to_string(::getpid()));
    std::filesystem::create_directories(state_dir);
    UnboundEventContext c1(loop, CacheProfile::PrimaryCompact2m4m, true, ProtectMode::DirectProtected, &prot, 42ULL);
    ASSERT_TRUE(c1.ok() && c1.configure_from_text("forward-zone:\n    name: \".\"\n    forward-addr: 127.0.0.1@5399\n", state_dir.string()));
    EXPECT_TRUE(c1.resolve_event("example.com.", 1, 1, [](ResolveResult) {}));
    loop.run_nonblock(); EXPECT_GT(prot.calls, 0);
    const int before_tunnel = prot.calls;
    auto c2 = std::make_unique<UnboundEventContext>(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
    EXPECT_TRUE(c2->configure_from_text("forward-zone:\n    name: \".\"\n    forward-addr: 127.0.0.1@5399\n", state_dir.string()));
    EXPECT_TRUE(c2->resolve_event("example.com.", 1, 1, [](ResolveResult) {}));
    loop.run_nonblock(); EXPECT_EQ(prot.calls, before_tunnel);
    auto c3 = std::make_unique<UnboundEventContext>(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
    auto c4 = std::make_unique<UnboundEventContext>(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
    EXPECT_EQ(UnboundEventContext::active_contexts(), 4U);
    EXPECT_FALSE(UnboundEventContext(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback).ok());
    c4.reset();
    EXPECT_TRUE(UnboundEventContext(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback).ok());
    std::filesystem::remove_all(state_dir);
}
TEST(UnboundCtxTest, FlushRequiresFinalizedContextAndTracksCount) {
    EventLoop loop; ASSERT_TRUE(loop.ok() && loop.on_loop_thread());
    const auto state_dir = std::filesystem::temp_directory_path() / ("ubflush-" + std::to_string(::getpid()));
    std::filesystem::create_directories(state_dir);
    UnboundEventContext ctx(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
    ASSERT_TRUE(ctx.ok());
    EXPECT_EQ(ctx.flush_count(), 0U);
    EXPECT_FALSE(ctx.flush_negative());
    EXPECT_FALSE(ctx.flush_infra_all());
    EXPECT_EQ(ctx.flush_count(), 0U);
    ASSERT_TRUE(ctx.configure_from_text("forward-zone:\n    name: \".\"\n    forward-addr: 127.0.0.1@5399\n", state_dir.string()));
    ASSERT_TRUE(ctx.zone_add("use-application-dns.net.", "always_nxdomain"));
    EXPECT_EQ(ctx.flush_count(), 0U);
    EXPECT_TRUE(ctx.flush_negative());
    EXPECT_EQ(ctx.flush_count(), 1U);
    EXPECT_TRUE(ctx.flush_infra_all());
    EXPECT_EQ(ctx.flush_count(), 2U);
    bool called = false; ResolveResult got;
    EXPECT_TRUE(ctx.resolve_event("use-application-dns.net.", 1, 1, [&](ResolveResult res) { called = true; got = std::move(res); }));
    EXPECT_TRUE(called); ASSERT_GE(got.packet.size(), 12U); EXPECT_EQ(got.packet[3] & 0x0FU, 3U);
    std::filesystem::remove_all(state_dir);
}
TEST(UnboundCtxTest, ReentrantFlushInCallbackAndReadOnlyTaFile) {
    EventLoop loop; ASSERT_TRUE(loop.ok() && loop.on_loop_thread());
    const auto state_dir = std::filesystem::temp_directory_path() / ("ubta-" + std::to_string(::getpid()));
    std::filesystem::create_directories(state_dir);
    const auto rk = state_dir / "root.key";
    {
        FILE* f = ::fopen(rk.c_str(), "wb");
        ASSERT_NE(f, nullptr);
        constexpr char kDs[] = ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n";
        (void)::fwrite(kDs, 1, sizeof(kDs) - 1, f);
        ::fclose(f);
    }
    UnboundEventContext ctx(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
    ASSERT_TRUE(ctx.ok());
    EXPECT_TRUE(ctx.add_ta_file(rk.string()));
    ASSERT_TRUE(ctx.zone_add("use-application-dns.net.", "always_nxdomain"));
    bool flushed = false;
    EXPECT_TRUE(ctx.resolve_event("use-application-dns.net.", 1, 1, [&](ResolveResult) {
        flushed = ctx.flush_negative();
    }));
    EXPECT_TRUE(flushed);
    EXPECT_EQ(ctx.flush_count(), 1U);
    std::filesystem::remove_all(state_dir);
}
TEST(UnboundCtxTest, ReconfigureFromTextAppliesNewLocalZoneInPlace) {
    EventLoop loop; ASSERT_TRUE(loop.ok() && loop.on_loop_thread());
    const auto state_dir = std::filesystem::path("/var/tmp") / ("ubrcfg-" + std::to_string(::getpid()));
    std::filesystem::create_directories(state_dir);
    UnboundEventContext ctx(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
    ASSERT_TRUE(ctx.ok());
    ASSERT_TRUE(ctx.configure_from_text("server:\n    local-zone: \"lan.\" always_nxdomain\n", state_dir.string()));
    bool called = false; ResolveResult got;
    EXPECT_TRUE(ctx.resolve_event("probe.lan.", 1, 1, [&](ResolveResult res) { called = true; got = std::move(res); }));
    EXPECT_TRUE(called); ASSERT_GE(got.packet.size(), 12U); EXPECT_EQ(got.packet[3] & 0x0FU, 3U);

    ASSERT_TRUE(ctx.reconfigure_from_text("server:\n    local-zone: \"sealed.test.\" always_nxdomain\n", state_dir.string()));
    called = false; got = {};
    EXPECT_TRUE(ctx.resolve_event("x.sealed.test.", 1, 1, [&](ResolveResult res) { called = true; got = std::move(res); }));
    EXPECT_TRUE(called); ASSERT_GE(got.packet.size(), 12U); EXPECT_EQ(got.packet[3] & 0x0FU, 3U);
    std::filesystem::remove_all(state_dir);
}
}  // namespace
