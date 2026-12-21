#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <gtest/gtest.h>
#include "fakes.hpp"
#include "resolver/event_loop.hpp"
#include "resolver/root_key.hpp"
#include "resolver/unbound_ctx.hpp"

namespace {
namespace fs = std::filesystem;
using namespace awgcore::resolver;

struct TempDir {
    fs::path dir{fs::path("/var/tmp") / ("awg-suite-rootkey-" + std::to_string(::getpid()))};
    TempDir() { fs::create_directories(dir); }
    ~TempDir() { std::error_code ec; fs::remove_all(dir, ec); }
};
std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream ss; ss << in.rdbuf(); return ss.str();
}

TEST(RootKeyManagerTest, InitializesAtomically0600PreservesRfc5011AndRefusesSymlinks) {
    TempDir td;
    const std::string asset = slurp(AWG_ROOT_KEY_ASSET_PATH);
    ASSERT_NE(asset.find(". IN DS 20326 "), std::string::npos);
    ASSERT_NE(asset.find(". IN DS 38696 "), std::string::npos);
    const fs::path rk = td.dir / "root.key", link = td.dir / "link.key", emp = td.dir / "empty.key";
    std::string err;
    EXPECT_FALSE(RootKeyManager::ensure_initialized("bad", rk.string(), &err));
    EXPECT_FALSE(RootKeyManager::ensure_initialized(asset, "-bad.key", &err));
    ASSERT_TRUE(RootKeyManager::ensure_initialized(asset, rk.string(), &err)) << err;
    struct stat st{}; ASSERT_EQ(::lstat(rk.c_str(), &st), 0); EXPECT_EQ(st.st_mode & 0777U, 0600U);
    EXPECT_EQ(slurp(rk), asset);

    const std::string rfc5011_state = "; autotrust\n.\tIN\tDNSKEY\t257 3 8 AwEAAaz/\t;[VALID]\n";
    { std::ofstream(rk, std::ios::binary) << rfc5011_state; }
    ASSERT_TRUE(RootKeyManager::ensure_initialized(asset, rk.string(), &err));
    EXPECT_EQ(slurp(rk), rfc5011_state);

    { std::ofstream(emp, std::ios::binary); }
    ASSERT_TRUE(RootKeyManager::ensure_initialized(asset, emp.string(), &err));
    EXPECT_EQ(slurp(emp), asset);

    ASSERT_EQ(::symlink(rk.c_str(), link.c_str()), 0);
    EXPECT_FALSE(RootKeyManager::ensure_initialized(asset, link.string(), &err));

    EventLoop loop; ASSERT_TRUE(loop.ok());
    UnboundEventContext ctx_enf(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
    ASSERT_TRUE(apply_dnssec_to_context(ctx_enf, DnssecState::Enforcing, rk.string()));
    UnboundEventContext ctx_deg(loop, CacheProfile::Secondary256k512k, true, ProtectMode::TunnelLoopback);
    ASSERT_TRUE(apply_dnssec_to_context(ctx_deg, DnssecState::Degraded, rk.string()));
}

TEST(DnssecDegradeMonitorTest, DegradesOnlyOnClockSkewPlusTimeBogusAndRecovers) {
    awgcore::fakes::FakeClock clk;
    const std::int64_t ref = clk.real;
    const ResolveResult time_bogus{2, {}, 1, "signature expired", false};
    const ResolveResult raw_servfail{2, {}, 0, "", false};
    const ResolveResult crypto_bogus{2, {}, 1, "signature crypto failed", false};
    const ResolveResult good_res{0, {}, 2, "", false};
    EXPECT_TRUE(DnssecDegradeMonitor::is_time_skew_bogus(time_bogus));
    EXPECT_FALSE(DnssecDegradeMonitor::is_time_skew_bogus(raw_servfail));
    EXPECT_FALSE(DnssecDegradeMonitor::is_time_skew_bogus(crypto_bogus));

    DnssecDegradeMonitor mon(true);
    EXPECT_EQ(mon.state(), DnssecState::Enforcing);
    EXPECT_EQ(module_config(DnssecState::Enforcing), "validator iterator");
    EXPECT_EQ(module_config(DnssecState::Degraded), "iterator");
    EXPECT_EQ(status_label(DnssecState::Enforcing), "enforcing");
    EXPECT_EQ(status_label(DnssecState::Degraded), "degraded");
    EXPECT_EQ(status_label(DnssecState::Disabled), "disabled");

    for (int i = 0; i < 6; ++i) { clk.mono += 500; EXPECT_EQ(mon.observe(time_bogus, clk, ref), DnssecState::Enforcing); }
    clk.mono += 12000;
    clk.real = ref - 301000LL;
    for (int i = 0; i < 6; ++i) { clk.mono += 1000; EXPECT_EQ(mon.observe(raw_servfail, clk, ref), DnssecState::Enforcing); }
    clk.mono += 12000;
    for (int i = 0; i < 4; ++i) { clk.mono += 200; EXPECT_EQ(mon.observe(time_bogus, clk, ref), DnssecState::Enforcing); }
    clk.mono += 12000;
    for (int i = 0; i < 5; ++i) { clk.mono += 200; EXPECT_EQ(mon.observe(good_res, clk, ref), DnssecState::Enforcing); }
    EXPECT_EQ(mon.observe(time_bogus, clk, ref), DnssecState::Enforcing);  // 1/6 < 20%
    clk.mono += 200;
    EXPECT_EQ(mon.observe(time_bogus, clk, ref), DnssecState::Degraded);   // 2/7 >= 20%

    clk.real = ref;
    clk.mono += 12000;
    EXPECT_EQ(mon.observe(good_res, clk, ref), DnssecState::Enforcing);

    clk.real = ref + 350000LL;
    for (int i = 0; i < 5; ++i) { clk.mono += 200; mon.observe(time_bogus, clk, ref); }
    EXPECT_EQ(mon.state(), DnssecState::Degraded);
    mon.on_network_changed();
    EXPECT_EQ(mon.state(), DnssecState::Enforcing);
}
}  // namespace
