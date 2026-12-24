#include <gtest/gtest.h>
#include "resolver/unbound_opts.hpp"

namespace {
using awgcore::resolver::CacheProfile;

TEST(VendorUnboundSmoke, VersionAndProtectHookLifecycle) {
    EXPECT_FALSE(awgcore::resolver::unbound_version().empty());
    const auto rep = awgcore::resolver::run_vendor_unbound_smoke(CacheProfile::Primary4m8m, true);
    EXPECT_FALSE(rep.version.empty());
    EXPECT_TRUE(rep.event_ctx_created);
    EXPECT_EQ(rep.protect_cb_before_finalize, 0);
    EXPECT_NE(rep.protect_cb_after_finalize, 0);
    EXPECT_EQ(rep.options_failed, 0);
    EXPECT_GE(rep.options_applied, 14);
}

TEST(VendorUnboundSmoke, AppliesAllCacheProfilesAndIpv6Toggle) {
    for (const auto profile : {
             CacheProfile::Primary4m8m,
             CacheProfile::PrimaryCompact2m4m,
             CacheProfile::Secondary256k512k,
         }) {
        for (const bool disable_v6 : {true, false}) {
            const auto opts = awgcore::resolver::baseline_options(profile, disable_v6);
            EXPECT_EQ(opts.size(), 14U);
            const auto rep = awgcore::resolver::run_vendor_unbound_smoke(profile, disable_v6);
            EXPECT_TRUE(rep.event_ctx_created);
            EXPECT_EQ(rep.options_failed, 0);
            EXPECT_EQ(rep.options_applied, 14);
        }
    }
}
}  // namespace
