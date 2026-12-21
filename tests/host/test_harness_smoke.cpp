#include <gtest/gtest.h>
#include <rapidcheck/gtest.h>

#include <algorithm>
#include <cstdint>
#include <vector>

namespace {

int clamp_mtu(int value) {
    if (value < 576) {
        return 576;
    }
    if (value > 1500) {
        return 1500;
    }
    return value;
}

TEST(HarnessSmoke, BasicSanity) {
    EXPECT_EQ(clamp_mtu(1280), 1280);
    EXPECT_EQ(clamp_mtu(128), 576);
    EXPECT_EQ(clamp_mtu(9000), 1500);
}

RC_GTEST_PROP(HarnessSmoke, ReverseInvolution, (const std::vector<std::uint8_t>& xs)) {
    std::vector<std::uint8_t> copy = xs;
    std::reverse(copy.begin(), copy.end());
    std::reverse(copy.begin(), copy.end());
    RC_ASSERT(copy == xs);
}

RC_GTEST_PROP(HarnessSmoke, ClampMtuInRange, (int raw)) {
    const int clamped = clamp_mtu(raw);
    RC_ASSERT(clamped >= 576);
    RC_ASSERT(clamped <= 1500);
}

}  // namespace
