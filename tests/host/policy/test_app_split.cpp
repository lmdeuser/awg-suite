#include <gtest/gtest.h>
#include <array>
#include "policy/app_split.hpp"

namespace {
using namespace awgcore::policy;
using awgcore::ports::Direction;

TEST(PolicyAppSplitTest, ParsesAppSplitConfAndRejectsInvalid) {
    const auto r = parse_app_split(
        "# Android L4 app-split rules\n"
        "direct ru.ozon.app.android\n"
        "vpn com.google.android.youtube\n"
        "direct ru.ozon.app.android\n");
    ASSERT_TRUE(r.ok) << r.error;
    ASSERT_EQ(r.rules.size(), 2U);
    EXPECT_EQ(r.rules[0].direction, Direction::Direct);
    EXPECT_EQ(r.rules[0].target, "ru.ozon.app.android");
    EXPECT_EQ(r.rules[1].direction, Direction::Vpn);
    EXPECT_EQ(r.rules[1].target, "com.google.android.youtube");

    EXPECT_FALSE(parse_app_split("direct *\n").ok);
    EXPECT_FALSE(parse_app_split("direct ../etc/passwd\n").ok);
    EXPECT_FALSE(parse_app_split("direct /\n").ok);
    EXPECT_FALSE(parse_app_split("allow com.example.app\n").ok);
    EXPECT_TRUE(is_valid_android_package("ru.ozon.app.android"));
    EXPECT_FALSE(is_valid_android_package("notapackage"));
}

TEST(PolicyAppSplitTest, ParsesProfileAppsMergesAndResolvesUids) {
    const std::array<std::string_view, 3> raw = {
        "ru.sberbankmobile",
        "vpn com.android.chrome",
        "invalid space target",
    };
    const auto prof = parse_profile_split_apps(raw, "vpn");
    ASSERT_EQ(prof.size(), 2U);
    EXPECT_EQ(prof[0].direction, Direction::Direct);
    EXPECT_EQ(prof[0].target, "ru.sberbankmobile");
    EXPECT_EQ(prof[1].direction, Direction::Vpn);

    const auto file = parse_app_split("vpn ru.sberbankmobile\ndirect ru.missing.app\n");
    ASSERT_TRUE(file.ok);
    const auto merged = merge_app_split_rules(file.rules, prof);
    ASSERT_EQ(merged.size(), 3U);
    EXPECT_EQ(merged[0].target, "ru.sberbankmobile");
    EXPECT_EQ(merged[0].direction, Direction::Direct);

    const auto resolved = resolve_app_rules_to_uids(merged, [](std::string_view pkg) -> std::optional<std::int32_t> {
        if (pkg == "ru.sberbankmobile") return 10201;
        if (pkg == "com.android.chrome") return 10202;
        return std::nullopt;
    });
    ASSERT_EQ(resolved.rules.size(), 2U);
    EXPECT_EQ(resolved.rules[0].uid, 10201);
    EXPECT_EQ(resolved.rules[0].direction, Direction::Direct);
    EXPECT_EQ(resolved.warnings.size(), 1U);
}
}  // namespace
