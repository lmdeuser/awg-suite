#include <gtest/gtest.h>
#include <sys/stat.h>
#include <filesystem>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>
#include "filter/https_ca.hpp"
#include "filter/https_policy.hpp"

namespace {
using namespace awgcore::filter;

std::string make_temp_dir(const char* tag) {
    std::string tmpl = std::string("/var/tmp/awg-test-") + tag + "-XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char* p = ::mkdtemp(buf.data());
    return p ? std::string(p) : std::string();
}

TEST(HttpsCaTest, GeneratesUniquePerDeviceCaWith0600PermsMintsRamLeafAndResets) {
    const std::string dir1 = make_temp_dir("ca1");
    const std::string dir2 = make_temp_dir("ca2");
    ASSERT_FALSE(dir1.empty());
    ASSERT_FALSE(dir2.empty());

    DeviceCaManager mgr1, mgr2;
    const auto st1 = mgr1.ensure_or_load(dir1);
    ASSERT_TRUE(st1.ok) << st1.error;
    EXPECT_TRUE(st1.exists);
    EXPECT_EQ(st1.fingerprint_sha256.size(), 64U);
    EXPECT_NE(st1.cert_pem.find("BEGIN CERTIFICATE"), std::string::npos);

    struct stat st_key{}, st_crt{};
    ASSERT_EQ(::lstat((dir1 + "/ca.key").c_str(), &st_key), 0);
    ASSERT_EQ(::lstat((dir1 + "/ca.crt").c_str(), &st_crt), 0);
    EXPECT_EQ(st_key.st_mode & 0777, 0600);
    EXPECT_EQ(st_crt.st_mode & 0777, 0600);

    // Reloading returns identical fingerprint; second device dir gets unique CA.
    const auto st1_reload = mgr1.ensure_or_load(dir1);
    ASSERT_TRUE(st1_reload.ok);
    EXPECT_EQ(st1_reload.fingerprint_sha256, st1.fingerprint_sha256);

    const auto st2 = mgr2.ensure_or_load(dir2);
    ASSERT_TRUE(st2.ok);
    EXPECT_NE(st2.fingerprint_sha256, st1.fingerprint_sha256);

    // On-the-fly leaf cert stays strictly in RAM and rejects bad SNIs.
    const auto leaf = mgr1.mint_leaf("ads.example.com");
    ASSERT_TRUE(leaf.ok) << leaf.error;
    EXPECT_NE(leaf.cert_pem.find("BEGIN CERTIFICATE"), std::string::npos);
    EXPECT_NE(leaf.key_pem.find("BEGIN PRIVATE KEY"), std::string::npos);
    EXPECT_EQ(mgr1.cached_leaf_count(), 1U);
    EXPECT_FALSE(std::filesystem::exists(dir1 + "/ads.example.com.key"));

    EXPECT_FALSE(mgr1.mint_leaf("*.example.com").ok);
    EXPECT_FALSE(mgr1.mint_leaf("127.0.0.1").ok);
    EXPECT_FALSE(mgr1.mint_leaf("bad\nhost.com").ok);

    // Reset wipes key/cert on disk and clears RAM cache.
    ASSERT_TRUE(mgr1.reset(dir1));
    EXPECT_FALSE(std::filesystem::exists(dir1 + "/ca.key"));
    EXPECT_FALSE(std::filesystem::exists(dir1 + "/ca.crt"));
    EXPECT_EQ(mgr1.cached_leaf_count(), 0U);

    std::filesystem::remove_all(dir1);
    std::filesystem::remove_all(dir2);
}

TEST(HttpsPolicyTest, DefaultsOffEnforcesPerAppOptInAndBankingPinnedBypass) {
    HttpsFilterPolicy pol;
    EXPECT_FALSE(pol.enabled());
    EXPECT_FALSE(pol.should_intercept("org.mozilla.firefox", "news.example.com").intercept);

    pol.set_enabled(true);
    // Not opted in -> never intercept.
    EXPECT_FALSE(pol.should_intercept("org.mozilla.firefox", "news.example.com").intercept);

    // Opt-in browser + regular domain -> intercept.
    pol.set_opt_in_packages({"org.mozilla.firefox", "ru.sberbankmobile"});
    const auto ok_browser = pol.should_intercept("org.mozilla.firefox", "news.example.com");
    EXPECT_TRUE(ok_browser.intercept) << ok_browser.reason;

    // Banking app NEVER intercepted even if mistakenly added to opt-in list!
    const auto bank_app = pol.should_intercept("ru.sberbankmobile", "news.example.com");
    EXPECT_FALSE(bank_app.intercept);
    EXPECT_EQ(bank_app.reason, "banking_or_pinned_app_bypass");

    // Banking domain NEVER intercepted even inside opted-in browser!
    const auto bank_dom = pol.should_intercept("org.mozilla.firefox", "online.sberbank.ru");
    EXPECT_FALSE(bank_dom.intercept);
    EXPECT_EQ(bank_dom.reason, "banking_or_pinned_domain_bypass");

    // Dynamic pin circuit breaker automatically bypasses pinned host and expires after TTL.
    pol.record_tls_pin_failure("pinned.example.org", 1000LL);
    const auto pinned = pol.should_intercept("org.mozilla.firefox", "pinned.example.org", 2000LL);
    EXPECT_FALSE(pinned.intercept);
    EXPECT_EQ(pinned.reason, "dynamic_pin_circuit_breaker");
    const auto expired = pol.should_intercept("org.mozilla.firefox", "pinned.example.org", 1000LL + HttpsFilterPolicy::kDynamicPinTtlMs + 1LL);
    EXPECT_TRUE(expired.intercept);

    // Parity with Kotlin bypass classifier: com.google.* and tinkoff/paypal/vending tokens.
    pol.set_opt_in_packages({"com.google.wallet", "com.idamob.tinkoff.mobile", "com.paypal.checkout"});
    EXPECT_FALSE(pol.should_intercept("com.google.wallet", "news.example.com").intercept);
    EXPECT_FALSE(pol.should_intercept("com.idamob.tinkoff.mobile", "news.example.com").intercept);
    EXPECT_FALSE(pol.should_intercept("com.paypal.checkout", "news.example.com").intercept);
}

TEST(HttpsCaTest, ConcurrentEnsureSerializesAndStatusValidatesDirAndKey) {
    const std::string dir1 = make_temp_dir("ca-conc");
    const std::string dir2 = make_temp_dir("ca-empty");
    ASSERT_FALSE(dir1.empty());
    ASSERT_FALSE(dir2.empty());

    std::vector<std::string> fps(4);
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i) {
        threads.emplace_back([&, i]() {
            DeviceCaManager mgr;
            const auto st = mgr.ensure_or_load(dir1);
            if (st.ok) fps[static_cast<std::size_t>(i)] = st.fingerprint_sha256;
        });
    }
    for (auto& t : threads) t.join();
    ASSERT_EQ(fps[0].size(), 64U);
    for (int i = 1; i < 4; ++i) EXPECT_EQ(fps[static_cast<std::size_t>(i)], fps[0]);

    DeviceCaManager mgr;
    ASSERT_TRUE(mgr.ensure_or_load(dir1).ok);
    EXPECT_FALSE(mgr.status(dir2).exists);
    std::filesystem::remove(dir1 + "/ca.key");
    DeviceCaManager fresh;
    EXPECT_FALSE(fresh.status(dir1).exists);

    std::filesystem::remove_all(dir1);
    std::filesystem::remove_all(dir2);
}

}  // namespace
