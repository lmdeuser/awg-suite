#include "filter/https_policy.hpp"
#include <time.h>
#include <array>
#include <cctype>

namespace awgcore::filter {
namespace {

std::int64_t monotonic_ms_now() noexcept {
    struct timespec ts{};
    if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return static_cast<std::int64_t>(ts.tv_sec) * 1000LL + static_cast<std::int64_t>(ts.tv_nsec / 1000000L);
}

std::string lower_trim(std::string_view sv) {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '.')) sv.remove_prefix(1);
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '.')) sv.remove_suffix(1);
    std::string out;
    out.reserve(sv.size());
    for (unsigned char c : sv) out.push_back(static_cast<char>(std::tolower(c)));
    return out;
}

bool suffix_match(std::string_view host, std::string_view suffix) noexcept {
    return !suffix.empty() && host.ends_with(suffix) &&
           (host.size() == suffix.size() || host[host.size() - suffix.size() - 1U] == '.');
}

constexpr std::array<std::string_view, 9> kBuiltinBypassExact = {
    "dev.awg.suite",
    "ru.sberbankmobile",
    "ru.raiffeisennews",
    "ru.rostel",
    "ru.gosuslugi",
    "org.thoughtcrime.securesms",
    "com.whatsapp",
    "org.telegram.messenger",
    "com.revolut.revolut",
};

constexpr std::array<std::string_view, 5> kBuiltinBypassTokens = {
    "bank",
    "fintech",
    "tinkoff",
    "paypal",
    "vending",
};

constexpr std::array<std::string_view, 24> kBuiltinBypassDomains = {
    "sberbank.ru",
    "sber.ru",
    "tbank.ru",
    "tinkoff.ru",
    "vtb.ru",
    "alfabank.ru",
    "raiffeisen.ru",
    "gazprombank.ru",
    "gosuslugi.ru",
    "nalog.gov.ru",
    "esia.gosuslugi.ru",
    "play.googleapis.com",
    "android.clients.google.com",
    "accounts.google.com",
    "apple.com",
    "icloud.com",
    "signal.org",
    "whatsapp.net",
    "telegram.org",
    "paypal.com",
    "stripe.com",
    "visa.com",
    "mastercard.com",
    "mirpayonline.ru",
};

}  // namespace

void HttpsFilterPolicy::set_enabled(bool enabled) noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    enabled_ = enabled;
}

bool HttpsFilterPolicy::enabled() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return enabled_;
}

void HttpsFilterPolicy::set_opt_in_packages(std::vector<std::string> packages) {
    std::lock_guard<std::mutex> lk(mu_);
    opt_in_packages_.clear();
    for (auto& p : packages) {
        const std::string norm = lower_trim(p);
        if (!norm.empty()) opt_in_packages_.insert(norm);
    }
}

void HttpsFilterPolicy::set_custom_bypass_domains(std::vector<std::string> domains) {
    std::lock_guard<std::mutex> lk(mu_);
    custom_bypass_domains_.clear();
    for (auto& d : domains) {
        const std::string norm = lower_trim(d);
        if (!norm.empty()) custom_bypass_domains_.push_back(norm);
    }
}

void HttpsFilterPolicy::record_tls_pin_failure(std::string_view sni, std::int64_t now_mono_ms) {
    const std::string host = lower_trim(sni);
    if (host.empty()) return;
    const std::int64_t now = (now_mono_ms >= 0) ? now_mono_ms : monotonic_ms_now();
    std::lock_guard<std::mutex> lk(mu_);
    if (auto it = dynamic_pin_bypass_.find(host); it != dynamic_pin_bypass_.end()) {
        it->second.expires_ms = now + kDynamicPinTtlMs;
        dynamic_pin_lru_.splice(dynamic_pin_lru_.begin(), dynamic_pin_lru_, it->second.lru_it);
        return;
    }
    while (dynamic_pin_bypass_.size() >= kMaxDynamicPinBypass && !dynamic_pin_lru_.empty()) {
        dynamic_pin_bypass_.erase(dynamic_pin_lru_.back());
        dynamic_pin_lru_.pop_back();
    }
    dynamic_pin_lru_.push_front(host);
    dynamic_pin_bypass_.emplace(host, PinEntry{now + kDynamicPinTtlMs, dynamic_pin_lru_.begin()});
}

void HttpsFilterPolicy::clear_dynamic_pin_bypasses() noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    dynamic_pin_lru_.clear();
    dynamic_pin_bypass_.clear();
}

bool HttpsFilterPolicy::is_builtin_bypass_package(std::string_view pkg) noexcept {
    const std::string norm = lower_trim(pkg);
    if (norm.empty()) return true;
    for (const auto p : kBuiltinBypassExact) {
        if (norm == p) return true;
    }
    if (norm.starts_with("com.google.")) return true;
    for (const auto tok : kBuiltinBypassTokens) {
        if (norm.find(tok) != std::string::npos) return true;
    }
    return false;
}

bool HttpsFilterPolicy::is_builtin_bypass_domain(std::string_view sni) noexcept {
    const std::string host = lower_trim(sni);
    if (host.empty()) return true;
    for (const auto d : kBuiltinBypassDomains) {
        if (suffix_match(host, d)) return true;
    }
    return false;
}

HttpsMitmDecision HttpsFilterPolicy::should_intercept(
    std::string_view package_name, std::string_view sni, std::int64_t now_mono_ms) const {
    const std::string pkg = lower_trim(package_name);
    const std::string host = lower_trim(sni);
    const std::int64_t now = (now_mono_ms >= 0) ? now_mono_ms : monotonic_ms_now();
    std::lock_guard<std::mutex> lk(mu_);
    if (!enabled_) return {false, "https_disabled"};
    if (pkg.empty() || opt_in_packages_.find(pkg) == opt_in_packages_.end()) {
        return {false, "app_not_opted_in"};
    }
    if (is_builtin_bypass_package(pkg)) {
        return {false, "banking_or_pinned_app_bypass"};
    }
    if (host.empty() || is_builtin_bypass_domain(host)) {
        return {false, "banking_or_pinned_domain_bypass"};
    }
    for (const auto& d : custom_bypass_domains_) {
        if (suffix_match(host, d)) return {false, "custom_bypass_domain"};
    }
    if (auto it = dynamic_pin_bypass_.find(host); it != dynamic_pin_bypass_.end()) {
        if (now < it->second.expires_ms) {
            dynamic_pin_lru_.splice(dynamic_pin_lru_.begin(), dynamic_pin_lru_, it->second.lru_it);
            return {false, "dynamic_pin_circuit_breaker"};
        }
        dynamic_pin_lru_.erase(it->second.lru_it);
        dynamic_pin_bypass_.erase(it);
    }
    return {true, "opted_in_intercept"};
}

}  // namespace awgcore::filter
