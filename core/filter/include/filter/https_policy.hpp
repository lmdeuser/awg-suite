#pragma once
#include <cstddef>
#include <cstdint>
#include <list>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace awgcore::filter {

struct HttpsMitmDecision {
    bool intercept{false};
    std::string reason;
};

class HttpsFilterPolicy {
public:
    static constexpr std::size_t kMaxDynamicPinBypass = 512U;
    static constexpr std::int64_t kDynamicPinTtlMs = 600000LL;

    void set_enabled(bool enabled) noexcept;
    bool enabled() const noexcept;
    void set_opt_in_packages(std::vector<std::string> packages);
    void set_custom_bypass_domains(std::vector<std::string> domains);
    void record_tls_pin_failure(std::string_view sni, std::int64_t now_mono_ms = -1);
    void clear_dynamic_pin_bypasses() noexcept;

    HttpsMitmDecision should_intercept(std::string_view package_name, std::string_view sni, std::int64_t now_mono_ms = -1) const;

    static bool is_builtin_bypass_package(std::string_view pkg) noexcept;
    static bool is_builtin_bypass_domain(std::string_view sni) noexcept;

private:
    struct PinEntry {
        std::int64_t expires_ms{0};
        std::list<std::string>::iterator lru_it;
    };

    mutable std::mutex mu_;
    bool enabled_{false};
    std::unordered_set<std::string> opt_in_packages_;
    std::vector<std::string> custom_bypass_domains_;
    mutable std::list<std::string> dynamic_pin_lru_;
    mutable std::unordered_map<std::string, PinEntry> dynamic_pin_bypass_;
};

}  // namespace awgcore::filter
