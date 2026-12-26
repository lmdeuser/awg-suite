#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include "filter/https_ca.hpp"
#include "filter/https_policy.hpp"

namespace awgcore::filter {

struct UrlRule {
    bool is_exception{false};
    std::string domain;       // empty = substring/prefix match
    std::string path_prefix;  // matched against request target path
};

struct CosmeticRule {
    bool is_exception{false};
    std::vector<std::string> include_domains;
    std::vector<std::string> exclude_domains;
    std::string selector;
};

class CosmeticUrlFilter {
public:
    static constexpr std::size_t kMaxRules = 16384U;
    static constexpr std::size_t kMaxStyleBytes = 16384U;

    std::size_t load_rules(std::string_view abp_text);
    bool is_url_blocked(std::string_view host, std::string_view path) const;
    std::string cosmetic_css_for(std::string_view host) const;
    std::string inject_cosmetic_css(std::string_view html, std::string_view host) const;

    static bool is_safe_css_selector(std::string_view sel) noexcept;

private:
    std::vector<UrlRule> url_rules_;
    std::vector<CosmeticRule> cosmetic_rules_;
};

struct HttpsMitmSelfTestResult {
    bool ok{false};
    bool ca_generated_0600{false};
    bool blocked_url_403{false};
    bool cosmetic_injected{false};
    bool banking_spliced_bypass{false};
    bool bad_upstream_rejected{false};
    std::string error;
};

std::string peek_tls_client_hello_sni(int client_fd, int timeout_ms = 3000);

bool handle_https_mitm_connection(
    int client_fd,
    std::string_view package_name,
    std::string_view upstream_host,
    std::uint16_t upstream_port,
    DeviceCaManager& ca_mgr,
    HttpsFilterPolicy& policy,
    const CosmeticUrlFilter& filter,
    std::string_view upstream_ca_pem = "");

HttpsMitmSelfTestResult run_https_mitm_self_test(std::string_view ca_dir);
std::string https_mitm_self_test_to_json(const HttpsMitmSelfTestResult& r);

}  // namespace awgcore::filter
