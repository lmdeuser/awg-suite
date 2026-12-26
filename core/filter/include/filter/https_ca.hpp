#pragma once
#include <cstddef>
#include <cstdint>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace awgcore::filter {

struct DeviceCaStatus {
    bool ok{false};
    bool exists{false};
    std::string fingerprint_sha256;
    std::string cert_pem;
    std::string cert_path;
    std::string error;
};

struct LeafCertMaterial {
    bool ok{false};
    std::string sni;
    std::string cert_pem;
    std::string key_pem;
    std::string error;
    ~LeafCertMaterial();
    LeafCertMaterial() = default;
    LeafCertMaterial(const LeafCertMaterial&) = default;
    LeafCertMaterial& operator=(const LeafCertMaterial&) = default;
    LeafCertMaterial(LeafCertMaterial&&) noexcept = default;
    LeafCertMaterial& operator=(LeafCertMaterial&&) noexcept = default;
};

class DeviceCaManager {
public:
    static constexpr std::size_t kMaxLeafCacheEntries = 64U;

    DeviceCaManager() = default;
    ~DeviceCaManager();
    DeviceCaManager(const DeviceCaManager&) = delete;
    DeviceCaManager& operator=(const DeviceCaManager&) = delete;

    DeviceCaStatus ensure_or_load(std::string_view ca_dir);
    DeviceCaStatus status(std::string_view ca_dir) const;
    bool reset(std::string_view ca_dir);
    LeafCertMaterial mint_leaf(std::string_view sni);
    std::size_t cached_leaf_count() const noexcept;

    static bool is_valid_sni_host(std::string_view sni) noexcept;

private:
    struct CachedLeaf {
        std::string cert_pem;
        std::string key_pem;
    };

    void clear_secrets_locked() noexcept;

    mutable std::mutex mu_;
    std::string ca_dir_;
    std::string ca_cert_pem_;
    std::string ca_key_pem_;
    std::string ca_fingerprint_;
    std::list<std::string> lru_order_;
    std::unordered_map<std::string, std::pair<CachedLeaf, std::list<std::string>::iterator>> leaf_cache_;
};

}  // namespace awgcore::filter
