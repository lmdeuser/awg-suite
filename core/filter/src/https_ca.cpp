#include "filter/https_ca.hpp"
#include "https_ca_priv.hpp"
#include <sys/stat.h>
#include <cctype>

#ifdef AWG_FILTER_HAS_OPENSSL
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

namespace awgcore::filter {

using namespace detail;

LeafCertMaterial::~LeafCertMaterial() { cleanse_str(key_pem); }

DeviceCaManager::~DeviceCaManager() {
    std::lock_guard<std::mutex> lk(mu_);
    clear_secrets_locked();
}

void DeviceCaManager::clear_secrets_locked() noexcept {
    cleanse_str(ca_key_pem_);
    ca_dir_.clear();
    ca_cert_pem_.clear();
    ca_fingerprint_.clear();
    for (auto& [_, entry] : leaf_cache_) cleanse_str(entry.first.key_pem);
    leaf_cache_.clear();
    lru_order_.clear();
}

bool DeviceCaManager::is_valid_sni_host(std::string_view sni) noexcept {
    if (sni.empty() || sni.size() > 253U || sni.front() == '.' || sni.back() == '.') return false;
    bool has_dot = false;
    std::size_t pos = 0;
    std::string_view last_lbl;
    while (pos < sni.size()) {
        const std::size_t dot = sni.find('.', pos);
        const std::string_view lbl = (dot == std::string_view::npos) ? sni.substr(pos) : sni.substr(pos, dot - pos);
        if (lbl.empty() || lbl.size() > 63U || lbl.front() == '-' || lbl.back() == '-') return false;
        for (unsigned char c : lbl) {
            if (!std::isalnum(c) && c != '-') return false;
        }
        last_lbl = lbl;
        if (dot == std::string_view::npos) break;
        has_dot = true;
        pos = dot + 1U;
    }
    if (!has_dot) return false;
    bool all_digits = true;
    for (unsigned char c : last_lbl) if (!std::isdigit(c)) all_digits = false;
    return !all_digits;
}

DeviceCaStatus DeviceCaManager::ensure_or_load(std::string_view ca_dir_sv) {
#ifndef AWG_FILTER_HAS_OPENSSL
    (void)ca_dir_sv;
    return {false, false, "", "", "", "openssl_disabled"};
#else
    const std::string dir(ca_dir_sv);
    const std::string key_path = dir + "/ca.key";
    const std::string crt_path = dir + "/ca.crt";

    std::lock_guard<std::mutex> disk_lk(ca_disk_mutex());
    if (!ensure_private_dir(dir)) return {false, false, "", "", "", "invalid_ca_dir"};
    std::lock_guard<std::mutex> lk(mu_);
    std::string loaded_key, loaded_crt;
    struct SecretGuard {
        std::string* s{nullptr};
        ~SecretGuard() { if (s) cleanse_str(*s); }
    } loaded_key_guard{&loaded_key};
    if (read_file_bounded(key_path, loaded_key, true) && read_file_bounded(crt_path, loaded_crt, true)) {
        X509* cert = nullptr;
        EVP_PKEY* pkey = nullptr;
        if (load_x509_and_key(loaded_crt, loaded_key, cert, pkey)) {
            const std::string fp = cert_sha256_hex(cert);
            X509_free(cert);
            EVP_PKEY_free(pkey);
            if (!fp.empty()) {
                clear_secrets_locked();
                ca_dir_ = dir;
                ca_key_pem_ = std::move(loaded_key);
                loaded_key_guard.s = nullptr;
                ca_cert_pem_ = std::move(loaded_crt);
                ca_fingerprint_ = fp;
                return {true, true, fp, ca_cert_pem_, crt_path, ""};
            }
        }
    }
    cleanse_str(loaded_key);

    EVP_PKEY* pkey = EVP_EC_gen("P-256");
    X509* cert = X509_new();
    if (!pkey || !cert) { EVP_PKEY_free(pkey); X509_free(cert); return {false, false, "", "", "", "ca_alloc_failed"}; }
    bool ok = (X509_set_version(cert, 2) == 1) && set_random_serial(cert) &&
              (X509_gmtime_adj(X509_getm_notBefore(cert), -300) != nullptr) &&
              (X509_gmtime_adj(X509_getm_notAfter(cert), 10L * 365L * 86400L) != nullptr) &&
              (X509_set_pubkey(cert, pkey) == 1);
    X509_NAME* name = X509_get_subject_name(cert);
    ok = ok && (X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("AWG Suite"), -1, -1, 0) == 1) &&
         (X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("AWG Suite Local Device CA"), -1, -1, 0) == 1) &&
         (X509_set_issuer_name(cert, name) == 1) &&
         add_x509_ext(cert, cert, NID_basic_constraints, "critical,CA:TRUE,pathlen:0") &&
         add_x509_ext(cert, cert, NID_key_usage, "critical,keyCertSign,cRLSign") &&
         add_x509_ext(cert, cert, NID_subject_key_identifier, "hash") &&
         (X509_sign(cert, pkey, EVP_sha256()) > 0);
    std::string key_pem, cert_pem, fp;
    if (ok) {
        ok = pem_encode_key_and_cert(pkey, cert, key_pem, cert_pem);
        fp = cert_sha256_hex(cert);
    }
    EVP_PKEY_free(pkey);
    X509_free(cert);
    if (!ok || fp.empty() || !write_file_atomic_0600(key_path, key_pem) || !write_file_atomic_0600(crt_path, cert_pem)) {
        cleanse_str(key_pem);
        wipe_and_unlink(key_path);
        wipe_and_unlink(crt_path);
        return {false, false, "", "", "", "ca_write_failed"};
    }
    clear_secrets_locked();
    ca_dir_ = dir;
    ca_key_pem_ = std::move(key_pem);
    ca_cert_pem_ = std::move(cert_pem);
    ca_fingerprint_ = fp;
    return {true, true, fp, ca_cert_pem_, crt_path, ""};
#endif
}

DeviceCaStatus DeviceCaManager::status(std::string_view ca_dir_sv) const {
    const std::string dir(ca_dir_sv);
    const std::string key_path = dir + "/ca.key";
    const std::string crt_path = dir + "/ca.crt";
#ifndef AWG_FILTER_HAS_OPENSSL
    return {false, false, "", "", crt_path, "openssl_disabled"};
#else
    std::lock_guard<std::mutex> disk_lk(ca_disk_mutex());
    std::lock_guard<std::mutex> lk(mu_);
    if (!ca_fingerprint_.empty() && ca_dir_ == dir) {
        return {true, true, ca_fingerprint_, ca_cert_pem_, crt_path, ""};
    }
    std::string key, crt;
    const bool has_key = read_file_bounded(key_path, key, false);
    cleanse_str(key);
    if (!has_key || !read_file_bounded(crt_path, crt, false)) {
        return {true, false, "", "", crt_path, ""};
    }
    BIO* bio = BIO_new_mem_buf(crt.data(), static_cast<int>(crt.size()));
    X509* x = bio ? PEM_read_bio_X509(bio, nullptr, nullptr, nullptr) : nullptr;
    BIO_free(bio);
    const std::string fp = cert_sha256_hex(x);
    X509_free(x);
    if (!fp.empty()) return {true, true, fp, crt, crt_path, ""};
    return {false, false, "", "", crt_path, "invalid_ca_cert"};
#endif
}

bool DeviceCaManager::reset(std::string_view ca_dir_sv) {
    const std::string dir(ca_dir_sv);
    if (dir.empty()) return false;
    std::lock_guard<std::mutex> disk_lk(ca_disk_mutex());
    std::lock_guard<std::mutex> lk(mu_);
    clear_secrets_locked();
    wipe_and_unlink(dir + "/ca.key");
    wipe_and_unlink(dir + "/ca.crt");
    wipe_tmp_files_in_dir(dir);
    return true;
}

LeafCertMaterial DeviceCaManager::mint_leaf(std::string_view sni_raw) {
    LeafCertMaterial res;
#ifndef AWG_FILTER_HAS_OPENSSL
    (void)sni_raw;
    res.error = "openssl_disabled";
    return res;
#else
    const std::string host = lower_ascii(sni_raw);
    if (!is_valid_sni_host(host)) { res.error = "invalid_sni"; return res; }
    std::lock_guard<std::mutex> lk(mu_);
    if (ca_key_pem_.empty() || ca_cert_pem_.empty()) { res.error = "ca_not_loaded"; return res; }
    if (const auto it = leaf_cache_.find(host); it != leaf_cache_.end()) {
        lru_order_.splice(lru_order_.begin(), lru_order_, it->second.second);
        res.ok = true;
        res.sni = host;
        res.cert_pem = it->second.first.cert_pem;
        res.key_pem = it->second.first.key_pem;
        return res;
    }
    X509* ca_cert = nullptr;
    EVP_PKEY* ca_key = nullptr;
    if (!load_x509_and_key(ca_cert_pem_, ca_key_pem_, ca_cert, ca_key)) { res.error = "ca_corrupt"; return res; }

    EVP_PKEY* leaf_key = EVP_EC_gen("P-256");
    X509* leaf_cert = X509_new();
    const std::string san = "DNS:" + host;
    bool ok = leaf_key && leaf_cert &&
              (X509_set_version(leaf_cert, 2) == 1) && set_random_serial(leaf_cert) &&
              (X509_gmtime_adj(X509_getm_notBefore(leaf_cert), -300) != nullptr) &&
              (X509_gmtime_adj(X509_getm_notAfter(leaf_cert), 30L * 86400L) != nullptr) &&
              (X509_set_pubkey(leaf_cert, leaf_key) == 1);
    X509_NAME* subj = leaf_cert ? X509_get_subject_name(leaf_cert) : nullptr;
    ok = ok && (X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(host.c_str()), -1, -1, 0) == 1) &&
         (X509_set_issuer_name(leaf_cert, X509_get_subject_name(ca_cert)) == 1) &&
         add_x509_ext(leaf_cert, ca_cert, NID_basic_constraints, "critical,CA:FALSE") &&
         add_x509_ext(leaf_cert, ca_cert, NID_key_usage, "critical,digitalSignature") &&
         add_x509_ext(leaf_cert, ca_cert, NID_ext_key_usage, "serverAuth") &&
         add_x509_ext(leaf_cert, ca_cert, NID_subject_alt_name, san.c_str()) &&
         (X509_sign(leaf_cert, ca_key, EVP_sha256()) > 0);
    std::string kpem, cpem;
    if (ok) ok = pem_encode_key_and_cert(leaf_key, leaf_cert, kpem, cpem);
    EVP_PKEY_free(leaf_key);
    X509_free(leaf_cert);
    EVP_PKEY_free(ca_key);
    X509_free(ca_cert);
    if (!ok) { cleanse_str(kpem); res.error = "leaf_mint_failed"; return res; }

    while (leaf_cache_.size() >= kMaxLeafCacheEntries && !lru_order_.empty()) {
        const std::string& victim = lru_order_.back();
        if (auto vit = leaf_cache_.find(victim); vit != leaf_cache_.end()) {
            cleanse_str(vit->second.first.key_pem);
            leaf_cache_.erase(vit);
        }
        lru_order_.pop_back();
    }
    lru_order_.push_front(host);
    leaf_cache_.emplace(host, std::make_pair(CachedLeaf{cpem, kpem}, lru_order_.begin()));
    res.ok = true;
    res.sni = host;
    res.cert_pem = std::move(cpem);
    res.key_pem = std::move(kpem);
    return res;
#endif
}

std::size_t DeviceCaManager::cached_leaf_count() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return leaf_cache_.size();
}

}  // namespace awgcore::filter
