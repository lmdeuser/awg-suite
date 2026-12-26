#pragma once
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>

#ifdef AWG_FILTER_HAS_OPENSSL
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#endif

namespace awgcore::filter {
class CosmeticUrlFilter;
}

namespace awgcore::filter::detail {

std::mutex& ca_disk_mutex() noexcept;
void cleanse_str(std::string& s) noexcept;
std::string lower_ascii(std::string_view sv);
bool read_file_bounded(const std::string& path, std::string& out, bool enforce_0600 = false, std::size_t max_bytes = 65536U);
bool write_file_atomic_0600(const std::string& path, std::string_view data);
void wipe_and_unlink(const std::string& path) noexcept;
void wipe_tmp_files_in_dir(const std::string& dir) noexcept;
bool ensure_private_dir(const std::string& dir) noexcept;

#ifdef AWG_FILTER_HAS_OPENSSL
std::string cert_sha256_hex(X509* cert);
bool set_random_serial(X509* cert);
bool add_x509_ext(X509* cert, X509* issuer, int nid, const char* val);
bool pem_encode_key_and_cert(EVP_PKEY* pkey, X509* cert, std::string& key_pem, std::string& cert_pem);
bool load_x509_and_key(std::string_view cert_pem, std::string_view key_pem, X509*& out_cert, EVP_PKEY*& out_key);
bool filter_http11_exchange(SSL* cli, SSL* up, std::string_view sni, const CosmeticUrlFilter& filter);

struct EphemeralCertPair {
    X509* cert{nullptr};
    EVP_PKEY* key{nullptr};
    std::string cert_pem;
    std::string fp;
    ~EphemeralCertPair() { X509_free(cert); EVP_PKEY_free(key); }
};

bool make_ephemeral_cert(std::string_view cn, X509* issuer, EVP_PKEY* issuer_key, bool is_ca, EphemeralCertPair& out);
int listen_loopback_tcp(std::uint16_t& out_port);
int accept_tcp_timeout(int lfd, int timeout_ms);
SSL_CTX* make_server_ssl_ctx(const EphemeralCertPair& cp);
bool run_client_https_req(std::uint16_t proxy_port, std::string_view sni, std::string_view path,
                          std::string_view trust_ca_pem, std::string& resp_out, std::string& peer_fp_out);
#endif

}  // namespace awgcore::filter::detail
