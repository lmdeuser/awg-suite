#include "https_ca_priv.hpp"
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cctype>
#include <cstdlib>
#include <vector>

#ifdef AWG_FILTER_HAS_OPENSSL
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#endif

namespace awgcore::filter::detail {

std::mutex& ca_disk_mutex() noexcept {
    static std::mutex mu;
    return mu;
}

void cleanse_str(std::string& s) noexcept {
    if (!s.empty()) {
#ifdef AWG_FILTER_HAS_OPENSSL
        OPENSSL_cleanse(s.data(), s.size());
#else
        volatile char* p = s.data();
        for (std::size_t i = 0; i < s.size(); ++i) p[i] = 0;
#endif
    }
    s.clear();
}

std::string lower_ascii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (unsigned char c : sv) out.push_back(static_cast<char>(std::tolower(c)));
    return out;
}

bool read_file_bounded(const std::string& path, std::string& out, bool enforce_0600, std::size_t max_bytes) {
    cleanse_str(out);
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        static_cast<std::size_t>(st.st_size) > max_bytes) {
        ::close(fd);
        return false;
    }
    if (enforce_0600 && (st.st_mode & 0777) != 0600) {
        if (::fchmod(fd, 0600) != 0) {
            ::close(fd);
            return false;
        }
    }
    out.resize(static_cast<std::size_t>(st.st_size));
    std::size_t off = 0;
    while (off < out.size()) {
        const ssize_t n = ::read(fd, out.data() + off, out.size() - off);
        if (n <= 0) { ::close(fd); cleanse_str(out); return false; }
        off += static_cast<std::size_t>(n);
    }
    ::close(fd);
    return !out.empty();
}

bool write_file_atomic_0600(const std::string& path, std::string_view data) {
    std::string tmpl = path + ".tmp.XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    const int fd = ::mkostemp(buf.data(), O_CLOEXEC);
    if (fd < 0) return false;
    const std::string tmp(buf.data());
    if (::fchmod(fd, 0600) != 0) {
        ::close(fd);
        (void)::unlink(tmp.c_str());
        return false;
    }
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n <= 0) {
            ::close(fd);
            wipe_and_unlink(tmp);
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    const bool synced = (::fsync(fd) == 0);
    ::close(fd);
    if (!synced || ::rename(tmp.c_str(), path.c_str()) != 0) {
        wipe_and_unlink(tmp);
        return false;
    }
    return true;
}

void wipe_and_unlink(const std::string& path) noexcept {
    const int fd = ::open(path.c_str(), O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st{};
        if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= 1048576) {
            std::vector<char> zeros(static_cast<std::size_t>(st.st_size), 0);
            (void)::write(fd, zeros.data(), zeros.size());
            (void)::fsync(fd);
        }
        ::close(fd);
    }
    (void)::unlink(path.c_str());
}

void wipe_tmp_files_in_dir(const std::string& dir) noexcept {
    DIR* d = ::opendir(dir.c_str());
    if (!d) return;
    while (struct dirent* ent = ::readdir(d)) {
        const std::string_view name(ent->d_name);
        if (name.starts_with("ca.key.tmp") || name.starts_with("ca.crt.tmp")) {
            wipe_and_unlink(dir + "/" + std::string(name));
        }
    }
    ::closedir(d);
}

bool ensure_private_dir(const std::string& dir) noexcept {
    if (dir.empty()) return false;
    struct stat st{};
    if (::lstat(dir.c_str(), &st) == 0) {
        if (!S_ISDIR(st.st_mode)) return false;
        return ::chmod(dir.c_str(), 0700) == 0;
    }
    return ::mkdir(dir.c_str(), 0700) == 0;
}

#ifdef AWG_FILTER_HAS_OPENSSL
std::string cert_sha256_hex(X509* cert) {
    unsigned char md[EVP_MAX_MD_SIZE]{};
    unsigned int md_len = 0;
    if (!cert || X509_digest(cert, EVP_sha256(), md, &md_len) != 1 || md_len != 32U) return {};
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64U);
    for (unsigned int i = 0; i < md_len; ++i) {
        out.push_back(kHex[(md[i] >> 4U) & 0x0FU]);
        out.push_back(kHex[md[i] & 0x0FU]);
    }
    return out;
}

bool set_random_serial(X509* cert) {
    unsigned char bytes[16]{};
    if (RAND_bytes(bytes, sizeof(bytes)) != 1) return false;
    bytes[0] &= 0x7FU;
    bytes[0] |= 0x01U;
    BIGNUM* bn = BN_bin2bn(bytes, sizeof(bytes), nullptr);
    if (!bn) return false;
    ASN1_INTEGER* serial = BN_to_ASN1_INTEGER(bn, nullptr);
    BN_free(bn);
    if (!serial) return false;
    const bool ok = (X509_set_serialNumber(cert, serial) == 1);
    ASN1_INTEGER_free(serial);
    return ok;
}

bool add_x509_ext(X509* cert, X509* issuer, int nid, const char* val) {
    X509V3_CTX ctx{};
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_nconf_nid(nullptr, &ctx, nid, val);
    if (!ext) return false;
    const bool ok = (X509_add_ext(cert, ext, -1) == 1);
    X509_EXTENSION_free(ext);
    return ok;
}

static std::string bio_to_string(BIO* bio, bool cleanse_bio) {
    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio, &mem);
    if (!mem || !mem->data || mem->length == 0U) return {};
    std::string out(mem->data, mem->length);
    if (cleanse_bio) OPENSSL_cleanse(mem->data, mem->length);
    return out;
}

bool pem_encode_key_and_cert(EVP_PKEY* pkey, X509* cert, std::string& key_pem, std::string& cert_pem) {
    BIO* kbio = BIO_new(BIO_s_mem());
    BIO* cbio = BIO_new(BIO_s_mem());
    if (!kbio || !cbio) { BIO_free(kbio); BIO_free(cbio); return false; }
    const bool ok = (PEM_write_bio_PrivateKey(kbio, pkey, nullptr, nullptr, 0, nullptr, nullptr) == 1) &&
                    (PEM_write_bio_X509(cbio, cert) == 1);
    if (ok) {
        key_pem = bio_to_string(kbio, true);
        cert_pem = bio_to_string(cbio, false);
    } else {
        BUF_MEM* mem = nullptr;
        BIO_get_mem_ptr(kbio, &mem);
        if (mem && mem->data && mem->length) OPENSSL_cleanse(mem->data, mem->length);
    }
    BIO_free(kbio);
    BIO_free(cbio);
    return ok && !key_pem.empty() && !cert_pem.empty();
}

bool load_x509_and_key(std::string_view cert_pem, std::string_view key_pem, X509*& out_cert, EVP_PKEY*& out_key) {
    out_cert = nullptr;
    out_key = nullptr;
    BIO* cbio = BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size()));
    BIO* kbio = BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()));
    if (!cbio || !kbio) { BIO_free(cbio); BIO_free(kbio); return false; }
    out_cert = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
    out_key = PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr);
    BIO_free(cbio);
    BIO_free(kbio);
    if (!out_cert || !out_key || X509_check_private_key(out_cert, out_key) != 1) {
        X509_free(out_cert); EVP_PKEY_free(out_key);
        out_cert = nullptr; out_key = nullptr;
        return false;
    }
    return true;
}
#endif

}  // namespace awgcore::filter::detail
