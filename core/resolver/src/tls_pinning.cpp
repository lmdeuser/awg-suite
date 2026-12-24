#include "resolver/tls_pinning.hpp"
#include <cerrno>
#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <sys/stat.h>
#include <unistd.h>

namespace awgcore::resolver {
namespace {
constexpr std::size_t kMaxBundleBytes = 4U * 1024U * 1024U;

bool safe_bundle_path(const std::string& p) noexcept {
    if (p.empty() || p.front() == '-') return false;
    for (unsigned char c : p) if (c == '\0' || c == '\r' || c == '\n' || c == '"') return false;
    return true;
}

bool load_and_count_pem_certs(const std::string& path, int& out_count, std::string& err) noexcept {
    out_count = 0;
    if (!safe_bundle_path(path)) { err = "unsafe bundle path"; return false; }
    struct stat lst{};
    if (::lstat(path.c_str(), &lst) != 0) { err = "stat failed"; return false; }
    if (S_ISLNK(lst.st_mode)) { err = "symlink bundle rejected"; return false; }
    if (!S_ISREG(lst.st_mode)) { err = "bundle is not a regular file"; return false; }
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) { err = "open failed"; return false; }
    struct stat fst{};
    if (::fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_dev != lst.st_dev || fst.st_ino != lst.st_ino ||
        fst.st_size <= 0 || static_cast<std::uint64_t>(fst.st_size) > kMaxBundleBytes) {
        ::close(fd); err = "invalid, empty, or oversized bundle"; return false;
    }
    std::string buf(static_cast<std::size_t>(fst.st_size), '\0');
    std::size_t off = 0;
    while (off < buf.size()) {
        const ssize_t n = ::read(fd, buf.data() + off, buf.size() - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        off += static_cast<std::size_t>(n);
    }
    char extra = 0;
    const ssize_t tail = ::read(fd, &extra, 1);
    ::close(fd);
    if (off != buf.size() || tail != 0) { err = "bundle read mismatch"; return false; }
    BIO* bio = BIO_new_mem_buf(buf.data(), static_cast<int>(buf.size()));
    if (!bio) { err = "BIO allocation failed"; return false; }
    ERR_clear_error();
    int cnt = 0;
    while (X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) { ++cnt; X509_free(cert); }
    const unsigned long oerr = ERR_peek_last_error();
    const bool eof_ok = (oerr == 0UL) || (ERR_GET_LIB(oerr) == ERR_LIB_PEM && ERR_GET_REASON(oerr) == PEM_R_NO_START_LINE);
    ERR_clear_error();
    BIO_free(bio);
    if (!eof_ok || cnt < 1) { err = "no valid PEM X.509 certificate"; return false; }
    out_count = cnt;
    return true;
}
}  // namespace

TlsPinningResult resolve_tls_pinning(const TlsPinningConfig& cfg) noexcept {
    TlsPinningResult res{};
    if (!cfg.bundle_path.empty()) {
        res.mode = PinningMode::PinnedBundle; res.mode_label = "pinned";
        if (!load_and_count_pem_certs(cfg.bundle_path, res.cert_count, res.error)) return res;
        res.ok = true; res.resolved_cert_bundle_path = cfg.bundle_path;
        return res;
    }
    res.mode = PinningMode::SystemCa; res.mode_label = "system";
    if (!cfg.allow_system_fallback) { res.error = "system CA fallback disabled"; return res; }
    if (!cfg.system_ca_bundle_path.empty()) {
        if (!load_and_count_pem_certs(cfg.system_ca_bundle_path, res.cert_count, res.error)) return res;
        res.ok = true; res.resolved_cert_bundle_path = cfg.system_ca_bundle_path;
        return res;
    }
    res.ok = true; res.use_tls_system_cert = true;
    return res;
}

std::string render_tls_pinning_server_options(const TlsPinningResult& pin) noexcept {
    if (!pin.ok) return {};
    std::string out = "    tls-upstream: yes\n";
    if (!pin.resolved_cert_bundle_path.empty()) {
        out += "    tls-cert-bundle: \"" + pin.resolved_cert_bundle_path + "\"\n";
    } else if (pin.use_tls_system_cert) {
        out += "    tls-system-cert: yes\n";
    }
    return out;
}
}  // namespace awgcore::resolver
