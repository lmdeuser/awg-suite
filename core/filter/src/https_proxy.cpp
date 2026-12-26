#include "filter/https_proxy.hpp"
#include "https_ca_priv.hpp"
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <mutex>

#ifdef AWG_FILTER_HAS_OPENSSL
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#endif

namespace awgcore::filter {
namespace {

using namespace detail;

struct FdGuard {
    int fd{-1};
    ~FdGuard() { if (fd >= 0) ::close(fd); }
    FdGuard(const FdGuard&) = delete;
    FdGuard& operator=(const FdGuard&) = delete;
    explicit FdGuard(int f = -1) : fd(f) {}
};

void ignore_sigpipe_once() {
    static std::once_flag once;
    std::call_once(once, []() { (void)::signal(SIGPIPE, SIG_IGN); });
}

void set_sock_timeouts(int fd, int timeout_ms) {
    struct timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

int connect_tcp_timeout(std::string_view host, std::uint16_t port, int timeout_ms) {
    struct addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    const std::string host_s(host);
    const std::string port_s = std::to_string(port);
    struct addrinfo* res = nullptr;
    if (::getaddrinfo(host_s.c_str(), port_s.c_str(), &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    for (struct addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
        fd = ::socket(rp->ai_family, rp->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, rp->ai_protocol);
        if (fd < 0) continue;
        const int rc = ::connect(fd, rp->ai_addr, rp->ai_addrlen);
        if (rc == 0) break;
        if (errno == EINPROGRESS) {
            struct pollfd pfd{fd, POLLOUT, 0};
            const int pr = ::poll(&pfd, 1, timeout_ms);
            int so_err = 0;
            socklen_t sl = sizeof(so_err);
            if (pr > 0 && ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &sl) == 0 && so_err == 0) break;
        }
        ::close(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);
    if (fd >= 0) {
        const int fl = ::fcntl(fd, F_GETFL, 0);
        if (fl >= 0) (void)::fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
        set_sock_timeouts(fd, timeout_ms);
    }
    return fd;
}

bool send_all_raw(int fd, const char* data, std::size_t len) {
    std::size_t off = 0;
    while (off < len) {
        const ssize_t n = ::send(fd, data + off, len - off, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        off += static_cast<std::size_t>(n);
    }
    return true;
}

std::int64_t monotonic_ms_now() noexcept {
    struct timespec ts{};
    if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return static_cast<std::int64_t>(ts.tv_sec) * 1000LL + static_cast<std::int64_t>(ts.tv_nsec / 1000000L);
}

bool splice_raw_tcp(int a, int b, int timeout_ms) {
    bool a_open = true, b_open = true;
    char buf[8192];
    while (a_open || b_open) {
        struct pollfd pfds[2]{{a_open ? a : -1, static_cast<short>(a_open ? POLLIN : 0), 0},
                              {b_open ? b : -1, static_cast<short>(b_open ? POLLIN : 0), 0}};
        const int pr = ::poll(pfds, 2, timeout_ms);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) break;
        if (a_open && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = 0;
            do { n = ::recv(a, buf, sizeof(buf), 0); } while (n < 0 && errno == EINTR);
            if (n > 0) { if (!send_all_raw(b, buf, static_cast<std::size_t>(n))) return false; }
            else { a_open = false; (void)::shutdown(b, SHUT_WR); }
        }
        if (b_open && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = 0;
            do { n = ::recv(b, buf, sizeof(buf), 0); } while (n < 0 && errno == EINTR);
            if (n > 0) { if (!send_all_raw(a, buf, static_cast<std::size_t>(n))) return false; }
            else { b_open = false; (void)::shutdown(a, SHUT_WR); }
        }
    }
    return true;
}

#ifdef AWG_FILTER_HAS_OPENSSL
struct SslCtxGuard { SSL_CTX* p{nullptr}; ~SslCtxGuard() { SSL_CTX_free(p); } };
struct SslGuard { SSL* p{nullptr}; ~SslGuard() { if (p) { (void)SSL_shutdown(p); SSL_free(p); } } };

int select_http11_alpn(SSL*, const unsigned char** out, unsigned char* outlen,
                       const unsigned char* in, unsigned int inlen, void*) {
    static const unsigned char kH11[] = "\x08http/1.1";
    unsigned char* chosen = nullptr;
    unsigned char clen = 0;
    if (SSL_select_next_proto(&chosen, &clen, kH11, sizeof(kH11) - 1U, in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        *out = chosen; *outlen = clen; return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}
#endif

std::string parse_sni_from_client_hello(const unsigned char* buf, std::size_t n) {
    if (n < 44U || buf[0] != 0x16U || buf[1] != 0x03U) return {};
    const std::size_t rec_end = std::min<std::size_t>(n, 5U + ((static_cast<std::size_t>(buf[3]) << 8U) | buf[4]));
    if (rec_end < 9U || buf[5] != 0x01U) return {};
    const std::size_t hs_len = (static_cast<std::size_t>(buf[6]) << 16U) | (static_cast<std::size_t>(buf[7]) << 8U) | buf[8];
    const std::size_t end = std::min(rec_end, 9U + hs_len);
    std::size_t off = 43U;
    if (off + 1U > end) return {};
    off += 1U + buf[off];
    if (off + 2U > end) return {};
    off += 2U + ((static_cast<std::size_t>(buf[off]) << 8U) | buf[off + 1U]);
    if (off + 1U > end) return {};
    off += 1U + buf[off];
    if (off + 2U > end) return {};
    const std::size_t ext_len = (static_cast<std::size_t>(buf[off]) << 8U) | buf[off + 1U];
    off += 2U;
    const std::size_t ext_end = std::min(end, off + ext_len);
    while (off + 4U <= ext_end) {
        const std::uint16_t etype = static_cast<std::uint16_t>((buf[off] << 8U) | buf[off + 1U]);
        const std::size_t elen = (static_cast<std::size_t>(buf[off + 2U]) << 8U) | buf[off + 3U];
        off += 4U;
        if (off + elen > ext_end) break;
        if (etype == 0x0000U && elen >= 5U) {
            const std::size_t list_len = (static_cast<std::size_t>(buf[off]) << 8U) | buf[off + 1U];
            std::size_t p = off + 2U;
            const std::size_t pend = std::min(off + elen, p + list_len);
            while (p + 3U <= pend) {
                const unsigned char nt = buf[p];
                const std::size_t nl = (static_cast<std::size_t>(buf[p + 1U]) << 8U) | buf[p + 2U];
                p += 3U;
                if (p + nl > pend) break;
                if (nt == 0x00U && nl > 0U && nl <= 253U) return std::string(reinterpret_cast<const char*>(buf + p), nl);
                p += nl;
            }
        }
        off += elen;
    }
    return {};
}
}  // namespace

std::string peek_tls_client_hello_sni(int client_fd, int timeout_ms) {
    const std::int64_t deadline = monotonic_ms_now() + std::max(timeout_ms, 1);
    unsigned char buf[4096];
    ssize_t prev_n = 0;
    while (true) {
        const std::int64_t rem = deadline - monotonic_ms_now();
        if (rem <= 0) break;
        struct pollfd pfd{client_fd, POLLIN, 0};
        const int pr = ::poll(&pfd, 1, static_cast<int>(std::min<std::int64_t>(rem, 60000LL)));
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) break;
        ssize_t n = 0;
        do { n = ::recv(client_fd, buf, sizeof(buf), MSG_PEEK); } while (n < 0 && errno == EINTR);
        if (n <= 0) break;
        if (n >= 2 && (buf[0] != 0x16U || buf[1] != 0x03U)) return {};
        if (n >= 44) {
            std::string sni = parse_sni_from_client_hello(buf, static_cast<std::size_t>(n));
            if (!sni.empty()) return sni;
        }
        if (n >= 5) {
            const std::size_t want = std::min<std::size_t>(sizeof(buf), 5U + ((static_cast<std::size_t>(buf[3]) << 8U) | buf[4]));
            if (static_cast<std::size_t>(n) >= want) break;
        }
        if (n == prev_n) (void)::poll(nullptr, 0, 5);
        prev_n = n;
    }
    return {};
}

bool handle_https_mitm_connection(
    int client_fd, std::string_view package_name, std::string_view upstream_host, std::uint16_t upstream_port,
    DeviceCaManager& ca_mgr, HttpsFilterPolicy& policy, const CosmeticUrlFilter& filter, std::string_view upstream_ca_pem) {
    ignore_sigpipe_once();
    set_sock_timeouts(client_fd, 5000);
    const std::string sni = peek_tls_client_hello_sni(client_fd, 3000);
    const bool valid_sni = DeviceCaManager::is_valid_sni_host(sni);
    const auto dec = valid_sni ? policy.should_intercept(package_name, sni) : HttpsMitmDecision{false, "invalid_or_missing_sni"};
    FdGuard up_fd(connect_tcp_timeout(upstream_host, upstream_port, 5000));
    if (up_fd.fd < 0) return false;
    if (!dec.intercept) return splice_raw_tcp(client_fd, up_fd.fd, 60000);
#ifndef AWG_FILTER_HAS_OPENSSL
    (void)ca_mgr; (void)filter; (void)upstream_ca_pem;
    return false;
#else
    SslCtxGuard up_ctx{SSL_CTX_new(TLS_client_method())};
    if (!up_ctx.p) return false;
    SSL_CTX_set_min_proto_version(up_ctx.p, TLS1_2_VERSION);
    SSL_CTX_set_verify(up_ctx.p, SSL_VERIFY_PEER, nullptr);
    if (!upstream_ca_pem.empty()) {
        BIO* cbio = BIO_new_mem_buf(upstream_ca_pem.data(), static_cast<int>(upstream_ca_pem.size()));
        if (!cbio) return false;
        int added = 0;
        while (X509* ca = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr)) {
            if (X509_STORE_add_cert(SSL_CTX_get_cert_store(up_ctx.p), ca) == 1) ++added;
            X509_free(ca);
        }
        BIO_free(cbio);
        ERR_clear_error();
        if (added == 0) return false;
    } else {
        (void)SSL_CTX_set_default_verify_paths(up_ctx.p);
        (void)SSL_CTX_load_verify_locations(up_ctx.p, nullptr, "/apex/com.android.conscrypt/cacerts");
        (void)SSL_CTX_load_verify_locations(up_ctx.p, nullptr, "/system/etc/security/cacerts");
    }
    static const unsigned char kAlpn[] = "\x08http/1.1";
    (void)SSL_CTX_set_alpn_protos(up_ctx.p, kAlpn, sizeof(kAlpn) - 1U);
    SslGuard up_ssl{SSL_new(up_ctx.p)};
    if (!up_ssl.p || SSL_set_fd(up_ssl.p, up_fd.fd) != 1 ||
        SSL_set_tlsext_host_name(up_ssl.p, sni.c_str()) != 1 || SSL_set1_host(up_ssl.p, sni.c_str()) != 1 ||
        SSL_connect(up_ssl.p) != 1 || SSL_get_verify_result(up_ssl.p) != X509_V_OK) {
        return false;
    }

    const LeafCertMaterial leaf = ca_mgr.mint_leaf(sni);
    if (!leaf.ok) return false;
    X509* lcert = nullptr;
    EVP_PKEY* lkey = nullptr;
    if (!load_x509_and_key(leaf.cert_pem, leaf.key_pem, lcert, lkey)) return false;
    SslCtxGuard srv_ctx{SSL_CTX_new(TLS_server_method())};
    const bool srv_ok = srv_ctx.p && (SSL_CTX_set_min_proto_version(srv_ctx.p, TLS1_2_VERSION) == 1) &&
                        (SSL_CTX_use_certificate(srv_ctx.p, lcert) == 1) && (SSL_CTX_use_PrivateKey(srv_ctx.p, lkey) == 1) &&
                        (SSL_CTX_check_private_key(srv_ctx.p) == 1);
    X509_free(lcert);
    EVP_PKEY_free(lkey);
    if (!srv_ok) return false;
    SSL_CTX_set_alpn_select_cb(srv_ctx.p, select_http11_alpn, nullptr);
    SslGuard cli_ssl{SSL_new(srv_ctx.p)};
    if (!cli_ssl.p || SSL_set_fd(cli_ssl.p, client_fd) != 1) return false;
    const int accept_rc = SSL_accept(cli_ssl.p);
    if (accept_rc != 1) {
        if (SSL_get_error(cli_ssl.p, accept_rc) == SSL_ERROR_SSL) {
            policy.record_tls_pin_failure(sni);
        }
        return false;
    }
    return filter_http11_exchange(cli_ssl.p, up_ssl.p, sni, filter);
#endif
}

}  // namespace awgcore::filter
