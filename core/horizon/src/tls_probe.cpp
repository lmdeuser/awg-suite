#include "horizon/probe.hpp"
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifdef AWG_HORIZON_HAS_OPENSSL
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

namespace awgcore::horizon {
namespace {
#ifdef AWG_HORIZON_HAS_OPENSSL

std::int64_t now_mono_ms() noexcept {
    timespec ts{};
    if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return static_cast<std::int64_t>(ts.tv_sec) * 1000LL + (ts.tv_nsec / 1000000LL);
}

int remaining_ms(std::int64_t deadline_ms) noexcept {
    const std::int64_t rem = deadline_ms - now_mono_ms();
    return (rem > 0) ? static_cast<int>(rem) : 0;
}

bool is_ip_literal(const std::string& host) noexcept {
    in_addr a4{};
    in6_addr a6{};
    return ::inet_pton(AF_INET, host.c_str(), &a4) == 1 ||
           ::inet_pton(AF_INET6, host.c_str(), &a6) == 1;
}

std::string encode_base64_32(const std::uint8_t in[32]) {
    static constexpr char kTab[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(44);
    for (std::size_t i = 0; i < 32; i += 3) {
        const std::uint32_t b0 = in[i];
        const std::uint32_t b1 = (i + 1 < 32) ? in[i + 1] : 0U;
        const std::uint32_t b2 = (i + 2 < 32) ? in[i + 2] : 0U;
        const std::uint32_t tri = (b0 << 16U) | (b1 << 8U) | b2;
        out.push_back(kTab[(tri >> 18U) & 0x3FU]);
        out.push_back(kTab[(tri >> 12U) & 0x3FU]);
        out.push_back((i + 1 < 32) ? kTab[(tri >> 6U) & 0x3FU] : '=');
        out.push_back((i + 2 < 32) ? kTab[tri & 0x3FU] : '=');
    }
    return out;
}

bool wait_socket(int fd, short events, std::int64_t deadline_ms) noexcept {
    for (;;) {
        const int rem = remaining_ms(deadline_ms);
        if (rem <= 0) {
            return false;
        }
        pollfd pfd{fd, events, 0};
        const int rc = ::poll(&pfd, 1, rem);
        if (rc > 0) {
            return (pfd.revents & (POLLERR | POLLNVAL)) == 0;
        }
        if (rc < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
}

bool connect_with_deadline(int fd, const sockaddr* sa, socklen_t salen, std::int64_t deadline_ms) noexcept {
    const int rc = ::connect(fd, sa, salen);
    if (rc == 0) {
        return true;
    }
    if (errno != EINPROGRESS) {
        return false;
    }
    if (!wait_socket(fd, POLLOUT, deadline_ms)) {
        return false;
    }
    int so_err = 0;
    socklen_t len = sizeof(so_err);
    return ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) == 0 && so_err == 0;
}

int connect_tcp_protected(
    std::string_view host,
    std::uint16_t port,
    ports::IProtectFd& protect_fd,
    std::uint64_t net_handle,
    std::int64_t deadline,
    std::string& out_error) {
    const std::string host_str(host);
    const std::string port_str = std::to_string(port);
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (is_ip_literal(host_str)) {
        hints.ai_flags = AI_NUMERICHOST;
    }
    addrinfo* res = nullptr;
    if (::getaddrinfo(host_str.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        out_error = "failed to resolve probe host";
        return -1;
    }
    int fd = -1;
    out_error = "tcp connect failed";
    for (addrinfo* cur = res; cur != nullptr; cur = cur->ai_next) {
        const int cand = ::socket(cur->ai_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
        if (cand < 0) {
            continue;
        }
        if (!protect_fd.protect_and_bind(cand, net_handle)) {
            ::close(cand);
            ::freeaddrinfo(res);
            out_error = "protect_and_bind failed";
            return -1;
        }
        if (connect_with_deadline(cand, cur->ai_addr, cur->ai_addrlen, deadline)) {
            fd = cand;
            break;
        }
        ::close(cand);
    }
    ::freeaddrinfo(res);
    return fd;
}
#endif

}  // namespace

std::optional<std::vector<std::uint8_t>> extract_spki_der_from_cert(std::span<const std::uint8_t> cert_der) {
#ifdef AWG_HORIZON_HAS_OPENSSL
    if (cert_der.empty() || cert_der.size() > 64U * 1024U) {
        return std::nullopt;
    }
    const unsigned char* ptr = cert_der.data();
    X509* cert = ::d2i_X509(nullptr, &ptr, static_cast<long>(cert_der.size()));
    if (!cert) {
        return std::nullopt;
    }
    if (ptr != cert_der.data() + cert_der.size()) {
        ::X509_free(cert);
        return std::nullopt;
    }
    X509_PUBKEY* pubkey = ::X509_get_X509_PUBKEY(cert);
    const int len = pubkey ? ::i2d_X509_PUBKEY(pubkey, nullptr) : -1;
    std::optional<std::vector<std::uint8_t>> out;
    if (len > 0) {
        std::vector<std::uint8_t> buf(static_cast<std::size_t>(len));
        unsigned char* dst = buf.data();
        if (::i2d_X509_PUBKEY(pubkey, &dst) == len) {
            out = std::move(buf);
        }
    }
    ::X509_free(cert);
    return out;
#else
    (void)cert_der;
    return std::nullopt;
#endif
}

std::optional<std::pair<std::string, std::string>> compute_spki_sha256_pins(
    std::span<const std::uint8_t> cert_der) {
#ifdef AWG_HORIZON_HAS_OPENSSL
    const auto spki = extract_spki_der_from_cert(cert_der);
    if (!spki || spki->empty()) {
        return std::nullopt;
    }
    std::uint8_t digest[32]{};
    unsigned int dlen = 0;
    if (::EVP_Digest(spki->data(), spki->size(), digest, &dlen, ::EVP_sha256(), nullptr) != 1 || dlen != 32U) {
        return std::nullopt;
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(64);
    for (std::uint8_t b : digest) {
        hex.push_back(kHex[b >> 4U]);
        hex.push_back(kHex[b & 0xFU]);
    }
    return std::make_pair(std::move(hex), "sha256//" + encode_base64_32(digest));
#else
    (void)cert_der;
    return std::nullopt;
#endif
}

SpkiProbeResult probe_tls_spki_pin(
    std::string_view host,
    std::uint16_t port,
    std::string_view server_name,
    ports::IProtectFd& protect_fd,
    std::uint64_t net_handle,
    int timeout_ms) {
#ifndef AWG_HORIZON_HAS_OPENSSL
    (void)host; (void)port; (void)server_name; (void)protect_fd; (void)net_handle; (void)timeout_ms;
    return {false, {}, "openssl unavailable"};
#else
    if (host.empty() || port == 0U) {
        return {false, {}, "invalid probe host or port"};
    }
    const int clamped = (timeout_ms < 100) ? 100 : ((timeout_ms > 10000) ? 10000 : timeout_ms);
    const std::int64_t deadline = now_mono_ms() + clamped;
    std::string conn_err;
    const int fd = connect_tcp_protected(host, port, protect_fd, net_handle, deadline, conn_err);
    if (fd < 0) {
        return {false, {}, conn_err};
    }

    SSL_CTX* ctx = ::SSL_CTX_new(::TLS_client_method());
    if (!ctx) {
        ::close(fd);
        return {false, {}, "SSL_CTX_new failed"};
    }
    ::SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    ::SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);

    SSL* ssl = ::SSL_new(ctx);
    if (!ssl) {
        ::SSL_CTX_free(ctx);
        ::close(fd);
        return {false, {}, "SSL_new failed"};
    }
    ::SSL_set_fd(ssl, fd);
    const std::string sni_str(server_name);
    if (!sni_str.empty() && !is_ip_literal(sni_str)) {
        (void)::SSL_set_tlsext_host_name(ssl, sni_str.c_str());
    }

    bool hs_ok = false;
    for (;;) {
        const int rc = ::SSL_connect(ssl);
        if (rc == 1) {
            hs_ok = true;
            break;
        }
        const int err = ::SSL_get_error(ssl, rc);
        if (err == SSL_ERROR_WANT_READ && wait_socket(fd, POLLIN, deadline)) {
            continue;
        }
        if (err == SSL_ERROR_WANT_WRITE && wait_socket(fd, POLLOUT, deadline)) {
            continue;
        }
        break;
    }

    SpkiProbeResult out{false, {}, "tls handshake failed"};
    if (hs_ok) {
        X509* peer = ::SSL_get1_peer_certificate(ssl);
        if (!peer) {
            out.error = "peer presented no certificate";
        } else {
            const int dlen = ::i2d_X509(peer, nullptr);
            if (dlen > 0) {
                std::vector<std::uint8_t> der(static_cast<std::size_t>(dlen));
                unsigned char* dst = der.data();
                if (::i2d_X509(peer, &dst) == dlen) {
                    if (const auto pins = compute_spki_sha256_pins(der)) {
                        out = {true, pins->first, {}};
                    } else {
                        out.error = "failed to compute SPKI hash";
                    }
                }
            }
            ::X509_free(peer);
        }
    }
    if (hs_ok) {
        (void)::SSL_shutdown(ssl);
    }
    ::SSL_free(ssl);
    ::SSL_CTX_free(ctx);
    ::close(fd);
    return out;
#endif
}

bool probe_tls_verified(
    std::string_view host,
    std::uint16_t port,
    std::string_view verify_host,
    std::string_view ca_bundle_path,
    ports::IProtectFd& protect_fd,
    std::uint64_t net_handle,
    int timeout_ms) {
#ifndef AWG_HORIZON_HAS_OPENSSL
    (void)host; (void)port; (void)verify_host; (void)ca_bundle_path;
    (void)protect_fd; (void)net_handle; (void)timeout_ms;
    return false;
#else
    if (host.empty() || port == 0U || verify_host.empty() || ca_bundle_path.empty()) {
        return false;
    }
    const int clamped = (timeout_ms < 100) ? 100 : ((timeout_ms > 10000) ? 10000 : timeout_ms);
    const std::int64_t deadline = now_mono_ms() + clamped;
    std::string conn_err;
    const int fd = connect_tcp_protected(host, port, protect_fd, net_handle, deadline, conn_err);
    if (fd < 0) {
        return false;
    }

    SSL_CTX* ctx = ::SSL_CTX_new(::TLS_client_method());
    if (!ctx) {
        ::close(fd);
        return false;
    }
    const std::string ca_str(ca_bundle_path);
    if (::SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        ::SSL_CTX_load_verify_locations(ctx, ca_str.c_str(), nullptr) != 1) {
        ::SSL_CTX_free(ctx);
        ::close(fd);
        return false;
    }
    ::SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);

    SSL* ssl = ::SSL_new(ctx);
    if (!ssl) {
        ::SSL_CTX_free(ctx);
        ::close(fd);
        return false;
    }
    ::SSL_set_fd(ssl, fd);
    const std::string vh_str(verify_host);
    bool host_ok = false;
    if (is_ip_literal(vh_str)) {
        X509_VERIFY_PARAM* param = ::SSL_get0_param(ssl);
        host_ok = param && (::X509_VERIFY_PARAM_set1_ip_asc(param, vh_str.c_str()) == 1);
    } else {
        (void)::SSL_set_tlsext_host_name(ssl, vh_str.c_str());
        host_ok = (::SSL_set1_host(ssl, vh_str.c_str()) == 1);
    }
    bool verified = false;
    if (host_ok) {
        for (;;) {
            const int rc = ::SSL_connect(ssl);
            if (rc == 1) {
                verified = (::SSL_get_verify_result(ssl) == X509_V_OK);
                break;
            }
            const int err = ::SSL_get_error(ssl, rc);
            if (err == SSL_ERROR_WANT_READ && wait_socket(fd, POLLIN, deadline)) {
                continue;
            }
            if (err == SSL_ERROR_WANT_WRITE && wait_socket(fd, POLLOUT, deadline)) {
                continue;
            }
            break;
        }
    }
    if (verified) {
        (void)::SSL_shutdown(ssl);
    }
    ::SSL_free(ssl);
    ::SSL_CTX_free(ctx);
    ::close(fd);
    return verified;
#endif
}

}  // namespace awgcore::horizon
