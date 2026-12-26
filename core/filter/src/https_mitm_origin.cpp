#include "https_ca_priv.hpp"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef AWG_FILTER_HAS_OPENSSL
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

namespace awgcore::filter::detail {

bool make_ephemeral_cert(std::string_view cn, X509* issuer, EVP_PKEY* issuer_key, bool is_ca, EphemeralCertPair& out) {
    out.key = EVP_EC_gen("P-256");
    out.cert = X509_new();
    if (!out.key || !out.cert) return false;
    bool ok = (X509_set_version(out.cert, 2) == 1) && set_random_serial(out.cert) &&
              (X509_gmtime_adj(X509_getm_notBefore(out.cert), -300) != nullptr) &&
              (X509_gmtime_adj(X509_getm_notAfter(out.cert), 86400L) != nullptr) &&
              (X509_set_pubkey(out.cert, out.key) == 1);
    X509_NAME* subj = X509_get_subject_name(out.cert);
    const std::string cn_s(cn);
    ok = ok && (X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn_s.c_str()), -1, -1, 0) == 1) &&
         (X509_set_issuer_name(out.cert, issuer ? X509_get_subject_name(issuer) : subj) == 1);
    if (is_ca) {
        ok = ok && add_x509_ext(out.cert, out.cert, NID_basic_constraints, "critical,CA:TRUE") &&
             add_x509_ext(out.cert, out.cert, NID_key_usage, "critical,keyCertSign");
    } else {
        const std::string san = "DNS:" + cn_s;
        ok = ok && add_x509_ext(out.cert, issuer ? issuer : out.cert, NID_basic_constraints, "critical,CA:FALSE") &&
             add_x509_ext(out.cert, issuer ? issuer : out.cert, NID_subject_alt_name, san.c_str());
    }
    ok = ok && (X509_sign(out.cert, issuer_key ? issuer_key : out.key, EVP_sha256()) > 0);
    std::string kpem;
    if (ok) {
        ok = pem_encode_key_and_cert(out.key, out.cert, kpem, out.cert_pem);
        out.fp = cert_sha256_hex(out.cert);
    }
    cleanse_str(kpem);
    return ok && !out.fp.empty();
}

int listen_loopback_tcp(std::uint16_t& out_port) {
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) != 0 || ::listen(fd, 8) != 0) {
        ::close(fd); return -1;
    }
    socklen_t sl = sizeof(sin);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&sin), &sl) != 0) { ::close(fd); return -1; }
    out_port = ntohs(sin.sin_port);
    return fd;
}

int accept_tcp_timeout(int lfd, int timeout_ms) {
    struct pollfd pfd{lfd, POLLIN, 0};
    if (::poll(&pfd, 1, timeout_ms) <= 0) return -1;
    return ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
}

SSL_CTX* make_server_ssl_ctx(const EphemeralCertPair& cp) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return nullptr;
    if (SSL_CTX_use_certificate(ctx, cp.cert) != 1 || SSL_CTX_use_PrivateKey(ctx, cp.key) != 1) {
        SSL_CTX_free(ctx); return nullptr;
    }
    return ctx;
}

bool run_client_https_req(std::uint16_t proxy_port, std::string_view sni, std::string_view path,
                          std::string_view trust_ca_pem, std::string& resp_out, std::string& peer_fp_out) {
    resp_out.clear();
    peer_fp_out.clear();
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    struct timeval tv{4, 0};
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(proxy_port);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) != 0) { ::close(fd); return false; }

    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    BIO* cbio = BIO_new_mem_buf(trust_ca_pem.data(), static_cast<int>(trust_ca_pem.size()));
    X509* ca = cbio ? PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr) : nullptr;
    BIO_free(cbio);
    if (!ctx || !ca || X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), ca) != 1) {
        X509_free(ca); SSL_CTX_free(ctx); ::close(fd); return false;
    }
    X509_free(ca);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    SSL* ssl = SSL_new(ctx);
    const std::string sni_s(sni);
    bool ok = ssl && SSL_set_fd(ssl, fd) == 1 && SSL_set_tlsext_host_name(ssl, sni_s.c_str()) == 1 &&
              SSL_set1_host(ssl, sni_s.c_str()) == 1 && SSL_connect(ssl) == 1 && SSL_get_verify_result(ssl) == X509_V_OK;
    if (ok) {
        X509* peer = SSL_get1_peer_certificate(ssl);
        peer_fp_out = cert_sha256_hex(peer);
        X509_free(peer);
        const std::string req = "GET " + std::string(path) + " HTTP/1.1\r\nHost: " + sni_s + "\r\nConnection: close\r\n\r\n";
        ok = SSL_write(ssl, req.data(), static_cast<int>(req.size())) == static_cast<int>(req.size());
        char buf[4096];
        while (ok) {
            const int n = SSL_read(ssl, buf, sizeof(buf));
            if (n <= 0) break;
            resp_out.append(buf, static_cast<std::size_t>(n));
        }
        (void)SSL_shutdown(ssl);
    }
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    ::close(fd);
    return ok && !resp_out.empty();
}

}  // namespace awgcore::filter::detail
#endif
