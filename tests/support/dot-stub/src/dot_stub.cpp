#include "dot_stub/dot_stub.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <csignal>
#include <cstdio>
#include <event2/event.h>
#include <fcntl.h>
#include <filesystem>
#include <memory>
#include <new>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <sys/socket.h>
#include <unistd.h>
#include "resolver/event_loop.hpp"
#include "resolver/resolver.hpp"

namespace awgcore::test_support {
namespace {
std::vector<std::uint8_t> default_reply(std::span<const std::uint8_t> q) noexcept {
    auto qv = resolver::parse_dns_query(q);
    if (!qv) return q.size() >= 12 ? resolver::make_dns_error_reply(q, 1) : std::vector<std::uint8_t>{};
    std::vector<std::uint8_t> r(q.begin(), q.begin() + static_cast<std::ptrdiff_t>(qv->qd_end));
    r[2] = static_cast<std::uint8_t>(0x80U | (q[2] & 0x01U)); r[3] = 0x80U;
    std::fill_n(r.begin() + 6, 6, std::uint8_t{0});
    if (qv->qclass == 1 && qv->qtype == 1) { r[7] = 1; r.insert(r.end(), {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 42}); }
    return r;
}
bool add_ext(X509* cert, int nid, const char* val) noexcept {
    X509V3_CTX ctx{}; X509V3_set_ctx_nodb(&ctx); X509V3_set_ctx(&ctx, cert, cert, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, val);
    const bool ok = ext && X509_add_ext(cert, ext, -1) == 1; X509_EXTENSION_free(ext); return ok;
}
bool write_pem_atomic(const std::string& path, X509* cert) noexcept {
    const std::string tmp = path + ".tmp"; ::unlink(tmp.c_str());
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    BIO* bio = BIO_new_fd(fd, BIO_NOCLOSE);
    const bool ok = bio && PEM_write_bio_X509(bio, cert) == 1; BIO_free(bio);
    if (!ok || ::close(fd) != 0 || std::rename(tmp.c_str(), path.c_str()) != 0) { ::unlink(tmp.c_str()); return false; }
    return true;
}
SSL_CTX* make_cert_ctx(const char* san, const char* cn, long serial, const std::string& pem) noexcept {
    EVP_PKEY* key = EVP_EC_gen("P-256"); X509* cert = key ? X509_new() : nullptr; SSL_CTX* ctx = nullptr;
    if (cert && X509_set_version(cert, 2) == 1 && ASN1_INTEGER_set(X509_get_serialNumber(cert), serial) == 1 &&
        X509_gmtime_adj(X509_getm_notBefore(cert), -60) && X509_gmtime_adj(X509_getm_notAfter(cert), 86400) &&
        X509_set_pubkey(cert, key) == 1 &&
        X509_NAME_add_entry_by_txt(X509_get_subject_name(cert), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn), -1, -1, 0) == 1 &&
        X509_set_issuer_name(cert, X509_get_subject_name(cert)) == 1 &&
        add_ext(cert, NID_basic_constraints, "critical,CA:TRUE") && add_ext(cert, NID_subject_alt_name, san) &&
        X509_sign(cert, key, EVP_sha256()) > 0 && write_pem_atomic(pem, cert)) {
        ctx = SSL_CTX_new(TLS_server_method());
        if (ctx && (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 || SSL_CTX_use_certificate(ctx, cert) != 1 ||
                    SSL_CTX_use_PrivateKey(ctx, key) != 1 || SSL_CTX_check_private_key(ctx) != 1)) { SSL_CTX_free(ctx); ctx = nullptr; }
    }
    X509_free(cert); EVP_PKEY_free(key); return ctx;
}
}  // namespace

struct DotStubServer::Impl {
    struct Conn {
        Impl* srv; int fd{-1}; SSL* ssl{nullptr}; event *ev_r{nullptr}, *ev_w{nullptr};
        bool has_r{false}, has_w{false}, handshaked{false}, rx_eof{false};
        std::vector<std::uint8_t> rx, tx; std::size_t rx_off{0}, tx_off{0};
        Conn(Impl* s, int f, SSL* sl) noexcept : srv(s), fd(f), ssl(sl) {}
        ~Conn() noexcept { if (ev_r) { event_del(ev_r); event_free(ev_r); } if (ev_w) { event_del(ev_w); event_free(ev_w); } if (ssl) SSL_free(ssl); if (fd >= 0) ::close(fd); }
        void update_events(bool wr, bool ww) noexcept {
            if (ev_r && wr != has_r) { wr ? event_add(ev_r, nullptr) : event_del(ev_r); has_r = wr; }
            if (ev_w && ww != has_w) { ww ? event_add(ev_w, nullptr) : event_del(ev_w); has_w = ww; }
        }
        static void on_ev(int, short, void* arg) noexcept { static_cast<Conn*>(arg)->step(); }
        void step() noexcept {
            bool want_r = false, want_w = false;
            if (!handshaked) {
                const int rc = SSL_accept(ssl);
                if (rc == 1) { handshaked = true; ++srv->handshakes; }
                else {
                    const int e = SSL_get_error(ssl, rc);
                    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) { update_events(e == SSL_ERROR_WANT_READ, e == SSL_ERROR_WANT_WRITE); return; }
                    srv->drop(this); return;
                }
            }
            while (!rx_eof) {
                std::array<std::uint8_t, 4096> buf{};
                const int n = SSL_read(ssl, buf.data(), static_cast<int>(buf.size()));
                if (n > 0) {
                    if (rx.size() - rx_off + static_cast<std::size_t>(n) > 262144U) { srv->drop(this); return; }
                    rx.insert(rx.end(), buf.data(), buf.data() + n);
                } else {
                    const int e = SSL_get_error(ssl, n);
                    if (e == SSL_ERROR_ZERO_RETURN) { rx_eof = true; break; }
                    if (e == SSL_ERROR_WANT_READ) { want_r = true; break; }
                    if (e == SSL_ERROR_WANT_WRITE) { want_w = true; break; }
                    srv->drop(this); return;
                }
            }
            while (rx.size() - rx_off >= 2) {
                const std::size_t fl = (std::size_t{rx[rx_off]} << 8) | rx[rx_off + 1];
                if (fl == 0) { srv->drop(this); return; }
                if (rx.size() - rx_off < 2 + fl) break;
                const std::span<const std::uint8_t> req{rx.data() + rx_off + 2, fl};
                auto rep = srv->handler ? srv->handler(req) : default_reply(req);
                if (!rep.empty() && rep.size() <= 65535U) {
                    tx.push_back(static_cast<std::uint8_t>(rep.size() >> 8)); tx.push_back(static_cast<std::uint8_t>(rep.size()));
                    tx.insert(tx.end(), rep.begin(), rep.end()); ++srv->queries;
                }
                rx_off += 2 + fl;
            }
            if (rx_off == rx.size()) { rx.clear(); rx_off = 0; }
            else if (rx_off > 4096) { rx.erase(rx.begin(), rx.begin() + static_cast<std::ptrdiff_t>(rx_off)); rx_off = 0; }
            while (tx_off < tx.size()) {
                const int n = SSL_write(ssl, tx.data() + tx_off, static_cast<int>(tx.size() - tx_off));
                if (n > 0) tx_off += static_cast<std::size_t>(n);
                else {
                    const int e = SSL_get_error(ssl, n);
                    if (e == SSL_ERROR_WANT_WRITE) { want_w = true; break; }
                    if (e == SSL_ERROR_WANT_READ) { want_r = true; break; }
                    srv->drop(this); return;
                }
            }
            if (tx_off == tx.size()) { tx.clear(); tx_off = 0; }
            if (rx_eof && tx.empty()) { (void)SSL_shutdown(ssl); srv->drop(this); return; }
            update_events(!rx_eof || want_r, want_w || !tx.empty());
        }
    };
    event_base* base{nullptr}; StubCertMode mode{StubCertMode::GoodSan}; QueryHandler handler;
    std::string good_pem, wrong_pem; SSL_CTX *ctx_good{nullptr}, *ctx_wrong{nullptr};
    int lfd{-1}; std::uint16_t port{0}; event* ev_accept{nullptr};
    std::uint64_t queries{0}, handshakes{0}; std::vector<std::unique_ptr<Conn>> conns; bool ready{false};
    Impl(resolver::EventLoop& loop, DotStubOptions opts) noexcept
        : base(static_cast<event_base*>(loop.native_handle())), mode(opts.mode), handler(std::move(opts.handler)) {
        (void)std::signal(SIGPIPE, SIG_IGN);
        if (!loop.ok() || !base || opts.temp_dir.empty() || opts.temp_dir == "/tmp" || opts.temp_dir.rfind("/tmp/", 0) == 0) return;
        std::error_code ec; std::filesystem::create_directories(opts.temp_dir, ec); if (ec) return;
        static std::atomic<std::uint64_t> seq{0};
        const auto id = std::to_string(::getpid()) + "-" + std::to_string(++seq);
        good_pem = (std::filesystem::path(opts.temp_dir) / ("dot-stub-good-" + id + ".pem")).string();
        wrong_pem = (std::filesystem::path(opts.temp_dir) / ("dot-stub-wrong-" + id + ".pem")).string();
        ctx_good = make_cert_ctx("DNS:dot-stub.test,IP:127.0.0.1", "dot-stub.test", 1, good_pem);
        ctx_wrong = make_cert_ctx("DNS:wrong.example,IP:127.0.0.1", "wrong.example", 2, wrong_pem);
        if (!ctx_good || !ctx_wrong) return;
        lfd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0); if (lfd < 0) return;
        int one = 1; (void)::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); socklen_t sl = sizeof(sa);
        if (::bind(lfd, reinterpret_cast<sockaddr*>(&sa), sl) != 0 || ::listen(lfd, 64) != 0 ||
            ::getsockname(lfd, reinterpret_cast<sockaddr*>(&sa), &sl) != 0) return;
        port = ntohs(sa.sin_port); ev_accept = event_new(base, lfd, EV_READ | EV_PERSIST, &Impl::on_accept, this);
        ready = ev_accept && event_add(ev_accept, nullptr) == 0;
    }
    ~Impl() noexcept {
        conns.clear(); if (ev_accept) { event_del(ev_accept); event_free(ev_accept); }
        if (lfd >= 0) ::close(lfd); if (ctx_good) SSL_CTX_free(ctx_good); if (ctx_wrong) SSL_CTX_free(ctx_wrong);
        if (!good_pem.empty()) ::unlink(good_pem.c_str()); if (!wrong_pem.empty()) ::unlink(wrong_pem.c_str());
    }
    static void on_accept(int fd, short, void* arg) noexcept {
        auto* self = static_cast<Impl*>(arg);
        for (int cfd; (cfd = ::accept4(fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC)) >= 0;) {
            SSL* ssl = SSL_new(self->mode == StubCertMode::GoodSan ? self->ctx_good : self->ctx_wrong);
            if (!ssl || SSL_set_fd(ssl, cfd) != 1) { if (ssl) SSL_free(ssl); ::close(cfd); continue; }
            SSL_set_accept_state(ssl); auto cn = std::make_unique<Conn>(self, cfd, ssl);
            cn->ev_r = event_new(self->base, cfd, EV_READ | EV_PERSIST, &Conn::on_ev, cn.get());
            cn->ev_w = event_new(self->base, cfd, EV_WRITE | EV_PERSIST, &Conn::on_ev, cn.get());
            if (cn->ev_r && cn->ev_w) { cn->update_events(true, false); self->conns.push_back(std::move(cn)); }
        }
    }
    void drop(Conn* c) noexcept { conns.erase(std::remove_if(conns.begin(), conns.end(), [c](const auto& p) { return p.get() == c; }), conns.end()); }
};

DotStubServer::DotStubServer(resolver::EventLoop& loop, DotStubOptions opts) noexcept : impl_(new (std::nothrow) Impl(loop, std::move(opts))) {}
DotStubServer::~DotStubServer() noexcept { delete impl_; }
bool DotStubServer::ok() const noexcept { return impl_ && impl_->ready; }
std::uint16_t DotStubServer::port() const noexcept { return impl_ ? impl_->port : 0; }
const std::string& DotStubServer::bundle_path() const noexcept { static const std::string e; return impl_ ? impl_->good_pem : e; }
const std::string& DotStubServer::wrong_bundle_path() const noexcept { static const std::string e; return impl_ ? impl_->wrong_pem : e; }
void DotStubServer::set_cert_mode(StubCertMode mode) noexcept { if (impl_) impl_->mode = mode; }
std::uint64_t DotStubServer::queries_served() const noexcept { return impl_ ? impl_->queries : 0; }
std::uint64_t DotStubServer::tls_handshakes() const noexcept { return impl_ ? impl_->handshakes : 0; }
}  // namespace awgcore::test_support
