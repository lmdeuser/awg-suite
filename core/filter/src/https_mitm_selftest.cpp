#include "filter/https_proxy.hpp"
#include "https_ca_priv.hpp"
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <atomic>
#include <cstdio>
#include <mutex>
#include <thread>
#include <unordered_map>

#ifdef AWG_FILTER_HAS_OPENSSL
#include <openssl/ssl.h>
#endif

namespace awgcore::filter {
namespace {

using namespace detail;

#ifdef AWG_FILTER_HAS_OPENSSL
struct OriginState {
    std::unordered_map<std::string, SSL_CTX*> ctx_by_sni;
    std::atomic<int> ads_hits{0};
    std::atomic<bool> stop{false};
};

int origin_sni_cb(SSL* ssl, int*, void* arg) {
    auto* st = static_cast<OriginState*>(arg);
    const char* name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (name) {
        if (const auto it = st->ctx_by_sni.find(name); it != st->ctx_by_sni.end()) {
            SSL_set_SSL_CTX(ssl, it->second);
        }
    }
    return SSL_TLSEXT_ERR_OK;
}

void run_origin_server(int lfd, SSL_CTX* def_ctx, OriginState* st, bool is_bad_server) {
    while (!st->stop.load()) {
        const int cfd = accept_tcp_timeout(lfd, 100);
        if (cfd < 0) continue;
        struct timeval tv{3, 0};
        (void)::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)::setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        SSL* ssl = SSL_new(def_ctx);
        if (ssl && SSL_set_fd(ssl, cfd) == 1 && SSL_accept(ssl) == 1) {
            char buf[2048];
            const int n = SSL_read(ssl, buf, sizeof(buf) - 1U);
            if (n > 0) {
                buf[n] = '\0';
                const char* sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
                const std::string host = sni ? sni : "";
                std::string resp;
                if (is_bad_server) {
                    resp = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nBAD";
                } else if (host == "ads.example.com") {
                    st->ads_hits.fetch_add(1);
                    resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nAD";
                } else if (host == "news.example.com") {
                    const std::string body = "<html><head><title>News</title></head><body><div class=\"promo-box\">ad</div></body></html>";
                    char hex[32];
                    std::snprintf(hex, sizeof(hex), "%zx", body.size());
                    resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" +
                           std::string(hex) + "\r\n" + body + "\r\n0\r\n\r\n";
                } else {
                    resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\nConnection: close\r\n\r\nBANK_OK";
                }
                (void)SSL_write(ssl, resp.data(), static_cast<int>(resp.size()));
            }
            (void)SSL_shutdown(ssl);
        }
        SSL_free(ssl);
        ::close(cfd);
    }
}
#endif

}  // namespace

HttpsMitmSelfTestResult run_https_mitm_self_test(std::string_view ca_dir) {
    HttpsMitmSelfTestResult r;
#ifndef AWG_FILTER_HAS_OPENSSL
    (void)ca_dir;
    r.error = "openssl_disabled";
    return r;
#else
    static std::once_flag once;
    std::call_once(once, []() { (void)::signal(SIGPIPE, SIG_IGN); });

    DeviceCaManager ca_mgr;
    const auto st = ca_mgr.ensure_or_load(ca_dir);
    if (!st.ok) { r.error = "ca_ensure_failed:" + st.error; return r; }
    struct stat sk{}, sc{};
    r.ca_generated_0600 = (::lstat((std::string(ca_dir) + "/ca.key").c_str(), &sk) == 0) &&
                          (::lstat((std::string(ca_dir) + "/ca.crt").c_str(), &sc) == 0) &&
                          ((sk.st_mode & 0777) == 0600) && ((sc.st_mode & 0777) == 0600);

    EphemeralCertPair origin_ca, ads_cp, news_cp, bank_cp, bad_cp;
    if (!make_ephemeral_cert("Test Origin CA", nullptr, nullptr, true, origin_ca) ||
        !make_ephemeral_cert("ads.example.com", origin_ca.cert, origin_ca.key, false, ads_cp) ||
        !make_ephemeral_cert("news.example.com", origin_ca.cert, origin_ca.key, false, news_cp) ||
        !make_ephemeral_cert("online.sberbank.ru", origin_ca.cert, origin_ca.key, false, bank_cp) ||
        !make_ephemeral_cert("bad.example.com", nullptr, nullptr, false, bad_cp)) {
        r.error = "origin_cert_gen_failed";
        return r;
    }

    OriginState good_st, bad_st;
    SSL_CTX* ads_ctx = make_server_ssl_ctx(ads_cp);
    SSL_CTX* news_ctx = make_server_ssl_ctx(news_cp);
    SSL_CTX* bank_ctx = make_server_ssl_ctx(bank_cp);
    SSL_CTX* bad_ctx = make_server_ssl_ctx(bad_cp);
    if (!ads_ctx || !news_ctx || !bank_ctx || !bad_ctx) {
        SSL_CTX_free(ads_ctx); SSL_CTX_free(news_ctx); SSL_CTX_free(bank_ctx); SSL_CTX_free(bad_ctx);
        r.error = "origin_ctx_failed"; return r;
    }
    good_st.ctx_by_sni["ads.example.com"] = ads_ctx;
    good_st.ctx_by_sni["news.example.com"] = news_ctx;
    good_st.ctx_by_sni["online.sberbank.ru"] = bank_ctx;
    SSL_CTX_set_tlsext_servername_callback(ads_ctx, origin_sni_cb);
    SSL_CTX_set_tlsext_servername_arg(ads_ctx, &good_st);

    std::uint16_t good_port = 0, bad_port = 0;
    const int good_lfd = listen_loopback_tcp(good_port);
    const int bad_lfd = listen_loopback_tcp(bad_port);
    if (good_lfd < 0 || bad_lfd < 0) {
        if (good_lfd >= 0) ::close(good_lfd);
        if (bad_lfd >= 0) ::close(bad_lfd);
        SSL_CTX_free(ads_ctx); SSL_CTX_free(news_ctx); SSL_CTX_free(bank_ctx); SSL_CTX_free(bad_ctx);
        r.error = "listen_failed"; return r;
    }
    std::thread t_good(run_origin_server, good_lfd, ads_ctx, &good_st, false);
    std::thread t_bad(run_origin_server, bad_lfd, bad_ctx, &bad_st, true);

    HttpsFilterPolicy policy;
    policy.set_enabled(true);
    policy.set_opt_in_packages({"org.mozilla.firefox"});
    CosmeticUrlFilter flt;
    flt.load_rules("||ads.example.com/banner^\nnews.example.com##.promo-box\n");

    auto run_one = [&](std::uint16_t up_port, std::string_view sni, std::string_view path,
                       std::string_view trust_pem, std::string& resp, std::string& fp) -> bool {
        std::uint16_t pport = 0;
        const int plfd = listen_loopback_tcp(pport);
        if (plfd < 0) return false;
        std::thread pt([&]() {
            const int cfd = accept_tcp_timeout(plfd, 3000);
            if (cfd >= 0) {
                (void)handle_https_mitm_connection(cfd, "org.mozilla.firefox", "127.0.0.1", up_port,
                                                   ca_mgr, policy, flt, origin_ca.cert_pem);
                ::close(cfd);
            }
        });
        const bool ok = run_client_https_req(pport, sni, path, trust_pem, resp, fp);
        pt.join();
        ::close(plfd);
        return ok;
    };

    std::string resp, fp;
    if (run_one(good_port, "ads.example.com", "/banner/1.js", st.cert_pem, resp, fp)) {
        r.blocked_url_403 = (resp.find("HTTP/1.1 403") == 0U) && (good_st.ads_hits.load() == 0);
    }
    if (run_one(good_port, "news.example.com", "/index.html", st.cert_pem, resp, fp)) {
        r.cosmetic_injected = (resp.find("HTTP/1.1 200") == 0U) &&
                              (resp.find("<style data-awg-cosmetic=\"1\">.promo-box{display:none!important;}</style></head>") != std::string::npos);
    }
    if (run_one(good_port, "online.sberbank.ru", "/", origin_ca.cert_pem, resp, fp)) {
        r.banking_spliced_bypass = (resp.find("HTTP/1.1 200") == 0U) &&
                                   (resp.find("BANK_OK") != std::string::npos) && (fp == bank_cp.fp);
    }
    r.bad_upstream_rejected = !run_one(bad_port, "bad.example.com", "/", st.cert_pem, resp, fp);

    good_st.stop.store(true);
    bad_st.stop.store(true);
    t_good.join();
    t_bad.join();
    ::close(good_lfd);
    ::close(bad_lfd);
    SSL_CTX_free(ads_ctx);
    SSL_CTX_free(news_ctx);
    SSL_CTX_free(bank_ctx);
    SSL_CTX_free(bad_ctx);

    r.ok = r.ca_generated_0600 && r.blocked_url_403 && r.cosmetic_injected &&
           r.banking_spliced_bypass && r.bad_upstream_rejected;
    if (!r.ok) r.error = "selftest_assertion_failed";
    return r;
#endif
}

std::string https_mitm_self_test_to_json(const HttpsMitmSelfTestResult& r) {
    auto b = [](bool v) -> const char* { return v ? "true" : "false"; };
    std::string out = "{\"ok\":";
    out += b(r.ok);
    out += ",\"ca_generated_0600\":"; out += b(r.ca_generated_0600);
    out += ",\"blocked_url_403\":"; out += b(r.blocked_url_403);
    out += ",\"cosmetic_injected\":"; out += b(r.cosmetic_injected);
    out += ",\"banking_spliced_bypass\":"; out += b(r.banking_spliced_bypass);
    out += ",\"bad_upstream_rejected\":"; out += b(r.bad_upstream_rejected);
    out += ",\"error\":\"";
    for (char c : r.error) {
        if (c == '"' || c == '\\') out.push_back('\\');
        if (static_cast<unsigned char>(c) >= 0x20U) out.push_back(c);
    }
    out += "\"}";
    return out;
}

}  // namespace awgcore::filter
