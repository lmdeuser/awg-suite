#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>
#include <gtest/gtest.h>
#include "bootstrap/dot_bootstrap.hpp"

namespace {
using namespace awgcore::bootstrap;
namespace fs = std::filesystem;

struct TempDir {
    fs::path dir;
    TempDir() : dir(fs::path("/var/tmp") / ("awg-suite-test-bs." + std::to_string(::getpid()))) { fs::create_directories(dir); }
    ~TempDir() { std::error_code ec; fs::remove_all(dir, ec); }
};
struct RecordingProtect final : awgcore::ports::IProtectFd {
    struct Call { int fd; std::uint64_t nh; bool before_connect; };
    std::vector<Call> calls; bool allow{true};
    bool protect_and_bind(int fd, std::uint64_t nh) noexcept override {
        sockaddr_storage peer{}; socklen_t plen = sizeof(peer);
        const bool before = (::getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &plen) != 0 && errno == ENOTCONN);
        calls.push_back({fd, nh, before});
        return allow && fd >= 0 && nh != 0;
    }
    bool all_before_connect() const { return !calls.empty() && std::all_of(calls.begin(), calls.end(), [](const Call& c) { return c.before_connect; }); }
};
std::string jstr(const std::string& s, std::size_t& p) {
    while (p < s.size() && (s[p] == ' ' || s[p] == '\n' || s[p] == '\r' || s[p] == '\t')) ++p;
    EXPECT_EQ(s[p++], '"'); std::string out;
    while (p < s.size() && s[p] != '"') { if (s[p] == '\\' && p + 1 < s.size()) ++p; out.push_back(s[p++]); }
    if (p < s.size()) ++p;
    return out;
}
std::vector<std::string> jarr(const std::string& s, std::size_t& p) {
    std::vector<std::string> out; p = s.find('[', p) + 1;
    while (p < s.size()) {
        while (p < s.size() && (s[p] == ' ' || s[p] == ',' || s[p] == '\n' || s[p] == '\r')) ++p;
        if (s[p] == ']') { ++p; break; }
        out.push_back(jstr(s, p));
    }
    return out;
}
std::vector<std::uint8_t> from_hex(const std::string& h) {
    std::vector<std::uint8_t> out;
    for (std::size_t i = 0; i + 1 < h.size(); i += 2) out.push_back(static_cast<std::uint8_t>(std::stoi(h.substr(i, 2), nullptr, 16)));
    return out;
}
struct CertPair { EVP_PKEY* key{nullptr}; X509* cert{nullptr}; ~CertPair() { X509_free(cert); EVP_PKEY_free(key); } };
CertPair make_self_signed(const char* san, const fs::path& pem_path) {
    CertPair cp; cp.key = EVP_RSA_gen(2048); cp.cert = X509_new();
    ASN1_INTEGER_set(X509_get_serialNumber(cp.cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cp.cert), -60); X509_gmtime_adj(X509_getm_notAfter(cp.cert), 3600);
    X509_set_pubkey(cp.cert, cp.key);
    X509_NAME_add_entry_by_txt(X509_get_subject_name(cp.cert), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("dot-stub"), -1, -1, 0);
    X509_set_issuer_name(cp.cert, X509_get_subject_name(cp.cert));
    X509V3_CTX ctx{}; X509V3_set_ctx_nodb(&ctx); X509V3_set_ctx(&ctx, cp.cert, cp.cert, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, NID_subject_alt_name, san);
    X509_add_ext(cp.cert, ext, -1); X509_EXTENSION_free(ext);
    X509_sign(cp.cert, cp.key, EVP_sha256());
    BIO* bio = BIO_new_file(pem_path.c_str(), "w"); PEM_write_bio_X509(bio, cp.cert); BIO_free(bio);
    return cp;
}
struct LoopbackDotServer {
    int lfd{-1}; std::uint16_t port{0}; SSL_CTX* sctx{nullptr};
    std::atomic<bool> stop{false}, ans_a{true}, ans_aaaa{true};
    std::atomic<int> accepted{0}; std::thread th;
    LoopbackDotServer(const CertPair& cp) {
        sctx = SSL_CTX_new(TLS_server_method());
        SSL_CTX_use_certificate(sctx, cp.cert); SSL_CTX_use_PrivateKey(sctx, cp.key);
        lfd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        int one = 1; ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        EXPECT_EQ(::bind(lfd, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa)), 0);
        EXPECT_EQ(::listen(lfd, 8), 0);
        socklen_t sl = sizeof(sa); ::getsockname(lfd, reinterpret_cast<sockaddr*>(&sa), &sl); port = ntohs(sa.sin_port);
        th = std::thread([this] { run(); });
    }
    ~LoopbackDotServer() { stop.store(true); if (th.joinable()) th.join(); if (lfd >= 0) ::close(lfd); if (sctx) SSL_CTX_free(sctx); }
    void run() {
        while (!stop.load()) {
            pollfd pfd{lfd, POLLIN, 0}; if (::poll(&pfd, 1, 20) <= 0) continue;
            int cfd = ::accept(lfd, nullptr, nullptr); if (cfd < 0) continue;
            accepted.fetch_add(1);
            SSL* ssl = SSL_new(sctx); SSL_set_fd(ssl, cfd);
            if (SSL_accept(ssl) == 1) {
                std::uint8_t lh[2]{};
                if (SSL_read(ssl, lh, 2) == 2) {
                    const std::uint16_t ql = std::uint16_t((std::uint16_t{lh[0]} << 8) | lh[1]);
                    std::vector<std::uint8_t> q(ql);
                    if (ql >= 17 && SSL_read(ssl, q.data(), ql) == ql) {
                        std::size_t o = 12; while (o < q.size() && q[o] != 0) o += 1U + q[o];
                        const std::uint16_t qt = (o + 4 < q.size()) ? std::uint16_t((std::uint16_t{q[o + 1]} << 8) | q[o + 2]) : 1U;
                        const bool send_a = (qt == 1 && ans_a.load()), send_v6 = (qt == 28 && ans_aaaa.load());
                        std::vector<std::uint8_t> r = q; r[2] = 0x81; r[3] = 0x80; r[7] = (send_a || send_v6) ? 1 : 0;
                        if (send_a) r.insert(r.end(), {0xC0,0x0C, 0,1, 0,1, 0,0,0,60, 0,4, 198,51,100,42});
                        else if (send_v6) r.insert(r.end(), {0xC0,0x0C, 0,28, 0,1, 0,0,0,60, 0,16, 0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,0x99});
                        std::vector<std::uint8_t> fr{std::uint8_t(r.size() >> 8), std::uint8_t(r.size())}; fr.insert(fr.end(), r.begin(), r.end());
                        SSL_write(ssl, fr.data(), static_cast<int>(fr.size()));
                    }
                }
            }
            SSL_shutdown(ssl); SSL_free(ssl); ::close(cfd);
        }
    }
};

TEST(DotBootstrapParity, ReplaysVectors) {
    std::ifstream in(AWG_BOOTSTRAP_VECTORS_PATH, std::ios::binary); ASSERT_TRUE(in.is_open());
    std::ostringstream ss; ss << in.rdbuf(); const std::string txt = ss.str();
    std::size_t p = txt.find("\"default_dot_sni\""); p = txt.find('[', p) + 1;
    std::size_t sni_cnt = 0;
    while (p < txt.size()) {
        while (p < txt.size() && (txt[p] == ' ' || txt[p] == ',')) ++p;
        if (txt[p] == ']') break;
        const auto kv = jarr(txt, p); ASSERT_EQ(kv.size(), 2U);
        EXPECT_EQ(default_dot_sni(kv[0]), kv[1]); ++sni_cnt;
    }
    EXPECT_EQ(sni_cnt, DEFAULT_DOT_SNI.size());
    auto fv = [](const std::string& row, const char* key) { auto k = row.find(std::string("\"") + key + "\":"); return row.find(':', k) + 1; };
    p = txt.find('[', txt.find("\"server_cases\"")) + 1;
    while (p < txt.size()) {
        const std::size_t obj = txt.find('{', p), end_a = txt.find(']', p); if (obj == std::string::npos || end_a < obj) break;
        const std::size_t lim = txt.rfind('}', txt.find('\n', obj)); const std::string row = txt.substr(obj, lim - obj + 1);
        std::size_t kp = fv(row, "id"); const std::string id = jstr(row, kp);
        kp = fv(row, "raw"); const std::string raw = jstr(row, kp);
        kp = fv(row, "include_defaults"); while (row[kp] == ' ') ++kp; const bool inc = row.compare(kp, 4, "true") == 0;
        kp = fv(row, "expected"); const auto exp = jarr(row, kp);
        EXPECT_EQ(parse_bootstrap_servers(raw, inc), exp) << id; p = lim + 1;
    }
    p = txt.find('[', txt.find("\"response_cases\"")) + 1;
    while (p < txt.size()) {
        const std::size_t obj = txt.find('{', p), end_a = txt.find(']', p); if (obj == std::string::npos || end_a < obj) break;
        const std::size_t lim = txt.rfind('}', txt.find('\n', obj)); const std::string row = txt.substr(obj, lim - obj + 1);
        std::size_t kp = fv(row, "id"); const std::string id = jstr(row, kp);
        kp = fv(row, "hex"); const auto pkt = from_hex(jstr(row, kp));
        kp = fv(row, "txid"); const auto txid = static_cast<std::uint16_t>(std::stoul(row.substr(kp)));
        kp = fv(row, "qtype"); const auto qt = static_cast<std::uint16_t>(std::stoul(row.substr(kp)));
        kp = fv(row, "host"); const std::string host = jstr(row, kp);
        kp = fv(row, "ips"); const auto exp_ips = jarr(row, kp);
        kp = fv(row, "definitive"); while (row[kp] == ' ') ++kp; const bool exp_def = row.compare(kp, 4, "true") == 0;
        const auto res = parse_dns_response(pkt, txid, qt, host);
        EXPECT_EQ(res.ips, exp_ips) << id; EXPECT_EQ(res.definitive_reply, exp_def) << id; p = lim + 1;
    }
}
TEST(DotBootstrapFlow, ProtectBeforeConnectOrderAndTlsSan) {
    TempDir td; const fs::path ca_good = td.dir / "good.pem", ca_bad = td.dir / "bad.pem", cache = td.dir / "endpoint-dns-cache.json";
    auto good_cp = make_self_signed("DNS:cloudflare-dns.com,IP:127.0.0.1", ca_good);
    auto bad_cp = make_self_signed("DNS:wrong.example", ca_bad);
    LoopbackDotServer srv(good_cp); RecordingProtect pf;
    BootstrapOptions opts; opts.dot_port = srv.port;
    opts.servers = {"127.0.0.1#cloudflare-dns.com"}; opts.ca_bundle_path = ca_good; opts.cache_path = cache;
    EXPECT_FALSE(resolve_endpoint_bootstrap("vpn.example.com", pf, 0ULL, opts).ok);
    EXPECT_TRUE(pf.calls.empty()); EXPECT_EQ(srv.accepted.load(), 0);
    pf.allow = false;
    EXPECT_FALSE(resolve_endpoint_bootstrap("vpn.example.com", pf, 77ULL, opts).ok);
    EXPECT_TRUE(pf.all_before_connect()); EXPECT_EQ(srv.accepted.load(), 0);
    pf.allow = true; pf.calls.clear();
    const auto r_a = resolve_endpoint_bootstrap("vpn.example.com", pf, 77ULL, opts);
    ASSERT_TRUE(r_a.ok); EXPECT_EQ(r_a.ips, (std::vector<std::string>{"198.51.100.42"}));
    EXPECT_EQ(r_a.source, "dot:127.0.0.1#cloudflare-dns.com"); EXPECT_TRUE(pf.all_before_connect()); EXPECT_GT(srv.accepted.load(), 0);
    srv.ans_a.store(false);
    const auto r_aaaa = resolve_endpoint_bootstrap("v6only.example.com", pf, 77ULL, opts);
    ASSERT_TRUE(r_aaaa.ok); EXPECT_EQ(r_aaaa.ips, (std::vector<std::string>{"2001:db8::99"}));
    bool os_called = false;
    opts.disable_ipv6 = true; opts.os_resolver = [&](std::string_view, bool) { os_called = true; return std::vector<std::string>{"203.0.113.8"}; };
    const auto r_cache = resolve_endpoint_bootstrap("vpn.example.com", pf, 77ULL, opts);
    ASSERT_TRUE(r_cache.ok); EXPECT_FALSE(os_called); EXPECT_EQ(r_cache.source, "cache");
    EXPECT_EQ(r_cache.ips, (std::vector<std::string>{"198.51.100.42"}));
    EXPECT_FALSE(resolve_endpoint_bootstrap("v6only.example.com", pf, 77ULL, opts).ok);
    opts.block_wan_plaintext_dns = false;
    const auto r_os = resolve_endpoint_bootstrap("osonly.example.com", pf, 77ULL, opts);
    ASSERT_TRUE(r_os.ok); EXPECT_TRUE(os_called); EXPECT_EQ(r_os.source, "os");
    EXPECT_EQ(resolve_endpoint_bootstrap("203.0.113.9", pf, 77ULL, opts).source, "literal");
    EXPECT_FALSE(resolve_endpoint_bootstrap("2001:db8::1", pf, 77ULL, opts).ok);
    LoopbackDotServer bad_srv(bad_cp);
    EXPECT_TRUE(resolve_via_server("vpn.example.com", "127.0.0.1#cloudflare-dns.com", pf, 77ULL, {1, bad_srv.port, 1500, "cloudflare-dns.com", ca_bad}).empty());
}
TEST(DotBootstrapCache, Mode0600FiltersBadIpsAndRefusesSymlinks) {
    TempDir td; const fs::path cache = td.dir / "endpoint-dns-cache.json", target = td.dir / "real.json", link = td.dir / "link.json";
    ASSERT_TRUE(write_endpoint_cache(cache.string(), "VPN.Example.COM.", {"127.0.0.1", "0.0.0.0", "224.0.0.1", "198.51.100.7"}));
    struct stat st{}; ASSERT_EQ(::lstat(cache.c_str(), &st), 0); EXPECT_EQ(st.st_mode & 0777U, 0600U);
    auto m = read_endpoint_cache(cache.string());
    ASSERT_EQ(m.count("vpn.example.com"), 1U); EXPECT_EQ(m["vpn.example.com"], (std::vector<std::string>{"198.51.100.7"}));
    std::ofstream(target) << "{\"vpn.example.com\": [\"198.51.100.9\"]}\n";
    ASSERT_EQ(::symlink(target.c_str(), link.c_str()), 0);
    EXPECT_FALSE(write_endpoint_cache(link.string(), "vpn.example.com", {"198.51.100.8"}));
    EXPECT_TRUE(read_endpoint_cache(link.string()).empty());
}
}  // namespace
