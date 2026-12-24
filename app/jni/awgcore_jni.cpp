#include <android/multinetwork.h>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <jni.h>
#include <memory>
#include <mutex>
#include <netdb.h>
#include <pthread.h>
#include <string>
#include <string_view>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>
#ifdef AWG_POLICY_REPLAY
#include "t29.hpp"
#endif
#include "awg/iface.hpp"
#include "awg/codec.hpp"
#include "awg/qr_decoder.hpp"
#include "awg/send_payload.hpp"
#include "awg/uapi.hpp"
#include "awg/watchdog.hpp"
#include "gateway/x25519.hpp"
#include "awgcore/ports/i_clock.hpp"
#include "awgcore/ports/i_protect_fd.hpp"
#include "awgcore/ports/i_rng.hpp"
#include "awgcore/ports/i_ssh_transport.hpp"
#include "feed/feed.hpp"
#include "filter/filter.hpp"
#include "horizon/horizon.hpp"
#include "net/latency_probe.hpp"
#include "service/runtime_bridge.hpp"
#include "service/selfhosted_json.hpp"
#include "tunnel_runtime.hpp"

#ifdef AWG_HAS_RESOLVER
#include <chrono>
#include <condition_variable>
#include <thread>
#include "bootstrap/dot_bootstrap.hpp"
#include "resolver/event_loop.hpp"
#include "resolver/forward.hpp"
#include "resolver/guards.hpp"
#include "resolver/resolver.hpp"
#include "resolver/root_key.hpp"
#include "resolver/tls_pinning.hpp"
#include "resolver/unbound_ctx.hpp"
#endif

extern "C" {
#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wc99-extensions"
#endif
#include "libawgbridge.h"
#ifdef __clang__
#pragma clang diagnostic pop
#endif
int awg_gateway_jni_protect(void* ctx, int fd);
}

#define AWG_JNI_SYM(fn) Java_dev_awg_suite_AwgCoreBridge_##fn
#define AWG_JNI AWG_JNI_SYM

namespace {
pthread_mutex_t g_prot_mu = PTHREAD_MUTEX_INITIALIZER;
JavaVM* g_jvm = nullptr;
jobject g_protector = nullptr;
jmethodID g_protect_mid = nullptr;

std::string to_std_str(JNIEnv* env, jstring s) noexcept {
    if (!s) return {};
    const char* p = env->GetStringUTFChars(s, nullptr);
    if (!p) return {};
    std::string out(p); env->ReleaseStringUTFChars(s, p); return out;
}

std::string to_utf8_str(JNIEnv* env, jstring s, std::size_t max_chars, bool* ok_out) noexcept {
    if (!s) {
        if (ok_out) *ok_out = true;
        return {};
    }
    const jsize len = env->GetStringLength(s);
    if (len < 0 || static_cast<std::size_t>(len) > max_chars) {
        if (ok_out) *ok_out = false;
        return {};
    }
    if (len == 0) {
        if (ok_out) *ok_out = true;
        return {};
    }
    std::vector<jchar> u16(static_cast<std::size_t>(len));
    env->GetStringRegion(s, 0, len, u16.data());
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        for (volatile jchar& c : u16) c = 0;
        if (ok_out) *ok_out = false;
        return {};
    }
    std::string out;
    out.reserve(u16.size());
    bool ok = true;
    for (std::size_t i = 0; i < u16.size(); ++i) {
        std::uint32_t cp = u16[i];
        if (cp >= 0xD800U && cp <= 0xDBFFU) {
            if (i + 1U < u16.size() && u16[i + 1U] >= 0xDC00U && u16[i + 1U] <= 0xDFFFU) {
                cp = 0x10000U + (((cp - 0xD800U) << 10U) | (static_cast<std::uint32_t>(u16[++i]) - 0xDC00U));
            } else {
                ok = false;
                break;
            }
        } else if (cp >= 0xDC00U && cp <= 0xDFFFU) {
            ok = false;
            break;
        }
        if (cp <= 0x7FU) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FFU) {
            out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
            out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
        } else if (cp <= 0xFFFFU) {
            out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
            out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
            out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
        } else {
            out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
            out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
            out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
            out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
        }
    }
    for (volatile jchar& c : u16) c = 0;
    if (!ok) awgcore::gateway::secure_clear(out);
    if (ok_out) *ok_out = ok;
    return out;
}

jstring to_jstring_utf8(JNIEnv* env, std::string_view utf8) noexcept {
    std::vector<jchar> u16;
    u16.reserve(utf8.size());
    for (std::size_t i = 0; i < utf8.size();) {
        const auto b0 = static_cast<unsigned char>(utf8[i]);
        std::uint32_t cp = 0xFFFD;
        if (b0 < 0x80U) {
            cp = b0;
            ++i;
        } else if ((b0 & 0xE0U) == 0xC0U && i + 1U < utf8.size() &&
                   (static_cast<unsigned char>(utf8[i + 1U]) & 0xC0U) == 0x80U) {
            cp = ((b0 & 0x1FU) << 6U) | (static_cast<unsigned char>(utf8[i + 1U]) & 0x3FU);
            if (cp < 0x80U) cp = 0xFFFD;
            i += 2U;
        } else if ((b0 & 0xF0U) == 0xE0U && i + 2U < utf8.size() &&
                   (static_cast<unsigned char>(utf8[i + 1U]) & 0xC0U) == 0x80U &&
                   (static_cast<unsigned char>(utf8[i + 2U]) & 0xC0U) == 0x80U) {
            cp = ((b0 & 0x0FU) << 12U) |
                 ((static_cast<unsigned char>(utf8[i + 1U]) & 0x3FU) << 6U) |
                 (static_cast<unsigned char>(utf8[i + 2U]) & 0x3FU);
            if (cp < 0x800U || (cp >= 0xD800U && cp <= 0xDFFFU)) cp = 0xFFFD;
            i += 3U;
        } else if ((b0 & 0xF8U) == 0xF0U && i + 3U < utf8.size() &&
                   (static_cast<unsigned char>(utf8[i + 1U]) & 0xC0U) == 0x80U &&
                   (static_cast<unsigned char>(utf8[i + 2U]) & 0xC0U) == 0x80U &&
                   (static_cast<unsigned char>(utf8[i + 3U]) & 0xC0U) == 0x80U) {
            cp = ((b0 & 0x07U) << 18U) |
                 ((static_cast<unsigned char>(utf8[i + 1U]) & 0x3FU) << 12U) |
                 ((static_cast<unsigned char>(utf8[i + 2U]) & 0x3FU) << 6U) |
                 (static_cast<unsigned char>(utf8[i + 3U]) & 0x3FU);
            if (cp < 0x10000U || cp > 0x10FFFFU) cp = 0xFFFD;
            i += 4U;
        } else {
            ++i;
        }
        if (cp <= 0xFFFFU) {
            u16.push_back(static_cast<jchar>(cp));
        } else {
            cp -= 0x10000U;
            u16.push_back(static_cast<jchar>(0xD800U | (cp >> 10U)));
            u16.push_back(static_cast<jchar>(0xDC00U | (cp & 0x3FFU)));
        }
    }
    jstring out = env->NewString(u16.data(), static_cast<jsize>(u16.size()));
    for (volatile jchar& c : u16) c = 0;
    return out;
}

void append_json_escaped(std::string& out, std::string_view s) {
    static constexpr char kHex[] = "0123456789abcdef";
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20U) {
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4U) & 0x0FU]);
                    out.push_back(kHex[c & 0x0FU]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}
struct JniProtectFd final : awgcore::jni_rt::TunnelProtectPort {
    std::atomic<std::uint64_t> net_handle{0}; std::atomic<bool> skip_net{false}; bool require_protector{false};
    std::atomic<int> protected_fds{0}; std::atomic<bool> skipped_net{false};
    JniProtectFd(std::uint64_t nh, bool skip, bool req_prot = false) noexcept
        : net_handle(nh), skip_net(skip || nh == 0), require_protector(req_prot), skipped_net(skip || nh == 0) {}
    void update_net_handle(std::uint64_t nh) noexcept override {
        net_handle.store(nh, std::memory_order_release);
        const bool sk = (nh == 0ULL);
        skip_net.store(sk, std::memory_order_release);
        if (sk) skipped_net.store(true, std::memory_order_relaxed);
    }
    int protected_fd_count() const noexcept override { return protected_fds.load(std::memory_order_relaxed); }
    bool was_setsocknetwork_skipped() const noexcept override { return skipped_net.load(std::memory_order_relaxed); }
    bool protect_and_bind(int fd, std::uint64_t) noexcept override {
        if (fd < 0) return false;
        pthread_mutex_lock(&g_prot_mu);
        JavaVM* vm = g_jvm; const bool has = (g_protector && g_protect_mid);
        pthread_mutex_unlock(&g_prot_mu);
        if (!has || !vm) {
            if (require_protector) return false;
        } else {
            JNIEnv* env = nullptr; bool att = false;
            const jint grc = vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6);
            if (grc == JNI_EDETACHED) { if (vm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) return false; att = true; }
            else if (grc != JNI_OK || !env) return false;
            pthread_mutex_lock(&g_prot_mu);
            jobject loc = (g_protector && g_protect_mid) ? env->NewLocalRef(g_protector) : nullptr;
            jmethodID mid = g_protect_mid;
            pthread_mutex_unlock(&g_prot_mu);
            jboolean ok = require_protector ? JNI_FALSE : JNI_TRUE;
            if (loc) {
                ok = env->CallBooleanMethod(loc, mid, static_cast<jint>(fd));
                if (env->ExceptionCheck()) { env->ExceptionClear(); ok = JNI_FALSE; }
                env->DeleteLocalRef(loc);
                if (ok == JNI_TRUE) protected_fds.fetch_add(1, std::memory_order_relaxed);
            }
            if (att) vm->DetachCurrentThread();
            if (ok != JNI_TRUE) return false;
        }
        const std::uint64_t nh = net_handle.load(std::memory_order_acquire);
        const bool sk = skip_net.load(std::memory_order_acquire);
        if (nh != 0 && !sk) {
            if (android_setsocknetwork(static_cast<net_handle_t>(nh), fd) == 0) {
                skipped_net.store(false, std::memory_order_relaxed);
                return true;
            }
            return false;
        }
        skipped_net.store(true, std::memory_order_relaxed);
        return true;
    }
};

struct PosixClock final : awgcore::ports::IClock {
    static std::int64_t read_ms(clockid_t clk) noexcept {
        timespec ts{};
        if (::clock_gettime(clk, &ts) != 0) return 0;
        return static_cast<std::int64_t>(ts.tv_sec) * 1000LL + static_cast<std::int64_t>(ts.tv_nsec / 1000000LL);
    }
    std::int64_t monotonic_ms() const noexcept override { return read_ms(CLOCK_MONOTONIC); }
    std::int64_t boottime_ms() const noexcept override { return read_ms(CLOCK_BOOTTIME); }
    std::int64_t realtime_ms() const noexcept override { return read_ms(CLOCK_REALTIME); }
};

struct OsRng final : awgcore::ports::IRng {
    std::uint64_t next_u64() noexcept override {
        std::uint64_t v = 0;
        fill_bytes(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(&v), sizeof(v)));
        return v;
    }
    void fill_bytes(std::span<std::uint8_t> out) noexcept override {
        std::size_t off = 0;
        while (off < out.size()) {
            const ssize_t n = ::getrandom(out.data() + off, out.size() - off, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            off += static_cast<std::size_t>(n);
        }
    }
};

awgcore::awg::AwgBridgeApi make_awg_bridge_api() noexcept {
    return awgcore::awg::AwgBridgeApi{
        &awgbridge_awg_create, &awgbridge_awg_set_uapi, &awgbridge_awg_get_uapi,
        &awgbridge_awg_up, &awgbridge_awg_down, &awgbridge_awg_rebind,
        &awgbridge_awg_write_packet, &awgbridge_awg_read_packet, &awgbridge_awg_stats,
        &awgbridge_awg_close, &awgbridge_free_str,
    };
}

std::mutex g_awg_mu;
std::unique_ptr<JniProtectFd> g_awg_protect;
std::unique_ptr<awgcore::awg::GoAwgIface> g_awg_iface;
awgcore::awg::WatchdogCounters g_awg_wd;
std::atomic<std::uint64_t> g_current_net_handle{0};
std::atomic<std::uint64_t> g_path_changes{0};
std::mutex g_filter_init_mu;
awgcore::filter::DnsFilterEngine g_filter_engine;
std::atomic<bool> g_dns_filter_enabled{true};
std::atomic<bool> g_adblock_enabled{true};
std::shared_ptr<awgcore::service::MutablePolicyDecider> g_policy_decider =
    std::make_shared<awgcore::service::MutablePolicyDecider>();
std::atomic<bool> g_policy_configured{false};
PosixClock g_posix_clock;
std::mutex g_tunnel_dns_mu;
std::string g_tunnel_dns_upstream;
std::string g_send_payload_json;
std::uint32_t g_tun_ipv4_host = 0x0AFF0002u;
std::uint32_t g_dns_ipv4_host = 0x0AFF0001u;
std::uint16_t g_tun_mtu = 1280U;
std::uint32_t parse_ipv4_host_u32(std::string_view s) noexcept {
    std::string tmp(s); in_addr a4{};
    return (::inet_pton(AF_INET, tmp.c_str(), &a4) == 1) ? ntohl(a4.s_addr) : 0U;
}
#ifdef AWG_HAS_RESOLVER
std::vector<std::string> android_resolve_for_net(std::string_view host, bool disable_ipv6, std::uint64_t nh) {
    std::vector<std::string> out;
    std::string h(host);
    for (int fam : {AF_INET, disable_ipv6 ? AF_UNSPEC : AF_INET6}) {
        if (fam == AF_UNSPEC) break;
        addrinfo hints{}; hints.ai_family = fam; hints.ai_socktype = SOCK_STREAM; addrinfo* res = nullptr;
#ifdef __ANDROID__
        const int rc = (nh != 0ULL) ? ::android_getaddrinfofornetwork(static_cast<net_handle_t>(nh), h.c_str(), nullptr, &hints, &res)
                                    : ::getaddrinfo(h.c_str(), nullptr, &hints, &res);
#else
        (void)nh;
        const int rc = ::getaddrinfo(h.c_str(), nullptr, &hints, &res);
#endif
        if (rc != 0 || !res) continue;
        for (addrinfo* c = res; c; c = c->ai_next) {
            char b[INET6_ADDRSTRLEN]{};
            const void* src = (c->ai_family == AF_INET)
                ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(c->ai_addr)->sin_addr)
                : static_cast<const void*>(&reinterpret_cast<const sockaddr_in6*>(c->ai_addr)->sin6_addr);
            if (::inet_ntop(c->ai_family, src, b, sizeof(b))) {
                bool dup = false;
                for (const auto& existing : out) if (existing == b) { dup = true; break; }
                if (!dup) out.emplace_back(b);
            }
        }
        ::freeaddrinfo(res);
        if (!out.empty()) break;
    }
    return out;
}
#endif
std::string bootstrap_resolve_host_for_nh(const std::string& host, awgcore::ports::IProtectFd& prot,
                                          std::uint64_t nh, const std::string& state_dir) {
#ifdef AWG_HAS_RESOLVER
    in_addr a4{}; in6_addr a6{};
    if (::inet_pton(AF_INET, host.c_str(), &a4) == 1 || ::inet_pton(AF_INET6, host.c_str(), &a6) == 1) return host;
    awgcore::bootstrap::BootstrapOptions opts;
    if (!state_dir.empty()) {
        const std::string ca = state_dir + "/system-ca-bundle.pem";
        if (::access(ca.c_str(), R_OK) == 0) opts.ca_bundle_path = ca;
        opts.cache_path = state_dir + "/endpoint-dns-cache.json";
    }
    opts.os_fallback = true;
    opts.block_wan_plaintext_dns = true;
    opts.os_resolver = [nh](std::string_view h, bool dv6) { return android_resolve_for_net(h, dv6, nh); };
    const auto res = awgcore::bootstrap::resolve_endpoint_bootstrap(host, prot, nh, opts);
    if (res.ok && !res.ips.empty()) return res.ips.front();
#else
    (void)prot; (void)nh; (void)state_dir;
#endif
    return host;
}
std::string resolve_uapi_endpoints(const std::string& uapi, awgcore::ports::IProtectFd& prot,
                                   std::uint64_t nh, const std::string& state_dir) {
#ifdef AWG_HAS_RESOLVER
    std::string out; out.reserve(uapi.size() + 64U);
    for (std::size_t pos = 0; pos < uapi.size();) {
        const auto nl = uapi.find('\n', pos);
        const std::string_view line = (nl == std::string::npos) ? std::string_view(uapi).substr(pos) : std::string_view(uapi).substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? uapi.size() : nl + 1U;
        if (line.starts_with("endpoint=")) {
            const std::string_view ep = line.substr(9);
            const auto colon = ep.rfind(':');
            if (colon != std::string_view::npos && ep.find('[') == std::string_view::npos && ep.find(':') == colon) {
                const std::string host(ep.substr(0, colon)), port(ep.substr(colon + 1));
                in_addr a4{};
                if (::inet_pton(AF_INET, host.c_str(), &a4) != 1) {
                    const std::string ip = bootstrap_resolve_host_for_nh(host, prot, nh, state_dir);
                    if (ip != host) {
                        out += (ip.find(':') != std::string::npos) ? ("endpoint=[" + ip + "]:" + port + "\n") : ("endpoint=" + ip + ":" + port + "\n");
                        continue;
                    }
                }
            }
        }
        out.append(line); out.push_back('\n');
    }
    return out;
#else
    (void)prot; (void)nh; (void)state_dir; return uapi;
#endif
}
std::atomic<bool> g_horizon_trusted{false};

bool parse_json_str_at(std::string_view sv, std::size_t& pos, std::string& out) noexcept {
    while (pos < sv.size() && (sv[pos] == ' ' || sv[pos] == '\t' || sv[pos] == '\r' || sv[pos] == '\n')) ++pos;
    if (pos >= sv.size() || sv[pos] != '"') return false;
    auto hex4 = [&](std::uint32_t& v) -> bool {
        if (pos + 4 > sv.size()) return false;
        v = 0;
        for (int k = 0; k < 4; ++k) {
            const char c = sv[pos++]; v <<= 4U;
            if (c >= '0' && c <= '9') v |= static_cast<std::uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<std::uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<std::uint32_t>(c - 'A' + 10);
            else return false;
        }
        return true;
    };
    for (++pos, out.clear(); pos < sv.size();) {
        const unsigned char c = static_cast<unsigned char>(sv[pos++]);
        if (c == '"') return true;
        if (c != '\\') { out.push_back(static_cast<char>(c)); continue; }
        if (pos >= sv.size()) return false;
        const char e = sv[pos++];
        if (e == '"' || e == '\\' || e == '/') out.push_back(e);
        else if (e == 'b') out.push_back('\b'); else if (e == 'f') out.push_back('\f');
        else if (e == 'n') out.push_back('\n'); else if (e == 'r') out.push_back('\r'); else if (e == 't') out.push_back('\t');
        else if (e == 'u') {
            std::uint32_t cp = 0, lo = 0;
            if (!hex4(cp)) return false;
            if (cp >= 0xD800U && cp <= 0xDBFFU && pos + 2 <= sv.size() && sv[pos] == '\\' && sv[pos + 1] == 'u') {
                pos += 2; if (!hex4(lo) || lo < 0xDC00U || lo > 0xDFFFU) return false;
                cp = 0x10000U + (((cp - 0xD800U) << 10U) | (lo - 0xDC00U));
            }
            if (cp <= 0x7FU) out.push_back(static_cast<char>(cp));
            else if (cp <= 0x7FFU) { out.push_back(static_cast<char>(0xC0U | (cp >> 6U))); out.push_back(static_cast<char>(0x80U | (cp & 0x3FU))); }
            else if (cp <= 0xFFFFU) { out.push_back(static_cast<char>(0xE0U | (cp >> 12U))); out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU))); out.push_back(static_cast<char>(0x80U | (cp & 0x3FU))); }
            else { out.push_back(static_cast<char>(0xF0U | (cp >> 18U))); out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU))); out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU))); out.push_back(static_cast<char>(0x80U | (cp & 0x3FU))); }
        } else return false;
    }
    return false;
}

bool extract_json_str_field(std::string_view js, std::string_view target_key, std::string& out) noexcept {
    std::size_t pos = 0;
    auto ws = [&]() { while (pos < js.size() && (js[pos] == ' ' || js[pos] == '\t' || js[pos] == '\r' || js[pos] == '\n')) ++pos; };
    if (ws(), pos >= js.size() || js[pos++] != '{') return false;
    while (ws(), pos < js.size() && js[pos] != '}') {
        if (js[pos] == ',') { ++pos; continue; }
        std::string k; if (!parse_json_str_at(js, pos, k) || (ws(), pos >= js.size() || js[pos++] != ':')) return false;
        ws(); if (pos >= js.size()) return false;
        if (js[pos] == '"') {
            std::string val; if (!parse_json_str_at(js, pos, val)) return false;
            if (k == target_key) { out = std::move(val); return true; }
        } else if (js[pos] == '{' || js[pos] == '[') {
            int d = 0;
            while (pos < js.size()) {
                if (js[pos] == '"') { std::string tmp; if (!parse_json_str_at(js, pos, tmp)) return false; }
                else {
                    if (js[pos] == '{' || js[pos] == '[') ++d;
                    else if (js[pos] == '}' || js[pos] == ']') { if (--d <= 0) { ++pos; break; } }
                    ++pos;
                }
            }
        } else { while (pos < js.size() && js[pos] != ',' && js[pos] != '}') ++pos; }
    }
    return false;
}

awgcore::ports::SshResult parse_ssh_result_json(std::string_view js) noexcept {
    awgcore::ports::SshResult res;
    std::size_t pos = 0;
    auto ws = [&]() { while (pos < js.size() && (js[pos] == ' ' || js[pos] == '\t' || js[pos] == '\r' || js[pos] == '\n')) ++pos; };
    if (ws(), pos >= js.size() || js[pos++] != '{') { res.error = "Invalid SSH JSON"; return res; }
    while (ws(), pos < js.size() && js[pos] != '}') {
        if (js[pos] == ',') { ++pos; continue; }
        std::string k; if (!parse_json_str_at(js, pos, k) || (ws(), pos >= js.size() || js[pos++] != ':')) { res.error = "Malformed SSH JSON"; return res; }
        ws(); if (pos >= js.size()) break;
        if (js[pos] == '"') {
            std::string val; if (!parse_json_str_at(js, pos, val)) { res.error = "Malformed SSH JSON string"; return res; }
            if (k == "stdout") res.stdout_text = std::move(val);
            else if (k == "stderr") res.stderr_text = std::move(val);
            else if (k == "host_key_sha256") res.host_key_sha256 = std::move(val);
            else if (k == "error") res.error = std::move(val);
            else awgcore::gateway::secure_clear(val);
        } else if (js.substr(pos).starts_with("true")) {
            pos += 4;
            if (k == "ok") res.ok = true;
            else if (k == "host_key_changed") res.host_key_changed = true;
            else if (k == "needs_trust_confirm") res.needs_trust_confirm = true;
        } else if (js.substr(pos).starts_with("false")) {
            pos += 5;
            if (k == "ok") res.ok = false;
            else if (k == "host_key_changed") res.host_key_changed = false;
            else if (k == "needs_trust_confirm") res.needs_trust_confirm = false;
        } else if (js.substr(pos).starts_with("null")) {
            pos += 4;
        } else {
            const std::size_t st = pos;
            while (pos < js.size() && js[pos] != ',' && js[pos] != '}') ++pos;
            if (k == "exit_code") (void)std::from_chars(js.data() + st, js.data() + pos, res.exit_code, 10);
        }
    }
    return res;
}

class GoSshTransport final : public awgcore::ports::ISshTransport {
public:
    explicit GoSshTransport(std::uint64_t nh) noexcept : net_handle_(nh) {}
    awgcore::ports::SshResult exec(const awgcore::ports::SshSpec& spec,
                                   std::string_view cmd,
                                   std::string_view stdin_data = {}) override {
        std::string js = "{\"host\":";
        append_json_escaped(js, spec.host);
        js += ",\"port\":" + std::to_string(spec.port ? spec.port : 22U) + ",\"user\":";
        append_json_escaped(js, spec.user);
        if (!spec.password.empty()) { js += ",\"password\":"; append_json_escaped(js, spec.password); }
        if (!spec.private_key.empty()) { js += ",\"private_key\":"; append_json_escaped(js, spec.private_key); }
        if (!spec.passphrase.empty()) { js += ",\"passphrase\":"; append_json_escaped(js, spec.passphrase); }
        if (!spec.pinned_host_key.empty()) { js += ",\"pinned_host_key\":"; append_json_escaped(js, spec.pinned_host_key); }
        js += ",\"command\":";
        append_json_escaped(js, cmd);
        if (!stdin_data.empty()) { js += ",\"stdin\":"; append_json_escaped(js, stdin_data); }
        if (spec.timeout_ms > 0) js += ",\"timeout_ms\":" + std::to_string(spec.timeout_ms);
        js.push_back('}');
        JniProtectFd protect(net_handle_, net_handle_ == 0ULL, awgcore::jni_rt::is_tunnel_active());
        char* raw = awgbridge_ssh_exec(const_cast<char*>(js.c_str()), reinterpret_cast<void*>(&awg_gateway_jni_protect), &protect);
        awgcore::gateway::secure_clear(js);
        if (!raw) return {false, -1, {}, {}, {}, false, "awgbridge_ssh_exec returned null"};
        std::string resp(raw);
        awgbridge_free_str(raw);
        auto parsed = parse_ssh_result_json(resp);
        awgcore::gateway::secure_clear(resp);
        return parsed;
    }
private:
    std::uint64_t net_handle_{0};
};
}  // namespace

#ifdef AWG_HAS_RESOLVER
namespace {
using namespace awgcore::resolver;
constexpr std::string_view kDefaultRootKeyDs =
    ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n"
    ". IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16\n";
jbyteArray vec_to_jbytes(JNIEnv* env, const std::vector<std::uint8_t>& v) noexcept {
    jbyteArray arr = env->NewByteArray(static_cast<jsize>(v.size()));
    if (arr && !v.empty()) env->SetByteArrayRegion(arr, 0, static_cast<jsize>(v.size()), reinterpret_cast<const jbyte*>(v.data()));
    return arr;
}
TlsPinningResult resolve_with_pinning(const std::string& sdir, const std::string& explicit_bundle) noexcept {
    std::string sys_bundle;
    if (explicit_bundle.empty() && !sdir.empty()) {
        const std::string cand = sdir + "/system-ca-bundle.pem";
        if (::access(cand.c_str(), F_OK) == 0) sys_bundle = cand;
    }
    return resolve_tls_pinning(TlsPinningConfig{explicit_bundle, sys_bundle, true});
}
std::string build_ub_cfg(const TlsPinningResult& pin, bool disable_v6, std::string_view ohost) noexcept {
    if (!ohost.empty()) {
        return "server:\n    do-not-query-localhost: no\n" + render_tls_pinning_server_options(pin) +
               "forward-zone:\n    name: \".\"\n    forward-tls-upstream: yes\n    forward-addr: " + std::string(ohost) + "\n";
    }
    ForwardPlan plan;
    plan.root_dot_upstreams = {"1.1.1.1@853#cloudflare-dns.com", "9.9.9.9@853#dns.quad9.net"};
    plan.disable_ipv6 = disable_v6; plan.emit_aaaa_block = false; plan.tls_cert_bundle = pin.resolved_cert_bundle_path;
    std::string cfg = render_forward_config(plan);
    const std::string pin_opts = render_tls_pinning_server_options(pin);
    if (pin.resolved_cert_bundle_path.empty() && !pin_opts.empty())
        if (const auto pos = cfg.find("server:\n"); pos != std::string::npos) cfg.insert(pos + 8U, pin_opts);
    return cfg;
}
std::vector<std::uint8_t> build_wire_query(std::string_view qname, int qtype) noexcept {
    if (qname.empty() || qtype <= 0 || qtype > 65535) return {};
    while (qname.size() > 1 && qname.back() == '.') qname.remove_suffix(1);
    std::vector<std::uint8_t> q{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    for (std::size_t pos = 0; qname != "." && pos < qname.size();) {
        const auto dot = qname.find('.', pos), end = (dot == std::string_view::npos) ? qname.size() : dot, len = end - pos;
        if (len == 0 || len > 63 || q.size() + 6U + len > 512U) return {};
        q.push_back(static_cast<std::uint8_t>(len));
        q.insert(q.end(), qname.begin() + static_cast<std::ptrdiff_t>(pos), qname.begin() + static_cast<std::ptrdiff_t>(end));
        pos = end + 1U;
    }
    q.insert(q.end(), {0, static_cast<std::uint8_t>((qtype >> 8) & 0xFF), static_cast<std::uint8_t>(qtype & 0xFF), 0, 1});
    return q;
}
std::unique_ptr<UnboundEventContext> setup_unbound_ctx(
    EventLoop& loop, CacheProfile prof, bool disable_v6, JniProtectFd& prot, std::uint64_t nh,
    const TlsPinningResult& pin, const std::string& sdir, const std::string& rk, bool enforce_dnssec, std::string_view ohost) noexcept {
    auto ctx = std::make_unique<UnboundEventContext>(loop, prof, disable_v6, ProtectMode::DirectProtected, &prot, nh ? nh : 1ULL);
    GuardConfig gcfg; gcfg.disable_ipv6 = disable_v6;
    if (!ctx->ok() || !ctx->configure_from_text(build_ub_cfg(pin, disable_v6, ohost), sdir) ||
        (enforce_dnssec && !apply_dnssec_to_context(*ctx, DnssecState::Enforcing, rk)) || !apply_unbound_guards(*ctx, gcfg)) return nullptr;
    return ctx;
}
struct WireWait { std::mutex mu; std::condition_variable cv; bool done{false}, cancelled{false}; std::vector<std::uint8_t> rep; };
struct TunnelLoopState {
    std::mutex mu;
    std::unique_ptr<UnboundEventContext> ctx;
    std::unique_ptr<AsyncDnsFront> front;
    bool init_done{false}, destroyed{false};
};
struct ResolverSession {
    std::string state_dir, root_key_path, tls_bundle_path, pinning_label{"none"}, dnssec_label{"disabled"};
    bool disable_ipv6{true}, compact_cache{false}, init_done{false}, shutting_down{false}, loop_exited{false}; int init_rc{0};
    JniProtectFd protect_fd{0, true};
    std::mutex mu; std::condition_variable cv;
    std::vector<std::weak_ptr<WireWait>> waiters;
    std::weak_ptr<TunnelLoopState> tunnel_loop_state;
    std::unique_ptr<EventLoop> loop; std::unique_ptr<UnboundEventContext> ctx; std::unique_ptr<AsyncDnsFront> front; std::thread thread;
};
std::mutex g_state_mu;
std::shared_ptr<ResolverSession> g_session;
void shutdown_session() noexcept {
    std::shared_ptr<ResolverSession> s;
    { std::lock_guard<std::mutex> lk(g_state_mu); s = std::move(g_session); }
    if (!s) return;
    std::vector<std::weak_ptr<WireWait>> ws;
    {
        std::lock_guard<std::mutex> lk(s->mu);
        s->shutting_down = true;
        ws = std::move(s->waiters);
        if (s->loop) s->loop->stop();
    }
    s->cv.notify_all();
    for (const auto& wp : ws) if (auto w = wp.lock()) { { std::lock_guard<std::mutex> lk(w->mu); w->cancelled = true; } w->cv.notify_all(); }
    if (s->thread.joinable()) s->thread.join();
}
std::string build_tunnel_ub_cfg(const TlsPinningResult& pin, bool disable_v6, std::string_view tunnel_dns, bool* out_use_tls = nullptr) noexcept {
    std::vector<std::string> dot_addrs, plain_addrs;
    auto trim = [](std::string_view sv) {
        while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) sv.remove_prefix(1);
        while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) sv.remove_suffix(1);
        return sv;
    };
    for (std::size_t p = 0; p < tunnel_dns.size();) {
        const std::size_t comma = tunnel_dns.find(',', p);
        const std::string_view tok = trim((comma == std::string_view::npos) ? tunnel_dns.substr(p) : tunnel_dns.substr(p, comma - p));
        p = (comma == std::string_view::npos) ? tunnel_dns.size() : (comma + 1U);
        if (tok.empty() || tok.size() > 256U) continue;
        in_addr a4{};
        if (tok.find('@') == std::string_view::npos && tok.find('#') == std::string_view::npos &&
            tok.find(':') == std::string_view::npos && ::inet_pton(AF_INET, std::string(tok).c_str(), &a4) == 1) {
            plain_addrs.push_back(std::string(tok) + "@53");
        } else if (auto u = parse_upstream_spec(tok)) {
            if (u->is_dot()) dot_addrs.push_back(u->to_unbound_addr());
            else plain_addrs.push_back(u->ip + "@" + std::to_string(u->port.value_or(53U)));
        }
    }
    const bool use_tls = !dot_addrs.empty() || plain_addrs.empty();
    if (out_use_tls) *out_use_tls = use_tls;
    if (dot_addrs.empty() && plain_addrs.empty()) dot_addrs.push_back("1.1.1.1@853#cloudflare-dns.com");
    const auto& addrs = use_tls ? dot_addrs : plain_addrs;
    std::string cfg = "server:\n";
    if (disable_v6) cfg += "    do-ip6: no\n";
    cfg += "    local-zone: \"use-application-dns.net.\" always_nxdomain\n";
    if (use_tls) cfg += render_tls_pinning_server_options(pin);
    cfg += "forward-zone:\n    name: \".\"\n    forward-first: no\n";
    if (use_tls) cfg += "    forward-tls-upstream: yes\n";
    for (const auto& a : addrs) cfg += "    forward-addr: " + a + "\n";
    return cfg;
}
class SplitUpstreamResolver final : public awgcore::ports::IAsyncResolver {
public:
    SplitUpstreamResolver(awgcore::ports::IAsyncResolver& tunnel_upstream,
                          awgcore::ports::IAsyncResolver* direct_upstream,
                          awgcore::service::MutablePolicyDecider* policy) noexcept
        : tunnel_(tunnel_upstream), direct_(direct_upstream), policy_(policy) {}
    bool resolve_wire_async(std::span<const std::uint8_t> query, WireCb cb) noexcept override {
        if (!direct_ || !policy_) return tunnel_.resolve_wire_async(query, std::move(cb));
        const auto qv = awgcore::resolver::parse_dns_query(query);
        if (!qv.has_value() || !policy_->should_resolve_direct(qv->qname)) {
            return tunnel_.resolve_wire_async(query, std::move(cb));
        }
        std::vector<std::uint8_t> qcopy(query.begin(), query.end());
        auto cb_ptr = std::make_shared<WireCb>(std::move(cb));
        auto once = std::make_shared<std::atomic<bool>>(false);
        auto deliver = [cb_ptr, once](std::vector<std::uint8_t> r) {
            if (!once->exchange(true, std::memory_order_acq_rel) && *cb_ptr) (*cb_ptr)(std::move(r));
        };
        std::weak_ptr<int> weak = alive_;
        const bool ok = direct_->resolve_wire_async(
            query, [weak, this, qcopy = std::move(qcopy), deliver](std::vector<std::uint8_t> rep) mutable {
                if (weak.expired()) { deliver(std::move(rep)); return; }
                const bool ok_rcode = rep.size() >= 12U && ((rep[3] & 0x0FU) == 0U || (rep[3] & 0x0FU) == 3U);
                if (!ok_rcode) {
                    if (!tunnel_.resolve_wire_async(qcopy, deliver)) deliver({});
                    return;
                }
                deliver(std::move(rep));
            });
        return ok ? true : tunnel_.resolve_wire_async(query, deliver);
    }
private:
    awgcore::ports::IAsyncResolver& tunnel_;
    awgcore::ports::IAsyncResolver* direct_{nullptr};
    awgcore::service::MutablePolicyDecider* policy_{nullptr};
    std::shared_ptr<int> alive_{std::make_shared<int>(1)};
};
class TunnelScopedResolver final : public awgcore::ports::IAsyncResolver {
public:
    TunnelScopedResolver(std::shared_ptr<ResolverSession> sp, std::shared_ptr<TunnelLoopState> st,
                         std::unique_ptr<CrossLoopAsyncResolver> cross,
                         std::unique_ptr<CrossLoopAsyncResolver> direct_cross,
                         std::unique_ptr<SplitUpstreamResolver> split_upstream,
                         std::unique_ptr<awgcore::service::FilteredAsyncResolver> filtered) noexcept
        : sp_(std::move(sp)), st_(std::move(st)), cross_(std::move(cross)),
          direct_cross_(std::move(direct_cross)), split_upstream_(std::move(split_upstream)),
          filtered_(std::move(filtered)) {}
    ~TunnelScopedResolver() override {
        filtered_.reset();
        split_upstream_.reset();
        direct_cross_.reset();
        cross_.reset();
        if (st_ && sp_) {
            std::unique_lock<std::mutex> lk(sp_->mu);
            if (!sp_->shutting_down && sp_->loop && !sp_->loop_exited) {
                if (sp_->loop->on_loop_thread()) {
                    std::lock_guard<std::mutex> tlk(st_->mu);
                    st_->front.reset(); st_->ctx.reset(); st_->destroyed = true;
                } else {
                    auto st = st_; auto sp = sp_;
                    if (sp_->loop->post([st, sp]() {
                            { std::lock_guard<std::mutex> tlk(st->mu); st->front.reset(); st->ctx.reset(); }
                            { std::lock_guard<std::mutex> slk(sp->mu); st->destroyed = true; }
                            sp->cv.notify_all();
                        })) {
                        sp_->cv.wait(lk, [&] { return st_->destroyed || sp_->loop_exited; });
                    }
                }
            }
        }
        if (st_) { std::lock_guard<std::mutex> tlk(st_->mu); st_->front.reset(); st_->ctx.reset(); st_->destroyed = true; }
    }
    bool resolve_wire_async(std::span<const std::uint8_t> query, WireCb cb) noexcept override {
        return filtered_ && filtered_->resolve_wire_async(query, std::move(cb));
    }
private:
    std::shared_ptr<ResolverSession> sp_;
    std::shared_ptr<TunnelLoopState> st_;
    std::unique_ptr<CrossLoopAsyncResolver> cross_;
    std::unique_ptr<CrossLoopAsyncResolver> direct_cross_;
    std::unique_ptr<SplitUpstreamResolver> split_upstream_;
    std::unique_ptr<awgcore::service::FilteredAsyncResolver> filtered_;
};
}  // namespace
#endif

extern "C" {

JNIEXPORT jint JNICALL AWG_JNI(nativeImportProfile)(JNIEnv* env, jobject, jstring input, jstring hint) {
    if (!input || !hint || env->GetStringLength(input) > 4 * 1024 * 1024 ||
        env->GetStringLength(hint) > 1024) return -1;

    // JNI modified UTF-8 cannot represent supplementary characters as standard UTF-8.
    const auto cls = env->GetObjectClass(input);
    if (!cls) return -1;
    const auto encode = env->GetMethodID(cls, "getBytes", "(Ljava/lang/String;)[B");
    if (!encode) return -1;
    const auto charset = env->NewStringUTF("UTF-8");
    if (!charset) return -1;
    const auto bytes = static_cast<jbyteArray>(env->CallObjectMethod(input, encode, charset));
    if (env->ExceptionCheck() || !bytes) return -1;
    const auto length = env->GetArrayLength(bytes);
    if (length <= 0 || length > 4 * 1024 * 1024) return -1;
    std::string text(static_cast<std::size_t>(length), 0);
    env->GetByteArrayRegion(bytes, 0, length, reinterpret_cast<jbyte*>(text.data()));
    if (env->ExceptionCheck()) return -1;
    const char* name = env->GetStringUTFChars(hint, nullptr);
    if (!name) return -1;
    const auto profile = awgcore::awg::import_profile_auto(text, name, {.awg_go_cps_strict = true});
    env->ReleaseStringUTFChars(hint, name);
    return profile ? static_cast<jint>(profile.value.peers.size()) : -1;
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeProfileToUapi)(JNIEnv* env, jobject, jstring input, jstring hint) {
    if (!input || !hint || env->GetStringLength(input) > 4 * 1024 * 1024 ||
        env->GetStringLength(hint) > 1024 || env->GetStringUTFLength(hint) > 1024) return nullptr;

    // JNI modified UTF-8 cannot represent supplementary characters as standard UTF-8.
    const auto cls = env->GetObjectClass(input);
    if (!cls) return nullptr;
    const auto encode = env->GetMethodID(cls, "getBytes", "(Ljava/lang/String;)[B");
    env->DeleteLocalRef(cls);
    if (!encode) return nullptr;
    const auto charset = env->NewStringUTF("UTF-8");
    if (!charset) return nullptr;
    const auto bytes = static_cast<jbyteArray>(env->CallObjectMethod(input, encode, charset));
    env->DeleteLocalRef(charset);
    if (env->ExceptionCheck() || !bytes) {
        if (bytes) env->DeleteLocalRef(bytes);
        return nullptr;
    }
    const auto length = env->GetArrayLength(bytes);
    if (length <= 0 || length > 4 * 1024 * 1024) {
        env->DeleteLocalRef(bytes);
        return nullptr;
    }
    std::string text(static_cast<std::size_t>(length), 0);
    env->GetByteArrayRegion(bytes, 0, length, reinterpret_cast<jbyte*>(text.data()));
    env->DeleteLocalRef(bytes);
    if (env->ExceptionCheck()) {
        awgcore::gateway::secure_clear(text);
        return nullptr;
    }
    const char* name = env->GetStringUTFChars(hint, nullptr);
    if (!name) {
        awgcore::gateway::secure_clear(text);
        return nullptr;
    }
    auto profile = awgcore::awg::import_profile_auto(text, name, {.awg_go_cps_strict = true});
    env->ReleaseStringUTFChars(hint, name);
    awgcore::gateway::secure_clear(text);
    if (!profile) return nullptr;

    auto uapi_res = awgcore::awg::to_awg_device_uapi(profile.value);
    awgcore::gateway::secure_clear(profile.value.interface.private_key);
    for (auto& peer : profile.value.peers) {
        if (peer.preshared_key) awgcore::gateway::secure_clear(*peer.preshared_key);
    }
    if (!uapi_res) return nullptr;

    std::string uapi = awgcore::awg::serialize_uapi(uapi_res.value);
    awgcore::gateway::secure_clear(uapi_res.value.private_key_hex);
    awgcore::gateway::secure_clear(uapi_res.value.header_protection_key_hex);
    for (auto& peer : uapi_res.value.peers) {
        awgcore::gateway::secure_clear(peer.preshared_key_hex);
    }
    jstring out = env->NewStringUTF(uapi.c_str());
    awgcore::gateway::secure_clear(uapi);
    return out;
}

JNIEXPORT jbyteArray JNICALL AWG_JNI(nativeDecodeQrRgba)(JNIEnv* env, jobject, jbyteArray pixels,
                                                        jint width, jint height) {
    using awgcore::awg::kMaxQrImageDim;
    if (!pixels || width <= 0 || height <= 0 ||
        width > kMaxQrImageDim || height > kMaxQrImageDim) return nullptr;
    const auto length = env->GetArrayLength(pixels);
    const std::size_t expected = static_cast<std::size_t>(width) * static_cast<std::size_t>(height) * 4U;
    if (length < 0 || static_cast<std::size_t>(length) != expected) return nullptr;
    std::vector<std::uint8_t> rgba(static_cast<std::size_t>(length));
    env->GetByteArrayRegion(pixels, 0, length, reinterpret_cast<jbyte*>(rgba.data()));
    if (env->ExceptionCheck()) return nullptr;
    auto decoded = awgcore::awg::decode_qr_rgba(rgba, width, height);
    if (!decoded) return nullptr;
    const auto size = static_cast<jsize>(decoded.value.size());
    const auto result = env->NewByteArray(size);
    if (result) env->SetByteArrayRegion(result, 0, size, reinterpret_cast<const jbyte*>(decoded.value.data()));
    awgcore::gateway::secure_clear(decoded.value);
    return result;
}

JNIEXPORT jbyteArray JNICALL AWG_JNI(nativeDecodeQrLuma)(JNIEnv* env, jclass, jbyteArray luma,
                                                        jint width, jint height, jint row_stride) {
    using awgcore::awg::kMaxQrImageDim;
    if (!luma || width <= 0 || height <= 0 ||
        width > kMaxQrImageDim || height > kMaxQrImageDim || row_stride < width) return nullptr;
    const auto length = env->GetArrayLength(luma);
    const std::size_t required = static_cast<std::size_t>(height - 1) * static_cast<std::size_t>(row_stride) +
        static_cast<std::size_t>(width);
    if (length < 0 || static_cast<std::size_t>(length) < required) return nullptr;
    std::vector<std::uint8_t> gray(static_cast<std::size_t>(width) * static_cast<std::size_t>(height));
    for (jint y = 0; y < height; ++y) {
        const jint src_off = y * row_stride;
        env->GetByteArrayRegion(luma, src_off, width,
                                reinterpret_cast<jbyte*>(gray.data() + static_cast<std::size_t>(y) * static_cast<std::size_t>(width)));
        if (env->ExceptionCheck()) {
            std::fill(gray.begin(), gray.end(), std::uint8_t{0});
            return nullptr;
        }
    }
    auto decoded = awgcore::awg::decode_qr_luma(gray, width, height);
    std::fill(gray.begin(), gray.end(), std::uint8_t{0});
    if (!decoded) return nullptr;
    const auto size = static_cast<jsize>(decoded.value.size());
    const auto result = env->NewByteArray(size);
    if (result) env->SetByteArrayRegion(result, 0, size, reinterpret_cast<const jbyte*>(decoded.value.data()));
    awgcore::gateway::secure_clear(decoded.value);
    return result;
}

JNIEXPORT jstring JNICALL AWG_JNI(nativePolicyReplay)(JNIEnv* env, jclass) {
#ifdef AWG_POLICY_REPLAY
    const auto result = awgcore::parity::replay();
    return env->NewStringUTF(result.c_str());
#else
    return env->NewStringUTF("unavailable");
#endif
}

JNIEXPORT jint JNICALL AWG_JNI(nativeAbiVersion)(JNIEnv*, jclass) {
    return static_cast<jint>(awgbridge_abi_version());
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeHealthCheck)(JNIEnv* env, jclass) {
    char* msg = awgbridge_health_check();
    if (msg == nullptr) {
        return env->NewStringUTF("err:null");
    }
    jstring out = env->NewStringUTF(msg);
    awgbridge_free_str(msg);
    return out;
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeProbeLatenciesJson)(
    JNIEnv* env, jclass, jstring targetsJson, jlong netHandle) {
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    bool ok = false;
    const std::string req = to_utf8_str(env, targetsJson, 64U * 1024U, &ok);
    if (!ok || req.empty()) return to_jstring_utf8(env, "{\"results\":{}}");
    const std::uint64_t nh = netHandle > 0 ? static_cast<std::uint64_t>(netHandle) : g_current_net_handle.load(std::memory_order_acquire);
    JniProtectFd prot(nh, nh == 0ULL, awgcore::jni_rt::is_tunnel_active());
    awgcore::net::HostResolveFn res_fn;
#ifdef AWG_HAS_RESOLVER
    res_fn = [](std::string_view host, std::uint64_t net_h) -> std::string {
        const std::uint64_t resolve_handle = awgcore::jni_rt::is_tunnel_active() ? 0ULL : net_h;
        const auto ips = android_resolve_for_net(host, true, resolve_handle);
        return ips.empty() ? std::string{} : ips.front();
    };
#endif
    return to_jstring_utf8(env, awgcore::net::probe_latencies_json(req, prot, nh, g_posix_clock, 1600, std::move(res_fn)));
}

JNIEXPORT jint JNICALL AWG_JNI(nativeProbeSetSockNetwork)(JNIEnv*, jclass, jlong netHandle) {
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -static_cast<jint>(errno != 0 ? errno : 1);
    }
    const int rc = android_setsocknetwork(static_cast<net_handle_t>(netHandle), fd);
    const int out = (rc == 0) ? 0 : -((errno != 0) ? errno : 1);
    close(fd);
    return static_cast<jint>(out);
}

JNIEXPORT void JNICALL AWG_JNI(nativeSetProtectCallback)(JNIEnv* env, jclass, jobject protector) {
    pthread_mutex_lock(&g_prot_mu);
    if (!g_jvm && env) env->GetJavaVM(&g_jvm);
    if (g_protector && env) env->DeleteGlobalRef(g_protector);
    g_protector = nullptr; g_protect_mid = nullptr;
    if (protector && env) {
        jclass cls = env->GetObjectClass(protector);
        jmethodID mid = cls ? env->GetMethodID(cls, "protect", "(I)Z") : nullptr;
        if (cls) env->DeleteLocalRef(cls);
        if (mid) { g_protector = env->NewGlobalRef(protector); g_protect_mid = mid; }
    }
    pthread_mutex_unlock(&g_prot_mu);
}

JNIEXPORT jint JNICALL AWG_JNI(nativeAwgCreateSession)(JNIEnv* env, jclass, jstring uapiStr, jlong netHandle) {
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    const std::string uapi = to_std_str(env, uapiStr);
    if (uapi.empty()) return -EINVAL;
    const std::uint64_t nh = netHandle > 0 ? static_cast<std::uint64_t>(netHandle) : 0ULL;
    std::lock_guard<std::mutex> lk(g_awg_mu);
    if (g_awg_iface) { g_awg_iface->down(); g_awg_iface.reset(); }
    g_awg_protect = std::make_unique<JniProtectFd>(nh, nh == 0);
    g_awg_iface = std::make_unique<awgcore::awg::GoAwgIface>(make_awg_bridge_api(), *g_awg_protect, nh, 1280U);
    g_awg_wd = {};
    if (!g_awg_iface->set_uapi(uapi) || !g_awg_iface->up()) {
        g_awg_iface.reset();
        g_awg_protect.reset();
        return -EIO;
    }
    return 0;
}

JNIEXPORT void JNICALL AWG_JNI(nativeAwgTeardown)(JNIEnv*, jclass) {
    std::lock_guard<std::mutex> lk(g_awg_mu);
    if (g_awg_iface) { g_awg_iface->down(); g_awg_iface.reset(); }
    g_awg_protect.reset();
    g_awg_wd = {};
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeAwgProbeSendPayload)(JNIEnv* env, jclass, jstring specStr, jlong netHandle) {
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    const std::string raw = to_std_str(env, specStr);
    awgcore::awg::SendPayloadStep step;
    std::size_t pos = 0;
    while (pos < raw.size()) {
        const auto nl = raw.find('\n', pos);
        const std::string_view line = (nl == std::string::npos) ? std::string_view(raw).substr(pos)
                                                                : std::string_view(raw).substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? raw.size() : nl + 1U;
        const auto eq = line.find('=');
        if (eq == std::string_view::npos) continue;
        const auto k = line.substr(0, eq), v = line.substr(eq + 1U);
        if (k == "protocol") step.protocol = std::string(v);
        else if (k == "ip") step.resolved_ip = std::string(v);
        else if (k == "port") {
            unsigned p = 0;
            if (std::from_chars(v.data(), v.data() + v.size(), p).ec == std::errc{} && p <= 65535U) step.port = static_cast<std::uint16_t>(p);
        } else if (k == "timeout_ms") {
            std::uint32_t t = 0;
            if (std::from_chars(v.data(), v.data() + v.size(), t).ec == std::errc{}) step.timeout_ms = t;
        } else if (k == "payload") step.payload_expr = std::string(v);
        else if (k == "expected") step.expected_response_expr = std::string(v);
    }
    const std::uint64_t nh = netHandle > 0 ? static_cast<std::uint64_t>(netHandle) : 0ULL;
    const bool is_lo = (step.resolved_ip.rfind("127.", 0) == 0 || step.resolved_ip == "::1");
    JniProtectFd prot(nh, is_lo || nh == 0, true);
    OsRng rng;
    PosixClock clk;
    std::string err;
    const bool ok = awgcore::awg::execute_send_payload_step(step, prot, rng, clk, nh, err);
    const std::string json = std::string("{\"ok\":") + (ok ? "true" : "false") +
        ",\"protected_fds\":" + std::to_string(prot.protected_fds.load(std::memory_order_relaxed)) +
        ",\"error\":\"" + err + "\"}";
    return env->NewStringUTF(json.c_str());
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeAwgWatchdogStatusJson)(JNIEnv* env, jclass) {
    bool active = false;
    awgcore::ports::IfaceStats st{};
    if (!awgcore::jni_rt::watchdog_stats(active, st)) {
        std::lock_guard<std::mutex> lk(g_awg_mu);
        active = g_awg_iface != nullptr;
        if (active) (void)g_awg_iface->stats(st);
    }
    const bool has_handshake = active && (st.last_handshake_epoch_s > 0);
    const char* state_str = !active ? "down" : (has_handshake ? "in_path" : "handshaking");
    const std::string json = std::string("{\"ok\":true,\"active\":") + (active ? "true" : "false") +
        ",\"tx_bytes\":" + std::to_string(st.tx_bytes) + ",\"rx_bytes\":" + std::to_string(st.rx_bytes) +
        ",\"last_handshake_epoch_s\":" + std::to_string(st.last_handshake_epoch_s) +
        ",\"last_handshake_s\":" + std::to_string(st.last_handshake_epoch_s) +
        ",\"vpn_path_state\":\"" + state_str + "\",\"carrier_ru_allowlist\":false}";
    return env->NewStringUTF(json.c_str());
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeAwgWatchdogSelfTest)(JNIEnv* env, jclass, jstring privHex, jstring peerPubHex) {
    struct StepClock final : awgcore::ports::IClock {
        std::int64_t m{1000}, b{1000};
        std::int64_t monotonic_ms() const noexcept override { return m; }
        std::int64_t boottime_ms() const noexcept override { return b; }
    } clk;
    awgcore::awg::WatchdogCounters wd;
    bool doze_ok = (awgcore::awg::evaluate_watchdog_tick(wd, 100, 100, false, clk, 2) == awgcore::awg::WatchdogDecision::Continue);
    clk.m += 1000; clk.b += 1000;
    doze_ok = doze_ok && (awgcore::awg::evaluate_watchdog_tick(wd, 200, 100, false, clk, 2) == awgcore::awg::WatchdogDecision::Continue);
    clk.m += 1000; clk.b += 7000;
    doze_ok = doze_ok && (awgcore::awg::evaluate_watchdog_tick(wd, 300, 100, false, clk, 2) == awgcore::awg::WatchdogDecision::Continue) && (wd.unanswered_tx_ticks == 0U);
    clk.m += 1000; clk.b += 1000;
    bool stale_ok = (awgcore::awg::evaluate_watchdog_tick(wd, 400, 100, false, clk, 2) == awgcore::awg::WatchdogDecision::Continue);
    clk.m += 1000; clk.b += 1000;
    stale_ok = stale_ok && (awgcore::awg::evaluate_watchdog_tick(wd, 500, 100, false, clk, 2) == awgcore::awg::WatchdogDecision::FailStale);

    awgcore::awg::AwgDeviceUapi dev;
    dev.private_key_hex = to_std_str(env, privHex);
    awgcore::awg::AwgPeerUapi peer;
    peer.public_key_hex = to_std_str(env, peerPubHex);
    peer.endpoint = "127.0.0.1:51820";
    peer.persistent_keepalive = 0U;
    peer.allowed_ips = {"0.0.0.0/0"};
    dev.peers.push_back(peer);

    JniProtectFd pf(0ULL, true, true);
    awgcore::awg::GoAwgIface iface(make_awg_bridge_api(), pf, 0ULL, 1280U);
    awgcore::awg::ZeroKeepaliveKickState ka{0U, false, false};
    const auto k1 = awgcore::awg::evaluate_zero_keepalive_kick(ka, false);
    const auto k0 = awgcore::awg::evaluate_zero_keepalive_kick(ka, true);
    std::string u1, u0;
    bool ka_ok = k1 == 1U && k0 == 0U && iface.set_uapi(awgcore::awg::serialize_uapi(dev)) && iface.up() &&
                 iface.set_uapi(awgcore::awg::build_keepalive_update_uapi(peer.public_key_hex, *k1)) && iface.get_uapi(u1) &&
                 u1.find("persistent_keepalive_interval=1") != std::string::npos &&
                 iface.set_uapi(awgcore::awg::build_keepalive_update_uapi(peer.public_key_hex, *k0)) && iface.get_uapi(u0) &&
                 u0.find("persistent_keepalive_interval=") == std::string::npos;
    const int prot_fds = pf.protected_fds.load(std::memory_order_relaxed);
    const bool prot_ok = prot_fds >= 1;
    const bool teardown_ok = stale_ok && iface.down();
    const std::string json = std::string("{\"ok\":") + ((doze_ok && teardown_ok && ka_ok && prot_ok) ? "true" : "false") +
        ",\"doze_survived\":" + (doze_ok ? "true" : "false") +
        ",\"stale_teardown\":" + (teardown_ok ? "true" : "false") +
        ",\"keepalive_restored\":" + (ka_ok ? "true" : "false") +
        ",\"protected_fds\":" + std::to_string(prot_fds) + "}";
    return env->NewStringUTF(json.c_str());
}

#ifdef AWG_HAS_RESOLVER

JNIEXPORT jint JNICALL AWG_JNI(nativeResolverInit)(
    JNIEnv* env, jclass, jstring stateDir, jstring rootKeyPath, jstring tlsBundlePath, jboolean disableIpv6, jboolean compactCache) {
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    shutdown_session();
    const std::string sdir = to_std_str(env, stateDir), tbundle = to_std_str(env, tlsBundlePath);
    if (sdir.empty()) return -EINVAL;
    std::string rk = to_std_str(env, rootKeyPath); if (rk.empty()) rk = sdir + "/root.key";
    if (!RootKeyManager::ensure_initialized(kDefaultRootKeyDs, rk)) return -EACCES;
    const TlsPinningResult pin = resolve_with_pinning(sdir, tbundle); if (!pin.ok) return -EINVAL;
    auto s = std::make_shared<ResolverSession>();
    s->state_dir = sdir; s->root_key_path = rk; s->tls_bundle_path = tbundle;
    s->disable_ipv6 = (disableIpv6 == JNI_TRUE); s->compact_cache = (compactCache == JNI_TRUE);
    s->pinning_label = pin.mode_label; s->dnssec_label = std::string(status_label(DnssecState::Enforcing));
    s->thread = std::thread([s, pin]() {
        auto loop = std::make_unique<EventLoop>();
        const auto prof = s->compact_cache ? CacheProfile::PrimaryCompact2m4m : CacheProfile::Primary4m8m;
        const std::uint64_t nh = g_current_net_handle.load(std::memory_order_acquire);
        s->protect_fd.update_net_handle(nh);
        auto ctx = loop->ok() ? setup_unbound_ctx(*loop, prof, s->disable_ipv6, s->protect_fd, nh, pin, s->state_dir, s->root_key_path, true, "") : nullptr;
        bool enter_loop = false;
        if (ctx) {
            std::lock_guard<std::mutex> lk(s->mu);
            s->front = std::make_unique<AsyncDnsFront>(*ctx);
            s->ctx = std::move(ctx);
            s->loop = std::move(loop);
            enter_loop = s->loop->post([s]() {
                { std::lock_guard<std::mutex> lk(s->mu); s->init_rc = 0; s->init_done = true; }
                s->cv.notify_all();
            });
            if (!enter_loop) { s->front.reset(); s->ctx.reset(); s->loop.reset(); }
        }
        if (!enter_loop) {
            { std::lock_guard<std::mutex> lk(s->mu); s->init_rc = -EIO; s->init_done = true; }
            s->cv.notify_all();
            return;
        }
        s->loop->run_until_stopped();
        std::shared_ptr<TunnelLoopState> tls;
        { std::lock_guard<std::mutex> lk(s->mu); tls = s->tunnel_loop_state.lock(); s->tunnel_loop_state.reset(); }
        if (tls) { std::lock_guard<std::mutex> tlk(tls->mu); tls->front.reset(); tls->ctx.reset(); }
        {
            std::lock_guard<std::mutex> lk(s->mu);
            s->loop_exited = true;
            if (tls) tls->destroyed = true;
            s->waiters.clear(); s->front.reset(); s->ctx.reset(); s->loop.reset();
        }
        s->cv.notify_all();
    });
    { std::unique_lock<std::mutex> lk(s->mu); s->cv.wait(lk, [&] { return s->init_done; }); }
    if (s->init_rc != 0) { if (s->thread.joinable()) s->thread.join(); return static_cast<jint>(s->init_rc); }
    { std::lock_guard<std::mutex> lk(g_state_mu); g_session = std::move(s); }
    return 0;
}

JNIEXPORT jbyteArray JNICALL AWG_JNI(nativeResolverResolveWire)(JNIEnv* env, jclass, jbyteArray queryWire) {
    if (!queryWire) return vec_to_jbytes(env, {});
    const jsize n = env->GetArrayLength(queryWire);
    std::vector<std::uint8_t> query(static_cast<std::size_t>(n > 0 ? n : 0));
    if (n > 0) env->GetByteArrayRegion(queryWire, 0, n, reinterpret_cast<jbyte*>(query.data()));
    std::shared_ptr<ResolverSession> s; { std::lock_guard<std::mutex> lk(g_state_mu); s = g_session; }
    if (!s || query.size() < 12U) return vec_to_jbytes(env, make_dns_error_reply(query, 2));
    auto w = std::make_shared<WireWait>();
    bool posted = false;
    {
        std::lock_guard<std::mutex> lk(s->mu);
        if (!s->shutting_down && s->loop && s->front) {
            std::erase_if(s->waiters, [](const auto& wp) { return wp.expired(); });
            s->waiters.push_back(w);
            posted = s->loop->post([s, w, query]() {
                AsyncDnsFront* front = nullptr;
                { std::lock_guard<std::mutex> lk(s->mu); if (!s->shutting_down) front = s->front.get(); }
                if (!front) { { std::lock_guard<std::mutex> lk(w->mu); w->rep = make_dns_error_reply(query, 2); w->done = true; } w->cv.notify_all(); return; }
                front->resolve_wire_async(query, [w](std::vector<std::uint8_t> r) { { std::lock_guard<std::mutex> lk(w->mu); w->rep = std::move(r); w->done = true; } w->cv.notify_all(); });
            });
        }
    }
    if (!posted) return vec_to_jbytes(env, make_dns_error_reply(query, 2));
    std::unique_lock<std::mutex> lk(w->mu);
    w->cv.wait_for(lk, std::chrono::seconds(12), [&] { return w->done || w->cancelled; });
    return vec_to_jbytes(env, w->done && !w->rep.empty() ? w->rep : make_dns_error_reply(query, 2));
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeResolverQueryForTest)(
    JNIEnv* env, jclass, jstring qname, jint qtype, jlong netHandle, jstring overrideBundle, jstring overrideHostPort) {
    const std::string qn = to_std_str(env, qname), obundle = to_std_str(env, overrideBundle), ohost = to_std_str(env, overrideHostPort);
    std::string sdir, rk_path, active_bundle; bool disable_v6 = true;
    { std::lock_guard<std::mutex> lk(g_state_mu); if (g_session) { sdir = g_session->state_dir; rk_path = g_session->root_key_path; active_bundle = g_session->tls_bundle_path; disable_v6 = g_session->disable_ipv6; } }
    if (sdir.empty()) { const auto sl = obundle.rfind('/'); if (sl != std::string::npos && sl > 0) sdir = obundle.substr(0, sl); }
    const bool enforce_dnssec = ohost.empty(), is_lo = (ohost.rfind("127.", 0) == 0 || ohost.rfind("[::1]", 0) == 0);
    const std::string eff_bundle = !obundle.empty() ? obundle : (ohost.empty() ? active_bundle : std::string{});
    const TlsPinningResult pin = resolve_with_pinning(sdir, eff_bundle);
    const auto qwire = build_wire_query(qn, static_cast<int>(qtype));
    const std::uint64_t nh = netHandle > 0 ? static_cast<std::uint64_t>(netHandle) : 0ULL;
    JniProtectFd prot(nh, is_lo || netHandle == 0);
    bool ok = false; int rcode = 2, ancount = 0;
    if (!sdir.empty() && pin.ok && !qwire.empty()) {
        if (rk_path.empty()) rk_path = sdir + "/root.key";
        EventLoop loop;
        if ((!enforce_dnssec || RootKeyManager::ensure_initialized(kDefaultRootKeyDs, rk_path)) && loop.ok()) {
            if (auto ctx = setup_unbound_ctx(loop, CacheProfile::Secondary256k512k, disable_v6, prot, nh, pin, sdir, rk_path, enforce_dnssec, ohost)) {
                AsyncDnsFront front(*ctx); std::mutex wmu; std::condition_variable wcv; bool done = false; std::vector<std::uint8_t> reply;
                loop.post([&]() { front.resolve_wire_async(qwire, [&](std::vector<std::uint8_t> r) { { std::lock_guard<std::mutex> lk(wmu); reply = std::move(r); done = true; } wcv.notify_all(); loop.stop(); }); });
                std::thread wd([&]() { std::unique_lock<std::mutex> lk(wmu); if (!wcv.wait_for(lk, std::chrono::seconds(8), [&] { return done; })) loop.stop(); });
                loop.run_until_stopped(); wd.join();
                if (done && reply.size() >= 12U) { ok = true; rcode = static_cast<int>(reply[3] & 0x0FU); ancount = (static_cast<int>(reply[6]) << 8) | static_cast<int>(reply[7]); }
            }
        }
    }
    const std::string json = std::string("{\"ok\":") + (ok ? "true" : "false") + ",\"rcode\":" + std::to_string(rcode) +
        ",\"ancount\":" + std::to_string(ancount) + ",\"pinning\":\"" + (pin.mode_label.empty() ? "none" : pin.mode_label) +
        "\",\"dnssec\":\"" + (enforce_dnssec ? "enforcing" : "disabled") + "\",\"protected_fds\":" +
        std::to_string(prot.protected_fds.load(std::memory_order_relaxed)) + ",\"setsocknetwork_skipped\":" +
        (prot.skipped_net.load(std::memory_order_relaxed) ? "true" : "false") + "}";
    return env->NewStringUTF(json.c_str());
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeResolverStatusJson)(JNIEnv* env, jclass) {
    std::lock_guard<std::mutex> lk(g_state_mu);
    if (!g_session) return env->NewStringUTF("{\"initialized\":false,\"pinning\":\"none\",\"dnssec\":\"disabled\",\"compact_cache\":false}");
    const std::string json = "{\"initialized\":true,\"pinning\":\"" + g_session->pinning_label + "\",\"dnssec\":\"" +
        g_session->dnssec_label + "\",\"compact_cache\":" + (g_session->compact_cache ? "true" : "false") + "}";
    return env->NewStringUTF(json.c_str());
}

JNIEXPORT void JNICALL AWG_JNI(nativeResolverShutdown)(JNIEnv* env, jclass cls) {
    awgcore::jni_rt::stop_tunnel();
    shutdown_session(); AWG_JNI(nativeSetProtectCallback)(env, cls, nullptr);
}
#else
JNIEXPORT jint JNICALL AWG_JNI(nativeResolverInit)(JNIEnv*, jclass, jstring, jstring, jstring, jboolean, jboolean) { return -ENOSYS; }
JNIEXPORT jbyteArray JNICALL AWG_JNI(nativeResolverResolveWire)(JNIEnv* env, jclass, jbyteArray) { return env->NewByteArray(0); }
JNIEXPORT jstring JNICALL AWG_JNI(nativeResolverQueryForTest)(JNIEnv* env, jclass, jstring, jint, jlong, jstring, jstring) {
    return env->NewStringUTF("{\"ok\":false,\"rcode\":2,\"ancount\":0,\"pinning\":\"none\",\"dnssec\":\"disabled\",\"protected_fds\":0,\"setsocknetwork_skipped\":true}");
}
JNIEXPORT jstring JNICALL AWG_JNI(nativeResolverStatusJson)(JNIEnv* env, jclass) { return env->NewStringUTF("{\"initialized\":false,\"pinning\":\"none\",\"dnssec\":\"disabled\",\"compact_cache\":false}"); }
JNIEXPORT void JNICALL AWG_JNI(nativeResolverShutdown)(JNIEnv*, jclass) { awgcore::jni_rt::stop_tunnel(); }
#endif

extern "C" int awg_gateway_jni_protect(void* ctx, int fd) {
    auto* protect = static_cast<JniProtectFd*>(ctx);
    return protect && protect->protect_and_bind(fd, 0) ? 1 : 0;
}

static std::mutex g_gateway_mu;
static std::unordered_map<int64_t, std::shared_ptr<JniProtectFd>> g_gateway_protects;

JNIEXPORT jbyteArray JNICALL AWG_JNI(nativeX25519PrivateKey)(JNIEnv* env, jclass) {
    auto keys = awgcore::gateway::generate_x25519_keypair();
    if (keys.private_b64.empty()) return nullptr;
    const auto size = static_cast<jsize>(keys.private_b64.size());
    jbyteArray out = env->NewByteArray(size);
    if (out) {
        env->SetByteArrayRegion(out, 0, size, reinterpret_cast<const jbyte*>(keys.private_b64.data()));
    }
    awgcore::gateway::secure_clear(keys.private_b64);
    return out;
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeX25519PublicKey)(JNIEnv* env, jclass, jbyteArray privateKey) {
    if (!privateKey) return nullptr;
    const auto length = env->GetArrayLength(privateKey);
    if (length <= 0 || length > 128) return nullptr;
    std::string private_b64(static_cast<std::size_t>(length), '\0');
    env->GetByteArrayRegion(privateKey, 0, length, reinterpret_cast<jbyte*>(private_b64.data()));
    if (env->ExceptionCheck()) {
        awgcore::gateway::secure_clear(private_b64);
        return nullptr;
    }
    auto public_b64 = awgcore::gateway::x25519_public_from_private_b64(private_b64);
    awgcore::gateway::secure_clear(private_b64);
    return public_b64.empty() ? nullptr : env->NewStringUTF(public_b64.c_str());
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeDecodeVpnUri)(JNIEnv* env, jclass, jstring input) {
    if (!input) return nullptr;
    bool ok = false;
    std::string raw = to_utf8_str(env, input, 4U * 1024U * 1024U, &ok);
    if (!ok) return nullptr;
    auto res = awgcore::awg::decode_vpn_uri(raw);
    awgcore::gateway::secure_clear(raw);
    if (!res) return nullptr;
    jstring out = to_jstring_utf8(env, res.value);
    awgcore::gateway::secure_clear(res.value);
    return out;
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeBuildPremiumV2VpnKey)(
    JNIEnv* env, jclass, jstring name, jstring desc, jstring svcType, jstring svcProto, jstring userCc, jstring apiKey) {
    if (!apiKey) return nullptr;
    bool ok1 = false, ok2 = false, ok3 = false, ok4 = false, ok5 = false, ok6 = false;
    std::string n = to_utf8_str(env, name, 4096U, &ok1);
    std::string d = to_utf8_str(env, desc, 16384U, &ok2);
    std::string st = to_utf8_str(env, svcType, 256U, &ok3);
    std::string sp = to_utf8_str(env, svcProto, 256U, &ok4);
    std::string cc = to_utf8_str(env, userCc, 64U, &ok5);
    std::string ak = to_utf8_str(env, apiKey, 4096U, &ok6);
    if (!ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6) {
        awgcore::gateway::secure_clear(ak);
        return nullptr;
    }
    auto res = awgcore::awg::build_premium_v2_vpn_key(n, d, st, sp, cc, ak);
    awgcore::gateway::secure_clear(ak);
    if (!res) return nullptr;
    jstring out = to_jstring_utf8(env, res.value);
    awgcore::gateway::secure_clear(res.value);
    return out;
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeExtractGatewayConfig)(
    JNIEnv* env, jclass, jstring responseJson, jstring privB64, jstring dns1, jstring dns2) {
    if (!responseJson) return to_jstring_utf8(env, "{\"ok\":false,\"error\":\"responseJson is null\"}");
    bool ok_r = false, ok_p = false, ok_d1 = false, ok_d2 = false;
    std::string resp = to_utf8_str(env, responseJson, 4U * 1024U * 1024U, &ok_r);
    std::string priv = to_utf8_str(env, privB64, 256U, &ok_p);
    std::string d1 = to_utf8_str(env, dns1, 256U, &ok_d1);
    std::string d2 = to_utf8_str(env, dns2, 256U, &ok_d2);
    if (!ok_r || !ok_p || !ok_d1 || !ok_d2) {
        awgcore::gateway::secure_clear(resp);
        awgcore::gateway::secure_clear(priv);
        return to_jstring_utf8(env, "{\"ok\":false,\"error\":\"Invalid JNI string input\"}");
    }
    auto res = awgcore::awg::extract_gateway_response_config(resp, priv, d1, d2, {.awg_go_cps_strict = true});
    awgcore::gateway::secure_clear(resp);
    awgcore::gateway::secure_clear(priv);
    std::string json;
    if (res) {
        json.reserve(res.value.raw_conf.size() + res.value.uapi_config.size() + 256U);
        json += "{\"ok\":true,\"uapi\":";
        append_json_escaped(json, res.value.uapi_config);
        json += ",\"raw_conf\":";
        append_json_escaped(json, res.value.raw_conf);
        json += ",\"dns1\":";
        append_json_escaped(json, res.value.dns1);
        json += ",\"dns2\":";
        append_json_escaped(json, res.value.dns2);
        json += ",\"host_name\":";
        append_json_escaped(json, res.value.host_name);
        json += ",\"description\":";
        append_json_escaped(json, res.value.description);
        json += ",\"server_name\":";
        append_json_escaped(json, res.value.server_name);
        json += ",\"service_info_json\":";
        append_json_escaped(json, res.value.service_info_json);
        json += ",\"expires_at\":";
        append_json_escaped(json, res.value.expires_at);
        json.push_back('}');
        awgcore::gateway::secure_clear(res.value.raw_conf);
        awgcore::gateway::secure_clear(res.value.uapi_config);
    } else {
        json = "{\"ok\":false,\"error\":";
        append_json_escaped(json, res.error);
        json.push_back('}');
    }
    jstring out = to_jstring_utf8(env, json);
    awgcore::gateway::secure_clear(json);
    return out;
}

JNIEXPORT jlong JNICALL AWG_JNI(nativeGatewayCreate)(JNIEnv* env, jclass, jstring configJson, jlong netHandle) {
    if (!configJson) return 0;
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    const std::string config = to_std_str(env, configJson);
    const std::uint64_t nh = netHandle > 0 ? static_cast<std::uint64_t>(netHandle) : 0ULL;
    auto protect = std::make_shared<JniProtectFd>(nh, nh == 0, true);
    const int64_t id = awgbridge_gateway_create(const_cast<char*>(config.c_str()), reinterpret_cast<void*>(&awg_gateway_jni_protect), protect.get());
    if (id == 0) return 0;
    { std::lock_guard<std::mutex> lk(g_gateway_mu); g_gateway_protects[id] = std::move(protect); }
    return static_cast<jlong>(id);
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeGatewayPost)(
    JNIEnv* env, jclass, jlong handle, jstring endpoint, jstring payload, jstring options) {
    if (!endpoint || !payload) return nullptr;
    std::shared_ptr<JniProtectFd> protect;
    {
        std::lock_guard<std::mutex> lk(g_gateway_mu);
        const auto it = g_gateway_protects.find(static_cast<int64_t>(handle));
        if (it != g_gateway_protects.end()) protect = it->second;
    }
    if (!protect) return env->NewStringUTF("{\"code\":2}");
    const std::string ep = to_std_str(env, endpoint), body = to_std_str(env, payload), opts = to_std_str(env, options);
    char* raw = awgbridge_gateway_post(static_cast<int64_t>(handle), const_cast<char*>(ep.c_str()),
                                       const_cast<char*>(body.c_str()), options ? const_cast<char*>(opts.c_str()) : nullptr);
    if (!raw) return nullptr;
    jstring out = env->NewStringUTF(raw);
    awgbridge_free_str(raw);
    return out;
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeGatewayExportState)(JNIEnv* env, jclass, jlong handle) {
    char* raw = awgbridge_gateway_export_state(static_cast<int64_t>(handle));
    if (!raw) return nullptr;
    jstring out = env->NewStringUTF(raw);
    awgbridge_free_str(raw);
    return out;
}

JNIEXPORT jint JNICALL AWG_JNI(nativeGatewayImportState)(JNIEnv* env, jclass, jlong handle, jstring state) {
    if (!state) return 2;
    const std::string raw = to_std_str(env, state);
    return static_cast<jint>(awgbridge_gateway_import_state(static_cast<int64_t>(handle), const_cast<char*>(raw.c_str())));
}

JNIEXPORT void JNICALL AWG_JNI(nativeGatewayClose)(JNIEnv*, jclass, jlong handle) {
    std::shared_ptr<JniProtectFd> protect;
    {
        std::lock_guard<std::mutex> lk(g_gateway_mu);
        const auto it = g_gateway_protects.find(static_cast<int64_t>(handle));
        if (it != g_gateway_protects.end()) {
            protect = it->second;
            g_gateway_protects.erase(it);
        }
    }
    awgbridge_gateway_close(static_cast<int64_t>(handle));
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeGatewayTransportSelfTest)(JNIEnv* env, jclass, jlong netHandle) {
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    const std::uint64_t nh = netHandle > 0 ? static_cast<std::uint64_t>(netHandle) : 0ULL;
    JniProtectFd protect(nh, nh == 0, true);
    constexpr char kConfig[] = "{\"gateway_endpoint\":\"http://127.0.0.1:9\",\"public_key_pem\":\"x\",\"is_dev_environment\":true}";
    bool abi_ok = false;
    const int64_t abi = awgbridge_gateway_create(const_cast<char*>(kConfig), reinterpret_cast<void*>(&awg_gateway_jni_protect), &protect);
    if (abi != 0) {
        char* post = awgbridge_gateway_post(abi, const_cast<char*>("v1/services"), const_cast<char*>("{}"), const_cast<char*>("{}"));
        const bool post_ok = post && std::strstr(post, "\"code\":3");
        awgbridge_free_str(post);
        char* state = awgbridge_gateway_export_state(abi);
        const bool import_ok = state && awgbridge_gateway_import_state(abi, state) == 0;
        awgbridge_free_str(state);
        awgbridge_gateway_close(abi);
        post = awgbridge_gateway_post(abi, const_cast<char*>("v1/services"), const_cast<char*>("{}"), const_cast<char*>("{}"));
        const bool close_ok = post && std::strstr(post, "\"code\":2");
        awgbridge_free_str(post);
        abi_ok = post_ok && import_ok && close_ok;
    }
    char* raw = awgbridge_gateway_self_test(reinterpret_cast<void*>(&awg_gateway_jni_protect), &protect);
    if (!raw) return env->NewStringUTF("{\"ok\":false,\"protected_fds\":0}");
    std::string json(raw);
    awgbridge_free_str(raw);
    const int count = protect.protected_fd_count();
    const bool skipped = protect.was_setsocknetwork_skipped();
    if (count == 0 || skipped || !abi_ok) {
        const auto pos = json.find("\"ok\":true");
        if (pos != std::string::npos) json.replace(pos, 9, "\"ok\":false");
    }
    if (!json.empty() && json.back() == '}') {
        json.pop_back();
        json += ",\"abi_roundtrip\":" + std::string(abi_ok ? "true" : "false") +
                ",\"protected_fds\":" + std::to_string(count) +
                ",\"setsocknetwork_skipped\":" + (skipped ? "true" : "false") + "}";
    }
    return env->NewStringUTF(json.c_str());
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeSshExec)(JNIEnv* env, jclass, jstring specJson, jlong netHandle) {
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    if (!specJson) return to_jstring_utf8(env, "{\"ok\":false,\"exit_code\":-1,\"stdout\":\"\",\"stderr\":\"\",\"error\":\"specJson is null\"}");
    bool ok = false;
    std::string spec = to_utf8_str(env, specJson, 256U * 1024U, &ok);
    if (!ok || spec.empty()) {
        awgcore::gateway::secure_clear(spec);
        return to_jstring_utf8(env, "{\"ok\":false,\"exit_code\":-1,\"stdout\":\"\",\"stderr\":\"\",\"error\":\"Invalid SSH spec\"}");
    }
    const std::uint64_t nh = netHandle > 0 ? static_cast<std::uint64_t>(netHandle) : 0ULL;
    JniProtectFd protect(nh, nh == 0ULL, awgcore::jni_rt::is_tunnel_active());
    char* raw = awgbridge_ssh_exec(const_cast<char*>(spec.c_str()), reinterpret_cast<void*>(&awg_gateway_jni_protect), &protect);
    awgcore::gateway::secure_clear(spec);
    if (!raw) return to_jstring_utf8(env, "{\"ok\":false,\"exit_code\":-1,\"stdout\":\"\",\"stderr\":\"\",\"error\":\"awgbridge_ssh_exec returned null\"}");
    std::string resp(raw);
    awgbridge_free_str(raw);
    jstring out = to_jstring_utf8(env, resp);
    awgcore::gateway::secure_clear(resp);
    return out;
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeSelfHostedOp)(JNIEnv* env, jclass, jstring reqJson, jlong netHandle) {
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    if (!reqJson) return to_jstring_utf8(env, "{\"ok\":false,\"error\":\"reqJson is null\"}");
    bool ok = false;
    std::string req = to_utf8_str(env, reqJson, 512U * 1024U, &ok);
    if (!ok || req.empty()) {
        awgcore::gateway::secure_clear(req);
        return to_jstring_utf8(env, "{\"ok\":false,\"error\":\"Invalid Self-Hosted request\"}");
    }
    const std::uint64_t nh = netHandle > 0 ? static_cast<std::uint64_t>(netHandle) : 0ULL;
    GoSshTransport ssh(nh);
    std::string resp = awgcore::service::execute_selfhosted_json(ssh, req);
    awgcore::gateway::secure_clear(req);
    jstring out = to_jstring_utf8(env, resp);
    awgcore::gateway::secure_clear(resp);
    return out;
}

JNIEXPORT jint JNICALL AWG_JNI(nativeTunnelStart)(
    JNIEnv* env, jclass, jint tunFd, jstring uapiStr, jlong netHandle, jstring splitMode) {
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    const std::uint64_t nh = netHandle > 0 ? static_cast<std::uint64_t>(netHandle) : g_current_net_handle.load(std::memory_order_acquire);
    if (nh != 0ULL) g_current_net_handle.store(nh, std::memory_order_release);
    awgcore::jni_rt::TunnelConfig cfg{};
    cfg.tun_fd = static_cast<int>(tunFd);
    cfg.uapi = to_std_str(env, uapiStr);
    cfg.net_handle = nh;
    cfg.split_mode = to_std_str(env, splitMode);
    if (cfg.split_mode.empty()) cfg.split_mode = "ru-bypass";
    std::string sp_json;
    {
        std::lock_guard<std::mutex> lk(g_tunnel_dns_mu);
        cfg.mtu = g_tun_mtu; cfg.tun_ipv4_host = g_tun_ipv4_host; cfg.dns_ipv4_host = g_dns_ipv4_host;
        sp_json = g_send_payload_json;
    }
    std::string state_dir;
#ifdef AWG_HAS_RESOLVER
    std::shared_ptr<ResolverSession> s; { std::lock_guard<std::mutex> lk(g_state_mu); s = g_session; }
    if (s) state_dir = s->state_dir;
#endif
    auto prot = std::make_unique<JniProtectFd>(nh, nh == 0ULL, true);
    cfg.uapi = resolve_uapi_endpoints(cfg.uapi, *prot, nh, state_dir);
    if (!sp_json.empty()) {
        if (auto specs = awgcore::awg::parse_send_payload_json(sp_json); specs && !specs.value.empty()) {
            OsRng rng; PosixClock clk;
            for (const auto& sp : specs.value) {
                const auto col = sp.endpoint.rfind(':');
                if (col == std::string::npos || col == 0U || col + 1U >= sp.endpoint.size()) continue;
                std::string host = sp.endpoint.substr(0U, col);
                if (host.size() >= 2U && host.front() == '[' && host.back() == ']') host = host.substr(1U, host.size() - 2U);
                unsigned port_v = 0;
                const auto pstr = sp.endpoint.substr(col + 1U);
                if (std::from_chars(pstr.data(), pstr.data() + pstr.size(), port_v).ec != std::errc{} || port_v == 0U || port_v > 65535U) continue;
                awgcore::awg::SendPayloadStep step;
                step.protocol = sp.protocol.empty() ? "udp" : sp.protocol;
                step.resolved_ip = bootstrap_resolve_host_for_nh(host, *prot, nh, state_dir);
                step.port = static_cast<std::uint16_t>(port_v);
                step.timeout_ms = (sp.timeout_ms > 0U && sp.timeout_ms <= 2000U) ? sp.timeout_ms : 2000U;
                step.payload_expr = sp.payload;
                step.expected_response_expr = sp.expected_response;
                const bool is_lo = (step.resolved_ip.rfind("127.", 0) == 0 || step.resolved_ip == "::1");
                JniProtectFd sp_prot(nh, is_lo || nh == 0ULL, true);
                std::string sp_err;
                (void)awgcore::awg::execute_send_payload_step(step, sp_prot, rng, clk, nh, sp_err);
            }
        }
    }

    awgcore::jni_rt::MakeResolverFn mk_res;
    awgcore::jni_rt::PostFn post_res;
#ifdef AWG_HAS_RESOLVER
    if (s) {
        std::weak_ptr<ResolverSession> ws = s;
        post_res = [ws](std::function<void()> fn) {
            auto sp = ws.lock();
            if (!sp) return false;
            std::lock_guard<std::mutex> lk(sp->mu);
            return !sp->shutting_down && sp->loop && sp->loop->post(std::move(fn));
        };
        const std::uint32_t dns_host = cfg.dns_ipv4_host;
        mk_res = [ws, post_res, dns_host](awgcore::jni_rt::PostFn post_to_tun) -> std::unique_ptr<awgcore::ports::IAsyncResolver> {
            auto sp = ws.lock();
            if (!sp) return nullptr;
            std::string tdns;
            { std::lock_guard<std::mutex> lk(g_tunnel_dns_mu); tdns = g_tunnel_dns_upstream; }
            const TlsPinningResult pin = resolve_with_pinning(sp->state_dir, sp->tls_bundle_path);
            if (!pin.ok) return nullptr;
            auto st = std::make_shared<TunnelLoopState>();
            auto setup_on_loop = [sp, st, pin, tdns, dns_host]() {
                const auto prof = sp->compact_cache ? CacheProfile::PrimaryCompact2m4m : CacheProfile::Primary4m8m;
                auto ctx = std::make_unique<UnboundEventContext>(*sp->loop, prof, sp->disable_ipv6, ProtectMode::TunnelLoopback);
                GuardConfig gcfg; gcfg.disable_ipv6 = sp->disable_ipv6; gcfg.tun_dns_ipv4_host = dns_host;
                bool ok = false;
                bool use_tls = true;
                const std::string ub_cfg = build_tunnel_ub_cfg(pin, sp->disable_ipv6, tdns, &use_tls);
                const DnssecState dnssec = use_tls ? DnssecState::Enforcing : DnssecState::Disabled;
                if (ctx->ok() && ctx->configure_from_text(ub_cfg, sp->state_dir) &&
                    apply_dnssec_to_context(*ctx, dnssec, sp->root_key_path) && apply_unbound_guards(*ctx, gcfg)) {
                    auto front = std::make_unique<AsyncDnsFront>(*ctx);
                    std::lock_guard<std::mutex> tlk(st->mu);
                    st->ctx = std::move(ctx); st->front = std::move(front); ok = true;
                }
                { std::lock_guard<std::mutex> lk(sp->mu); if (ok) sp->tunnel_loop_state = st; st->init_done = true; }
                sp->cv.notify_all();
            };
            {
                std::unique_lock<std::mutex> lk(sp->mu);
                if (sp->shutting_down || !sp->loop || sp->loop_exited) return nullptr;
                if (sp->loop->on_loop_thread()) { lk.unlock(); setup_on_loop(); }
                else {
                    if (!sp->loop->post(setup_on_loop)) return nullptr;
                    sp->cv.wait(lk, [&] { return st->init_done || sp->shutting_down || sp->loop_exited; });
                }
            }
            AsyncDnsFront* front_ptr = nullptr;
            { std::lock_guard<std::mutex> tlk(st->mu); front_ptr = st->front.get(); }
            if (!front_ptr) return nullptr;
            AsyncDnsFront* direct_front = nullptr;
            { std::lock_guard<std::mutex> lk(sp->mu); if (!sp->shutting_down && !sp->loop_exited) direct_front = sp->front.get(); }
            auto cross = std::make_unique<CrossLoopAsyncResolver>(*front_ptr, post_res, post_to_tun);
            auto direct_cross = direct_front
                ? std::make_unique<CrossLoopAsyncResolver>(*direct_front, post_res, std::move(post_to_tun))
                : nullptr;
            auto split_up = std::make_unique<SplitUpstreamResolver>(*cross, direct_cross.get(), g_policy_decider.get());
            auto filtered = std::make_unique<awgcore::service::FilteredAsyncResolver>(
                *split_up, g_filter_engine, g_posix_clock, g_policy_decider.get());
            return std::make_unique<TunnelScopedResolver>(
                sp, std::move(st), std::move(cross), std::move(direct_cross), std::move(split_up), std::move(filtered));
        };
    }
#endif
    if (!g_policy_configured.load(std::memory_order_acquire)) {
        awgcore::policy::Rules r;
        r.tunnel_active = true; r.default_vpn = (cfg.split_mode != "direct");
        r.ru_tld_bypass = (cfg.split_mode == "ru-bypass");
        r.trusted_horizon = g_horizon_trusted.load(std::memory_order_acquire);
        g_policy_decider->update_rules(std::move(r));
    }
    return static_cast<jint>(awgcore::jni_rt::start_tunnel(
        cfg, std::move(prot), std::move(mk_res), std::move(post_res), g_policy_decider));
}

JNIEXPORT void JNICALL AWG_JNI(nativeTunnelStop)(JNIEnv*, jclass) {
    awgcore::jni_rt::stop_tunnel();
}

JNIEXPORT void JNICALL AWG_JNI(nativeOnNetworkChanged)(JNIEnv*, jclass, jlong netHandle) {
    const std::uint64_t nh = netHandle > 0 ? static_cast<std::uint64_t>(netHandle) : 0ULL;
    const std::uint64_t prev = g_current_net_handle.exchange(nh, std::memory_order_acq_rel);
    if (prev != nh) g_path_changes.fetch_add(1, std::memory_order_relaxed);
    awgcore::jni_rt::on_tunnel_network_changed(nh);
    {
        std::lock_guard<std::mutex> lk(g_awg_mu);
        if (g_awg_protect) g_awg_protect->update_net_handle(nh);
        if (g_awg_iface) (void)g_awg_iface->rebind(nh);
    }
    {
        std::lock_guard<std::mutex> lk(g_gateway_mu);
        for (const auto& kv : g_gateway_protects) {
            if (kv.second) kv.second->update_net_handle(nh);
        }
    }
#ifdef AWG_HAS_RESOLVER
    std::shared_ptr<ResolverSession> s; { std::lock_guard<std::mutex> lk(g_state_mu); s = g_session; }
    if (s) {
        s->protect_fd.update_net_handle(nh);
        std::lock_guard<std::mutex> lk(s->mu);
        if (!s->shutting_down && s->loop) {
            (void)s->loop->post([s, nh]() {
                UnboundEventContext* ctx = nullptr;
                std::shared_ptr<TunnelLoopState> st;
                {
                    std::lock_guard<std::mutex> lk2(s->mu);
                    if (!s->shutting_down) { ctx = s->ctx.get(); st = s->tunnel_loop_state.lock(); }
                }
                if (ctx) {
                    ctx->set_net_handle(nh ? nh : 1ULL);
                    (void)ctx->flush_infra_all();
                }
                if (st) {
                    std::lock_guard<std::mutex> tlk(st->mu);
                    if (st->ctx) {
                        st->ctx->set_net_handle(nh ? nh : 1ULL);
                        (void)st->ctx->flush_infra_all();
                    }
                }
            });
        }
    }
#endif
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeNetstackStatsJson)(JNIEnv* env, jclass) {
    std::uint64_t flushes = 0; int r_prot = 0; bool r_skip = true;
#ifdef AWG_HAS_RESOLVER
    std::shared_ptr<ResolverSession> s; { std::lock_guard<std::mutex> lk(g_state_mu); s = g_session; }
    if (s) {
        r_prot = s->protect_fd.protected_fd_count();
        r_skip = s->protect_fd.was_setsocknetwork_skipped();
        std::lock_guard<std::mutex> lk(s->mu);
        if (s->ctx) flushes = s->ctx->flush_count();
    }
#endif
    const std::string json = awgcore::jni_rt::tunnel_stats_json(
        flushes, r_prot, r_skip, g_path_changes.load(std::memory_order_acquire));
    return env->NewStringUTF(json.c_str());
}

JNIEXPORT jboolean JNICALL AWG_JNI(nativeFilterConfigure)(
    JNIEnv* env, jclass, jboolean dnsFilterEnabled, jboolean adblockEnabled,
    jstring defaultRules, jstring userRules, jstring extraRules) {
    bool ok_d = false, ok_u = false, ok_e = false;
    std::string def_r = to_utf8_str(env, defaultRules, 8U * 1024U * 1024U, &ok_d);
    std::string usr_r = to_utf8_str(env, userRules, 4U * 1024U * 1024U, &ok_u);
    std::string ext_r = to_utf8_str(env, extraRules, 8U * 1024U * 1024U, &ok_e);
    if (!ok_d || !ok_u || !ok_e) return JNI_FALSE;
    const bool dns_on = (dnsFilterEnabled == JNI_TRUE), ad_on = (adblockEnabled == JNI_TRUE);
    std::lock_guard<std::mutex> lk(g_filter_init_mu);
    g_dns_filter_enabled.store(dns_on, std::memory_order_release);
    g_adblock_enabled.store(ad_on, std::memory_order_release);
    g_filter_engine.set_enabled(dns_on);
    g_policy_decider->set_block_client_doh(dns_on && ad_on);
    return g_filter_engine.load_rules(ad_on ? def_r : std::string_view{}, usr_r, ad_on ? ext_r : std::string_view{}) ? JNI_TRUE : JNI_FALSE;
}
JNIEXPORT jint JNICALL AWG_JNI(nativePolicyLoadRuCidrs)(JNIEnv* env, jclass, jbyteArray packed) {
    if (!packed) return 0;
    const jsize n = env->GetArrayLength(packed);
    if (n <= 0 || n > 4 * 1024 * 1024 || (n % 8) != 0) return 0;
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(n));
    env->GetByteArrayRegion(packed, 0, n, reinterpret_cast<jbyte*>(buf.data()));
    if (env->ExceptionCheck()) return 0;
    auto ivs = awgcore::policy::parse_packed_ru_intervals(buf);
    if (ivs.empty()) return 0;
    return static_cast<jint>(g_policy_decider->set_ru_intervals(std::move(ivs)));
}
JNIEXPORT jstring JNICALL AWG_JNI(nativePolicyAutoDomainsJson)(JNIEnv* env, jclass) {
    return to_jstring_utf8(env, g_policy_decider->auto_ru_domains_json());
}
JNIEXPORT void JNICALL AWG_JNI(nativePolicySetBlockClientDoh)(JNIEnv*, jclass, jboolean enabled) {
    g_policy_decider->set_block_client_doh(enabled == JNI_TRUE);
}
JNIEXPORT jstring JNICALL AWG_JNI(nativeFilterStatsJson)(JNIEnv* env, jclass) {
    std::string json = g_filter_engine.stats_json();
    if (!json.empty() && json.back() == '}') {
        json.pop_back();
        json += std::string(",\"dns_filter_enabled\":") + (g_dns_filter_enabled.load(std::memory_order_acquire) ? "true" : "false") +
                ",\"adblock_enabled\":" + (g_adblock_enabled.load(std::memory_order_acquire) ? "true" : "false") + "}";
    }
    return to_jstring_utf8(env, json);
}
JNIEXPORT jstring JNICALL AWG_JNI(nativeFilterLogJson)(JNIEnv* env, jclass, jint limit) {
    return to_jstring_utf8(env, g_filter_engine.recent_log_json(limit > 0 ? static_cast<std::size_t>(limit) : 128U));
}
JNIEXPORT void JNICALL AWG_JNI(nativeFilterClear)(JNIEnv*, jclass) { g_filter_engine.clear_volatile_stats(); }
JNIEXPORT jboolean JNICALL AWG_JNI(nativePolicyConfigure)(JNIEnv* env, jclass, jstring policyJson) {
    bool ok_s = false; std::string js = to_utf8_str(env, policyJson, 2U * 1024U * 1024U, &ok_s);
    if (!ok_s || js.empty()) return JNI_FALSE;
    std::string tdns, tip, ldns, sp_raw;
    const bool has_tdns = extract_json_str_field(js, "tunnel_dns", tdns);
    const bool has_sp = extract_json_str_field(js, "send_payload_json", sp_raw);
    const bool has_tip = extract_json_str_field(js, "tun_ipv4", tip);
    const bool has_ldns = extract_json_str_field(js, "local_dns", ldns);
    std::string cfg_js = js;
    if ((!has_tip && js.find("\"tun_ipv4\"") == std::string::npos) ||
        (!has_tdns && js.find("\"tunnel_dns\"") == std::string::npos)) {
        std::uint32_t saved_tip = 0;
        std::string saved_tdns;
        {
            std::lock_guard<std::mutex> lk(g_tunnel_dns_mu);
            saved_tip = g_tun_ipv4_host;
            saved_tdns = g_tunnel_dns_upstream;
        }
        std::size_t end = cfg_js.size();
        while (end > 0 && (cfg_js[end - 1] == ' ' || cfg_js[end - 1] == '\t' || cfg_js[end - 1] == '\r' || cfg_js[end - 1] == '\n')) --end;
        if (end >= 2 && cfg_js[end - 1] == '}') {
            std::size_t prev = end - 1;
            while (prev > 0 && (cfg_js[prev - 1] == ' ' || cfg_js[prev - 1] == '\t' || cfg_js[prev - 1] == '\r' || cfg_js[prev - 1] == '\n')) --prev;
            const bool need_comma = (prev > 0 && cfg_js[prev - 1] != '{');
            std::string inject;
            if (!has_tip && js.find("\"tun_ipv4\"") == std::string::npos && saved_tip != 0U) {
                char ipbuf[INET_ADDRSTRLEN]{};
                in_addr a4{}; a4.s_addr = htonl(saved_tip);
                if (::inet_ntop(AF_INET, &a4, ipbuf, sizeof(ipbuf))) {
                    inject += std::string(need_comma ? "," : "") + "\"tun_ipv4\":\"";
                    inject += ipbuf;
                    inject += "\"";
                }
            }
            if (!has_tdns && js.find("\"tunnel_dns\"") == std::string::npos && !saved_tdns.empty()) {
                inject += (need_comma || !inject.empty()) ? "," : "";
                inject += "\"tunnel_dns\":";
                append_json_escaped(inject, saved_tdns);
            }
            if (!inject.empty()) cfg_js.insert(end - 1, inject);
        }
    }
    if (!g_policy_decider->configure_from_json(cfg_js)) return JNI_FALSE;
    g_policy_configured.store(true, std::memory_order_release);
    if (js.find("\"trusted_horizon\"") == std::string::npos && g_horizon_trusted.load(std::memory_order_acquire))
        g_policy_decider->set_horizon_trusted(true);
    {
        std::lock_guard<std::mutex> lk(g_tunnel_dns_mu);
        if (has_tdns) g_tunnel_dns_upstream = std::move(tdns);
        if (has_sp) g_send_payload_json = std::move(sp_raw);
        if (has_tip) if (const auto v = parse_ipv4_host_u32(tip)) g_tun_ipv4_host = v;
        if (has_ldns) if (const auto v = parse_ipv4_host_u32(ldns)) g_dns_ipv4_host = v;
        if (const auto pos = js.find("\"mtu\":"); pos != std::string::npos) {
            unsigned m = 0; const char* p = js.c_str() + pos + 6;
            const char* end = js.c_str() + js.size();
            while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) ++p;
            if (std::from_chars(p, end, m).ec == std::errc{} && m >= 576U && m <= 9000U) g_tun_mtu = static_cast<std::uint16_t>(m);
        }
    }
    return JNI_TRUE;
}

JNIEXPORT jstring JNICALL AWG_JNI(nativePolicyExplain)(
    JNIEnv* env, jclass, jstring target, jint dstPort, jint proto, jint uid) {
    bool ok_t = false;
    std::string tgt = to_utf8_str(env, target, 1024U, &ok_t);
    if (!ok_t) return to_jstring_utf8(env, "{\"error\":\"invalid target\"}");
    const awgcore::ports::Proto p = (proto == 17) ? awgcore::ports::Proto::Udp
                                  : ((proto == 1) ? awgcore::ports::Proto::Icmp : awgcore::ports::Proto::Tcp);
    const std::uint16_t dp = (dstPort > 0 && dstPort <= 65535) ? static_cast<std::uint16_t>(dstPort) : 0U;
    return to_jstring_utf8(env, g_policy_decider->explain_json(tgt, dp, p, static_cast<std::int32_t>(uid), &g_filter_engine));
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeFeedValidate)(JNIEnv* env, jclass, jstring candidate, jlong prevRules) {
    bool ok_c = false;
    std::string cand = to_utf8_str(env, candidate, 9U * 1024U * 1024U, &ok_c);
    if (!ok_c) return to_jstring_utf8(env, "{\"ok\":false,\"valid_rules\":0,\"allow_rules\":0,\"ratio_pct\":0,\"error\":\"invalid input\"}");
    const std::size_t prev = prevRules > 0 ? static_cast<std::size_t>(prevRules) : 0U;
    const auto v = awgcore::feed::validate_adblock_feed(cand, prev);
    std::string json = std::string("{\"ok\":") + (v.ok ? "true" : "false") +
        ",\"valid_rules\":" + std::to_string(v.valid_rules) +
        ",\"allow_rules\":" + std::to_string(v.allow_rules) +
        ",\"ratio_pct\":" + std::to_string(v.ratio_pct) + ",\"error\":";
    append_json_escaped(json, v.error);
    json.push_back('}');
    return to_jstring_utf8(env, json);
}

JNIEXPORT jboolean JNICALL AWG_JNI(nativeHorizonProbe)(
    JNIEnv* env, jclass, jint fd, jlong netHandle, jboolean spkiMatched) {
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    const std::uint64_t nh = netHandle > 0 ? static_cast<std::uint64_t>(netHandle) : 0ULL;
    JniProtectFd prot(nh, nh == 0ULL);
    awgcore::horizon::HorizonMonitor mon(prot, g_posix_clock);
    const bool trusted = mon.probe(static_cast<int>(fd), nh, spkiMatched == JNI_TRUE);
    g_horizon_trusted.store(trusted, std::memory_order_release);
    g_policy_decider->set_horizon_trusted(trusted);
    return trusted ? JNI_TRUE : JNI_FALSE;
}

}  // extern "C"
