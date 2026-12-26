#include <android/multinetwork.h>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <jni.h>
#include <limits>
#include <memory>
#include <mutex>
#include <netdb.h>
#include <pthread.h>
#include <string>
#include <string_view>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>
#ifdef AWG_POLICY_REPLAY
#include "t29.hpp"
#endif
#include "awg/iface.hpp"
#include "awg/codec.hpp"
#include "awg/double_vpn.hpp"
#include "awg/phase2_codec.hpp"
#include "awg/qr_decoder.hpp"
#include "awg/send_payload.hpp"
#include "awg/uapi.hpp"
#include "awg/watchdog.hpp"
#include "gateway/x25519.hpp"
#include "awgcore/ports/i_clock.hpp"
#include "awgcore/ports/i_protect_fd.hpp"
#include "awgcore/ports/i_rng.hpp"
#include "awgcore/ports/i_ssh_transport.hpp"
#include "ctrl/explain.hpp"
#include "feed/adblock_probe.hpp"
#include "feed/feed.hpp"
#include "feed/ru_feed.hpp"
#include "filter/filter.hpp"
#include "filter/https_ca.hpp"
#include "filter/https_policy.hpp"
#include "filter/https_proxy.hpp"
#include "horizon/horizon.hpp"
#include "net/latency_probe.hpp"
#include "net/tether.hpp"
#include "policy/kill_switch.hpp"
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
jmethodID g_resolve_uid_mid = nullptr;

std::int32_t jni_resolve_connection_owner_uid(
    std::uint8_t proto,
    std::uint32_t src_ip,
    std::uint16_t src_port,
    std::uint32_t dst_ip,
    std::uint16_t dst_port) noexcept {
    pthread_mutex_lock(&g_prot_mu);
    JavaVM* vm = g_jvm;
    const bool has = (g_protector != nullptr && g_resolve_uid_mid != nullptr);
    pthread_mutex_unlock(&g_prot_mu);
    if (!has || !vm) {
        return -1;
    }
    JNIEnv* env = nullptr;
    bool attached = false;
    const jint grc = vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6);
    if (grc == JNI_EDETACHED) {
        if (vm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) {
            return -1;
        }
        attached = true;
    } else if (grc != JNI_OK || !env) {
        return -1;
    }
    pthread_mutex_lock(&g_prot_mu);
    jobject loc = (g_protector && g_resolve_uid_mid) ? env->NewLocalRef(g_protector) : nullptr;
    jmethodID mid = g_resolve_uid_mid;
    pthread_mutex_unlock(&g_prot_mu);
    jint uid = -1;
    if (loc) {
        uid = env->CallIntMethod(
            loc, mid,
            static_cast<jint>(proto),
            static_cast<jint>(src_ip),
            static_cast<jint>(src_port),
            static_cast<jint>(dst_ip),
            static_cast<jint>(dst_port));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            uid = -1;
        }
        env->DeleteLocalRef(loc);
    }
    if (attached) {
        vm->DetachCurrentThread();
    }
    return static_cast<std::int32_t>(uid);
}

std::uint64_t to_net_handle(jlong h) noexcept { return h != 0 ? static_cast<std::uint64_t>(h) : 0ULL; }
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
                                          std::uint64_t nh, const std::string& state_dir, bool disable_ipv6 = true) {
#ifdef AWG_HAS_RESOLVER
    in_addr a4{}; in6_addr a6{};
    if (::inet_pton(AF_INET, host.c_str(), &a4) == 1 || ::inet_pton(AF_INET6, host.c_str(), &a6) == 1) return host;
    awgcore::bootstrap::BootstrapOptions opts;
    opts.disable_ipv6 = disable_ipv6;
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
    if (nh != 0ULL) {
        const auto fallback_ips = android_resolve_for_net(host, disable_ipv6, nh);
        if (!fallback_ips.empty()) return fallback_ips.front();
    }
#else
    (void)prot; (void)nh; (void)state_dir; (void)disable_ipv6;
#endif
    return host;
}
std::string resolve_uapi_endpoints(const std::string& uapi, awgcore::ports::IProtectFd& prot,
                                   std::uint64_t nh, const std::string& state_dir, bool disable_ipv6 = true) {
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
                    const std::string ip = bootstrap_resolve_host_for_nh(host, prot, nh, state_dir, disable_ipv6);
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
    (void)prot; (void)nh; (void)state_dir; (void)disable_ipv6; return uapi;
#endif
}
std::atomic<bool> g_horizon_trusted{false};
std::mutex g_horizon_mu;
awgcore::horizon::HorizonEvaluation g_horizon_eval{
    false, false, {}, {}, {}, {"lan"}, {}, "not evaluated", {}
};
awgcore::horizon::HomeDotRecheck g_home_dot_recheck{g_posix_clock};
bool g_horizon_dot_fallback{false};
std::mutex g_pause_mu;
awgcore::policy::PauseLease g_pause_lease{g_posix_clock};

struct ParsedHorizonBundle {
    std::vector<awgcore::horizon::HorizonProfile> profiles;
    std::vector<std::string> malformed_zones;
    bool has_malformed{false};
};

ParsedHorizonBundle parse_horizon_bundle(std::string_view bundle) {
    ParsedHorizonBundle out;
    std::string cur_name = "home";
    std::string cur_body;
    auto extract_zone_hint = [](std::string_view body) -> std::string {
        auto is_valid_dns_zone = [](std::string_view z) noexcept -> bool {
            if (z.empty() || z.size() > 253U) return false;
            std::size_t pos = 0;
            while (pos < z.size()) {
                const std::size_t dot = z.find('.', pos);
                const std::size_t end = (dot == std::string_view::npos) ? z.size() : dot;
                const std::size_t len = end - pos;
                if (len == 0U || len > 63U || z[pos] == '-' || z[end - 1U] == '-') return false;
                for (std::size_t i = pos; i < end; ++i) {
                    const char c = z[i];
                    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
                }
                if (dot == std::string_view::npos) break;
                pos = dot + 1U;
                if (pos == z.size()) return false;
            }
            return true;
        };
        std::size_t p = 0;
        while (p < body.size()) {
            const std::size_t nl = body.find('\n', p);
            std::string_view ln = (nl == std::string_view::npos) ? body.substr(p) : body.substr(p, nl - p);
            p = (nl == std::string_view::npos) ? body.size() : nl + 1;
            const std::size_t eq = ln.find('=');
            if (eq == std::string_view::npos) continue;
            std::string_view k = ln.substr(0, eq);
            while (!k.empty() && (k.front() == ' ' || k.front() == '\t')) k.remove_prefix(1);
            while (!k.empty() && (k.back() == ' ' || k.back() == '\t')) k.remove_suffix(1);
            if (k == "local_zone") {
                std::string_view v = ln.substr(eq + 1);
                while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
                while (!v.empty() && (v.back() == ' ' || v.back() == '\t' || v.back() == '\r')) v.remove_suffix(1);
                if (v.size() >= 2U && ((v.front() == '"' && v.back() == '"') || (v.front() == '\'' && v.back() == '\''))) {
                    v = v.substr(1U, v.size() - 2U);
                }
                while (!v.empty() && v.back() == '.') v.remove_suffix(1);
                std::string lower;
                lower.reserve(v.size());
                for (unsigned char c : v) {
                    lower.push_back(static_cast<char>((c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c));
                }
                if (is_valid_dns_zone(lower)) return lower;
                return "lan";
            }
        }
        return "lan";
    };
    auto flush = [&]() {
        if (cur_body.empty()) return;
        const auto parsed = awgcore::horizon::parse_horizon_conf(cur_body, cur_name);
        if (parsed.ok) {
            out.profiles.push_back(parsed.profile);
        } else {
            out.has_malformed = true;
            out.malformed_zones.push_back(extract_zone_hint(cur_body));
        }
        cur_body.clear();
    };
    std::size_t pos = 0;
    while (pos < bundle.size()) {
        const std::size_t nl = bundle.find('\n', pos);
        const std::string_view line = (nl == std::string_view::npos)
            ? bundle.substr(pos) : bundle.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? bundle.size() : nl + 1;
        if (line.starts_with("===HORIZON:") && line.ends_with("===")) {
            flush();
            cur_name = std::string(line.substr(11, line.size() - 14));
            if (cur_name.empty()) cur_name = "home";
            continue;
        }
        cur_body.append(line);
        cur_body.push_back('\n');
    }
    flush();
    return out;
}

std::vector<awgcore::horizon::UplinkSnapshot> parse_uplinks_text(std::string_view text) {
    std::vector<awgcore::horizon::UplinkSnapshot> out;
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t nl = text.find('\n', pos);
        const std::string_view line = (nl == std::string_view::npos)
            ? text.substr(pos) : text.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? text.size() : nl + 1;
        if (line.empty()) continue;
        std::vector<std::string_view> parts;
        std::size_t p = 0;
        while (p <= line.size()) {
            const std::size_t bar = line.find('|', p);
            parts.push_back((bar == std::string_view::npos) ? line.substr(p) : line.substr(p, bar - p));
            if (bar == std::string_view::npos) break;
            p = bar + 1;
        }
        if (parts.size() < 5U) continue;
        awgcore::horizon::UplinkSnapshot up;
        up.interface = std::string(parts[0]);
        up.is_primary_default = (parts[1] == "1" || parts[1] == "true");
        up.gateway_v4 = std::string(parts[2]);
        up.gateway_v6 = std::string(parts[3]);
        std::size_t ip_pos = 0;
        while (ip_pos < parts[4].size()) {
            const std::size_t c = parts[4].find(',', ip_pos);
            const std::string_view tok = (c == std::string_view::npos)
                ? parts[4].substr(ip_pos) : parts[4].substr(ip_pos, c - ip_pos);
            ip_pos = (c == std::string_view::npos) ? parts[4].size() : c + 1;
            if (!tok.empty()) up.local_ips.emplace_back(tok);
        }
        out.push_back(std::move(up));
    }
    return out;
}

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
    {
        std::lock_guard<std::mutex> lk(g_horizon_mu);
        plan.horizon_trusted = g_horizon_eval.trusted;
        plan.horizon_local_zone = g_horizon_eval.local_zone;
        plan.horizon_local_dns_servers = g_horizon_eval.local_dns_servers;
        plan.horizon_sealed_zones = g_horizon_eval.sealed_zones;
        plan.horizon_root_fallback_gateway = g_horizon_eval.root_fallback_gateway;
        plan.dot_reachable = !g_horizon_dot_fallback;
    }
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
    const TlsPinningResult& pin, const std::string& sdir, const std::string& rk, bool enforce_dnssec,
    std::string_view ohost, bool writable_autr = true) noexcept {
    auto ctx = std::make_unique<UnboundEventContext>(loop, prof, disable_v6, ProtectMode::DirectProtected, &prot, nh ? nh : 1ULL);
    GuardConfig gcfg; gcfg.disable_ipv6 = disable_v6;
    if (!ctx->ok() || !ctx->configure_from_text(build_ub_cfg(pin, disable_v6, ohost), sdir) ||
        (enforce_dnssec && !apply_dnssec_to_context(*ctx, DnssecState::Enforcing, rk, writable_autr)) || !apply_unbound_guards(*ctx, gcfg)) return nullptr;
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
        if (auto u = parse_upstream_spec(tok)) {
            if (disable_v6 && u->ip.find(':') != std::string::npos) continue;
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
    cfg += "    local-zone: \"lan.\" always_nxdomain\n";
    {
        std::lock_guard<std::mutex> lk(g_horizon_mu);
        if (!g_horizon_eval.local_zone.empty() && g_horizon_eval.local_zone != "lan") {
            cfg += "    local-zone: \"" + g_horizon_eval.local_zone + ".\" always_nxdomain\n";
        }
        for (const auto& z : g_horizon_eval.sealed_zones) {
            if (!z.empty() && z != "lan" && z != g_horizon_eval.local_zone) {
                cfg += "    local-zone: \"" + z + ".\" always_nxdomain\n";
            }
        }
    }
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
    if (!input || !hint) return -1;
    bool ok_in = false, ok_h = false;
    std::string text = to_utf8_str(env, input, 4U * 1024U * 1024U, &ok_in);
    const std::string name = to_utf8_str(env, hint, 1024U, &ok_h);
    if (!ok_in || !ok_h || text.empty()) { awgcore::gateway::secure_clear(text); return -1; }
    auto profile = awgcore::awg::import_profile_auto(text, name, {.awg_go_cps_strict = true});
    awgcore::gateway::secure_clear(text);
    if (!profile) return -1;
    awgcore::gateway::secure_clear(profile.value.interface.private_key);
    for (auto& peer : profile.value.peers) if (peer.preshared_key) awgcore::gateway::secure_clear(*peer.preshared_key);
    return static_cast<jint>(profile.value.peers.size());
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeProfileToUapi)(JNIEnv* env, jobject, jstring input, jstring hint) {
    if (!input || !hint) return nullptr;
    bool ok_in = false, ok_h = false;
    std::string text = to_utf8_str(env, input, 4U * 1024U * 1024U, &ok_in);
    const std::string name = to_utf8_str(env, hint, 1024U, &ok_h);
    if (!ok_in || !ok_h || text.empty()) { awgcore::gateway::secure_clear(text); return nullptr; }
    auto profile = awgcore::awg::import_profile_auto(text, name, {.awg_go_cps_strict = true});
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
    const std::uint64_t expected = static_cast<std::uint64_t>(width) * static_cast<std::uint64_t>(height) * 4ULL;
    if (length < 0 || static_cast<std::uint64_t>(length) != expected) return nullptr;
    std::vector<std::uint8_t> rgba(static_cast<std::size_t>(length));
    env->GetByteArrayRegion(pixels, 0, length, reinterpret_cast<jbyte*>(rgba.data()));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return nullptr; }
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
    const std::uint64_t required = static_cast<std::uint64_t>(height - 1) * static_cast<std::uint64_t>(row_stride) +
        static_cast<std::uint64_t>(width);
    if (length < 0 || static_cast<std::uint64_t>(length) < required) return nullptr;
    std::vector<std::uint8_t> gray(static_cast<std::size_t>(width) * static_cast<std::size_t>(height));
    for (jint y = 0; y < height; ++y) {
        const std::uint64_t src_off = static_cast<std::uint64_t>(y) * static_cast<std::uint64_t>(row_stride);
        if (src_off > static_cast<std::uint64_t>(std::numeric_limits<jsize>::max())) {
            std::fill(gray.begin(), gray.end(), std::uint8_t{0});
            return nullptr;
        }
        env->GetByteArrayRegion(luma, static_cast<jsize>(src_off), width,
                                reinterpret_cast<jbyte*>(gray.data() + static_cast<std::size_t>(y) * static_cast<std::size_t>(width)));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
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
    const std::uint64_t nh = netHandle != 0 ? to_net_handle(netHandle) : g_current_net_handle.load(std::memory_order_acquire);
    JniProtectFd prot(nh, nh == 0ULL, awgcore::jni_rt::is_tunnel_active());
    awgcore::net::HostResolveFn res_fn;
#ifdef AWG_HAS_RESOLVER
    res_fn = [](std::string_view host, std::uint64_t net_h) -> std::string {
        auto ips = android_resolve_for_net(host, true, net_h);
        if (ips.empty() && net_h != 0ULL) ips = android_resolve_for_net(host, true, 0ULL);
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
    g_protector = nullptr;
    g_protect_mid = nullptr;
    g_resolve_uid_mid = nullptr;
    if (protector && env) {
        jclass cls = env->GetObjectClass(protector);
        jmethodID mid = cls ? env->GetMethodID(cls, "protect", "(I)Z") : nullptr;
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            mid = nullptr;
        }
        jmethodID uid_mid = cls ? env->GetMethodID(cls, "resolveConnectionOwnerUid", "(IIIII)I") : nullptr;
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            uid_mid = nullptr;
        }
        if (cls) env->DeleteLocalRef(cls);
        if (mid) {
            g_protector = env->NewGlobalRef(protector);
            g_protect_mid = mid;
            g_resolve_uid_mid = uid_mid;
        }
    }
    pthread_mutex_unlock(&g_prot_mu);
}

JNIEXPORT jint JNICALL AWG_JNI(nativeAwgCreateSession)(JNIEnv* env, jclass, jstring uapiStr, jlong netHandle) {
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    const std::string uapi = to_std_str(env, uapiStr);
    if (uapi.empty()) return -EINVAL;
    const std::uint64_t nh = to_net_handle(netHandle);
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
    const std::uint64_t nh = to_net_handle(netHandle);
    const bool is_lo = (step.resolved_ip.rfind("127.", 0) == 0 || step.resolved_ip == "::1");
    JniProtectFd prot(nh, is_lo || nh == 0, true);
    OsRng rng;
    PosixClock clk;
    std::string err;
    const bool ok = awgcore::awg::execute_send_payload_step(step, prot, rng, clk, nh, err);
    std::string json = std::string("{\"ok\":") + (ok ? "true" : "false") +
        ",\"protected_fds\":" + std::to_string(prot.protected_fds.load(std::memory_order_relaxed)) + ",\"error\":";
    append_json_escaped(json, err);
    json.push_back('}');
    return to_jstring_utf8(env, json);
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
    awgcore::jni_rt::stop_tunnel();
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
    if (n <= 0 || n > 65535) return vec_to_jbytes(env, make_dns_error_reply({}, 1));
    std::vector<std::uint8_t> query(static_cast<std::size_t>(n));
    env->GetByteArrayRegion(queryWire, 0, n, reinterpret_cast<jbyte*>(query.data()));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return vec_to_jbytes(env, make_dns_error_reply({}, 2)); }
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
    const std::uint64_t nh = to_net_handle(netHandle);
    JniProtectFd prot(nh, is_lo || nh == 0ULL);
    bool ok = false; int rcode = 2, ancount = 0;
    if (!sdir.empty() && pin.ok && !qwire.empty()) {
        if (rk_path.empty()) rk_path = sdir + "/root.key";
        EventLoop loop;
        if ((!enforce_dnssec || RootKeyManager::ensure_initialized(kDefaultRootKeyDs, rk_path)) && loop.ok()) {
            if (auto ctx = setup_unbound_ctx(loop, CacheProfile::Secondary256k512k, disable_v6, prot, nh, pin, sdir, rk_path, enforce_dnssec, ohost, false)) {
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

JNIEXPORT void JNICALL AWG_JNI(nativeResolverShutdown)(JNIEnv*, jclass) {
    awgcore::jni_rt::stop_tunnel();
    shutdown_session();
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
        env->ExceptionClear();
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
    const std::uint64_t nh = to_net_handle(netHandle);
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
    const std::uint64_t nh = to_net_handle(netHandle);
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
    const std::uint64_t nh = to_net_handle(netHandle);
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
    const std::uint64_t nh = to_net_handle(netHandle);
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
    const std::uint64_t nh = netHandle != 0 ? to_net_handle(netHandle) : g_current_net_handle.load(std::memory_order_acquire);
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
    bool disable_v6 = true;
#ifdef AWG_HAS_RESOLVER
    std::shared_ptr<ResolverSession> s; { std::lock_guard<std::mutex> lk(g_state_mu); s = g_session; }
    if (s) { state_dir = s->state_dir; disable_v6 = s->disable_ipv6; }
#endif
    auto prot = std::make_unique<JniProtectFd>(nh, nh == 0ULL, true);
    cfg.uapi = resolve_uapi_endpoints(cfg.uapi, *prot, nh, state_dir, disable_v6);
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
                step.resolved_ip = bootstrap_resolve_host_for_nh(host, *prot, nh, state_dir, disable_v6);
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
                    apply_dnssec_to_context(*ctx, dnssec, sp->root_key_path, false) && apply_unbound_guards(*ctx, gcfg)) {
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
    auto uid_resolver = [decider = g_policy_decider](
                            std::uint8_t proto,
                            std::uint32_t src_ip,
                            std::uint16_t src_port,
                            std::uint32_t dst_ip,
                            std::uint16_t dst_port) noexcept -> std::int32_t {
        if (!decider || !decider->has_app_rules()) {
            return -1;
        }
        return jni_resolve_connection_owner_uid(proto, src_ip, src_port, dst_ip, dst_port);
    };
    const int rc = awgcore::jni_rt::start_tunnel(
        cfg, std::move(prot), std::move(mk_res), std::move(post_res),
        g_policy_decider, std::move(uid_resolver));
#ifdef AWG_HAS_RESOLVER
    if (rc == 0 && s) {
        std::lock_guard<std::mutex> lk(s->mu);
        if (!s->shutting_down && s->loop) {
            (void)s->loop->post([s]() {
                UnboundEventContext* ctx = nullptr;
                { std::lock_guard<std::mutex> lk2(s->mu); if (!s->shutting_down) ctx = s->ctx.get(); }
                if (ctx) (void)ctx->flush_infra_all();
            });
        }
    }
#endif
    return static_cast<jint>(rc);
}

JNIEXPORT jint JNICALL AWG_JNI(nativeTunnelStartStandby)(
    JNIEnv* env, jclass, jint tunFd, jlong netHandle) {
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    const std::uint64_t nh = netHandle != 0 ? to_net_handle(netHandle) : g_current_net_handle.load(std::memory_order_acquire);
    if (nh != 0ULL) g_current_net_handle.store(nh, std::memory_order_release);
    awgcore::jni_rt::TunnelConfig cfg{};
    cfg.tun_fd = static_cast<int>(tunFd);
    cfg.net_handle = nh;
    cfg.split_mode = "direct";
    cfg.direct_standby = true;
    cfg.mtu = 1280U;
    cfg.tun_ipv4_host = 0x0AFF0002U;
    cfg.dns_ipv4_host = 0x0AFF0001U;
    auto prot = std::make_unique<JniProtectFd>(nh, nh == 0ULL, true);
    awgcore::jni_rt::MakeResolverFn mk_res;
    awgcore::jni_rt::PostFn post_res;
#ifdef AWG_HAS_RESOLVER
    std::shared_ptr<ResolverSession> s;
    { std::lock_guard<std::mutex> lk(g_state_mu); s = g_session; }
    if (s) {
        std::weak_ptr<ResolverSession> ws = s;
        post_res = [ws](std::function<void()> fn) {
            auto sp = ws.lock();
            if (!sp) return false;
            std::lock_guard<std::mutex> lk(sp->mu);
            return !sp->shutting_down && sp->loop && sp->loop->post(std::move(fn));
        };
        mk_res = [ws, post_res](awgcore::jni_rt::PostFn post_to_tun) -> std::unique_ptr<awgcore::ports::IAsyncResolver> {
            auto sp = ws.lock();
            if (!sp) return nullptr;
            AsyncDnsFront* direct_front = nullptr;
            { std::lock_guard<std::mutex> lk(sp->mu); if (!sp->shutting_down && !sp->loop_exited) direct_front = sp->front.get(); }
            if (!direct_front) return nullptr;
            auto cross = std::make_unique<CrossLoopAsyncResolver>(*direct_front, post_res, std::move(post_to_tun));
            auto filtered = std::make_unique<awgcore::service::FilteredAsyncResolver>(
                *cross, g_filter_engine, g_posix_clock, g_policy_decider.get());
            return std::make_unique<TunnelScopedResolver>(
                sp, nullptr, std::move(cross), nullptr, nullptr, std::move(filtered));
        };
    }
#endif
    awgcore::policy::Rules r = g_policy_decider->snapshot_rules();
    r.tunnel_active = false;
    r.default_vpn = false;
    r.kill_switch = false;
    r.trusted_horizon = g_horizon_trusted.load(std::memory_order_acquire);
    g_policy_decider->update_rules(std::move(r));
    auto uid_resolver = [decider = g_policy_decider](
                            std::uint8_t proto,
                            std::uint32_t src_ip,
                            std::uint16_t src_port,
                            std::uint32_t dst_ip,
                            std::uint16_t dst_port) noexcept -> std::int32_t {
        if (!decider || !decider->has_app_rules()) {
            return -1;
        }
        return jni_resolve_connection_owner_uid(proto, src_ip, src_port, dst_ip, dst_port);
    };
    const int rc = awgcore::jni_rt::start_tunnel(
        cfg, std::move(prot), std::move(mk_res), std::move(post_res),
        g_policy_decider, std::move(uid_resolver));
    return static_cast<jint>(rc);
}

JNIEXPORT void JNICALL AWG_JNI(nativeTunnelStop)(JNIEnv*, jclass) {
    awgcore::jni_rt::stop_tunnel();
#ifdef AWG_HAS_RESOLVER
    std::shared_ptr<ResolverSession> s; { std::lock_guard<std::mutex> lk(g_state_mu); s = g_session; }
    if (s) {
        std::lock_guard<std::mutex> lk(s->mu);
        if (!s->shutting_down && s->loop) {
            (void)s->loop->post([s]() {
                UnboundEventContext* ctx = nullptr;
                { std::lock_guard<std::mutex> lk2(s->mu); if (!s->shutting_down) ctx = s->ctx.get(); }
                if (ctx) (void)ctx->flush_infra_all();
            });
        }
    }
#endif
}

JNIEXPORT void JNICALL AWG_JNI(nativeOnNetworkChanged)(JNIEnv*, jclass, jlong netHandle) {
    const std::uint64_t nh = to_net_handle(netHandle);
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
    std::string def_r = to_utf8_str(env, defaultRules, 16U * 1024U * 1024U, &ok_d);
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
    if (env->ExceptionCheck()) { env->ExceptionClear(); return 0; }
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
    const bool tunnel_off = (js.find("\"tunnel_active\":false") != std::string::npos ||
                             js.find("\"tunnel_active\": false") != std::string::npos);
    std::string cfg_js = js;
    if (!tunnel_off && ((!has_tip && js.find("\"tun_ipv4\"") == std::string::npos) ||
                        (!has_tdns && js.find("\"tunnel_dns\"") == std::string::npos))) {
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
        if (tunnel_off) {
            if (!has_tdns) g_tunnel_dns_upstream.clear();
            if (!has_sp) g_send_payload_json.clear();
            if (!has_tip) g_tun_ipv4_host = 0x0AFF0002u;
            if (!has_ldns) g_dns_ipv4_host = 0x0AFF0001u;
            if (js.find("\"mtu\":") == std::string::npos) g_tun_mtu = 1280U;
        }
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

JNIEXPORT jboolean JNICALL AWG_JNI(nativePolicyApplyFiles)(
    JNIEnv* env, jclass, jstring policyConf, jstring directExcConf, jstring appSplitConf,
    jstring splitMode, jstring splitRoutes, jboolean tunnelActive,
    jboolean horizonTrusted, jboolean horizonStandby, jstring pkgUidMap) {
    bool ok1 = false, ok2 = false, ok3 = false, ok4 = false, ok5 = false, ok6 = false;
    const std::string pconf = to_utf8_str(env, policyConf, 1024U * 1024U, &ok1);
    const std::string dexc = to_utf8_str(env, directExcConf, 1024U * 1024U, &ok2);
    const std::string aspl = to_utf8_str(env, appSplitConf, 1024U * 1024U, &ok3);
    const std::string smode = to_utf8_str(env, splitMode, 64U, &ok4);
    const std::string sroutes = to_utf8_str(env, splitRoutes, 1024U * 1024U, &ok5);
    const std::string pmap = to_utf8_str(env, pkgUidMap, 1024U * 1024U, &ok6);
    if (!ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6) {
        return JNI_FALSE;
    }
    std::unordered_map<std::string, std::int32_t> uid_map;
    std::size_t pos = 0;
    while (pos < pmap.size()) {
        const std::size_t nl = pmap.find('\n', pos);
        const std::string_view line = (nl == std::string::npos)
            ? std::string_view(pmap).substr(pos)
            : std::string_view(pmap).substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? pmap.size() : nl + 1;
        const std::size_t eq = line.find('=');
        if (eq == std::string_view::npos || eq == 0) {
            continue;
        }
        std::int32_t uid = -1;
        const std::string_view val = line.substr(eq + 1);
        const auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), uid, 10);
        if (ec == std::errc{} && ptr == val.data() + val.size() && uid >= 0) {
            uid_map.emplace(std::string(line.substr(0, eq)), uid);
        }
    }
    const bool applied = g_policy_decider->apply_policy_files(
        pconf, dexc, aspl, smode, sroutes,
        tunnelActive == JNI_TRUE, horizonTrusted == JNI_TRUE, horizonStandby == JNI_TRUE,
        [&uid_map](std::string_view pkg) -> std::optional<std::int32_t> {
            const auto it = uid_map.find(std::string(pkg));
            return (it != uid_map.end()) ? std::optional<std::int32_t>(it->second) : std::nullopt;
        });
    if (applied) {
        g_policy_configured.store(true, std::memory_order_release);
    }
    return applied ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeCtrlExplainJson)(
    JNIEnv* env, jclass, jstring target, jint dstPort, jint proto, jint uid) {
    bool ok_t = false;
    const std::string tgt = to_utf8_str(env, target, 1024U, &ok_t);
    if (!ok_t || tgt.empty()) {
        return to_jstring_utf8(env, "{\"ok\":false,\"cmd\":\"explain\",\"error\":\"invalid_target\"}");
    }
    const awgcore::policy::Rules rules = g_policy_decider->snapshot_rules();
    const awgcore::policy::PolicyEngine engine(rules);
    awgcore::horizon::HorizonEvaluation heval;
    {
        std::lock_guard<std::mutex> lk(g_horizon_mu);
        heval = g_horizon_eval;
    }
    std::string tdns;
    {
        std::lock_guard<std::mutex> lk(g_tunnel_dns_mu);
        tdns = g_tunnel_dns_upstream;
    }
    awgcore::ctrl::DnsExplainInput dns;
    dns.default_mode = rules.default_vpn ? "vpn" : "direct";
    dns.tunnel_active = rules.tunnel_active;
    dns.ru_tld_bypass_active = rules.ru_tld_bypass;
    dns.horizon_trusted = rules.trusted_horizon || heval.trusted;
    dns.horizon_standby_home_gateway = heval.standby_home_gateway;
    dns.horizon_local_zone = heval.local_zone;
    dns.horizon_local_dns = heval.local_dns_servers;
    dns.horizon_sealed_zones = heval.sealed_zones;
    dns.root_dot_upstreams = {"1.1.1.1@853#cloudflare-dns.com", "9.9.9.9@853#dns.quad9.net"};
    if (!tdns.empty()) {
        std::size_t p = 0;
        while (p < tdns.size()) {
            const std::size_t c = tdns.find(',', p);
            std::string_view tok = (c == std::string_view::npos) ? std::string_view(tdns).substr(p) : std::string_view(tdns).substr(p, c - p);
            p = (c == std::string_view::npos) ? tdns.size() : c + 1U;
            while (!tok.empty() && (tok.front() == ' ' || tok.front() == '\t')) tok.remove_prefix(1);
            while (!tok.empty() && (tok.back() == ' ' || tok.back() == '\t')) tok.remove_suffix(1);
            if (!tok.empty()) dns.tunnel_dns.emplace_back(tok);
        }
    }
    for (const auto& dr : rules.domains) {
        if (dr.direction == awgcore::ports::Direction::Vpn) {
            dns.vpn_domains.push_back(dr.suffix);
        } else if (dr.direction == awgcore::ports::Direction::Direct) {
            dns.direct_domains.push_back(dr.suffix);
        }
    }
    const awgcore::ports::Proto p = (proto == 17) ? awgcore::ports::Proto::Udp
                                  : ((proto == 1) ? awgcore::ports::Proto::Icmp : awgcore::ports::Proto::Tcp);
    const std::uint16_t dp = (dstPort > 0 && dstPort <= 65535) ? static_cast<std::uint16_t>(dstPort) : 443U;
    auto exp = awgcore::ctrl::evaluate_policy_decision(
        tgt, engine, dns, dp, p, static_cast<std::int32_t>(uid));
    if (exp.is_ip) {
        in_addr a4{};
        if (::inet_pton(AF_INET, tgt.c_str(), &a4) == 1) {
            const auto live_dec = g_policy_decider->decide(
                {ntohl(a4.s_addr), dp, p, static_cast<std::int32_t>(uid)});
            if (live_dec.dir == awgcore::ports::Direction::Block ||
                std::string_view(live_dec.rule).starts_with("app_firewall_") ||
                std::string_view(live_dec.rule) == "pause_passthrough") {
                exp.direction = (live_dec.dir == awgcore::ports::Direction::Block) ? "block"
                              : ((live_dec.dir == awgcore::ports::Direction::Vpn) ? "vpn" : "direct");
                exp.matched_rule = live_dec.rule;
            }
        }
    } else {
        const auto live_dec = g_policy_decider->decide({0xCB007101U, dp, p, static_cast<std::int32_t>(uid)});
        const std::string_view lrule(live_dec.rule);
        if (lrule.starts_with("app_firewall_") || lrule == "kill_switch_block" || lrule == "pause_passthrough") {
            exp.direction = (live_dec.dir == awgcore::ports::Direction::Block) ? "block"
                          : ((live_dec.dir == awgcore::ports::Direction::Vpn) ? "vpn" : "direct");
            exp.matched_rule = live_dec.rule;
        }
    }
    return to_jstring_utf8(env, awgcore::ctrl::render_explain_json(exp));
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeCtrlAuditJson)(
    JNIEnv* env, jclass, jboolean resolverOk, jboolean rootKeyWritable) {
    const awgcore::policy::Rules rules = g_policy_decider->snapshot_rules();
    bool disable_v6 = true;
#ifdef AWG_HAS_RESOLVER
    {
        std::lock_guard<std::mutex> lk(g_state_mu);
        if (g_session) disable_v6 = g_session->disable_ipv6;
    }
#endif
    awgcore::ctrl::AuditSnapshot snap;
    snap.tunnel_active = rules.tunnel_active || awgcore::jni_rt::is_tunnel_active();
    snap.kill_switch = rules.kill_switch;
    snap.ru_bypass_enabled = rules.ru_tld_bypass || !rules.direct_intervals.empty();
    snap.ru_intervals_count = rules.direct_intervals.size();
    snap.block_client_doh = g_policy_decider->block_client_doh();
    snap.doh_endpoints_count = g_policy_decider->doh_endpoint_count();
    snap.resolver_ok = (resolverOk == JNI_TRUE);
    snap.root_key_writable = (rootKeyWritable == JNI_TRUE);
    snap.disable_ipv6 = disable_v6;
    snap.ipv6_blocked = disable_v6;
    return to_jstring_utf8(env, awgcore::ctrl::render_audit_json(snap));
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeRuFeedPublishJson)(
    JNIEnv* env, jclass, jstring rawZoneText, jstring directExceptionsText, jstring stateDir) {
    bool ok1 = false, ok2 = false, ok3 = false;
    const std::string raw = to_utf8_str(env, rawZoneText, awgcore::feed::kRuFeedMaxBytes, &ok1);
    const std::string dexc = to_utf8_str(env, directExceptionsText, 1024U * 1024U, &ok2);
    const std::string sdir = to_utf8_str(env, stateDir, 4096U, &ok3);
    if (!ok1 || !ok2 || !ok3 || sdir.empty()) {
        return to_jstring_utf8(env, "{\"ok\":false,\"error\":\"invalid_input\"}");
    }
    const auto r = awgcore::feed::publish_ru_prefixes(raw, dexc, sdir);
    if (r.ok && !r.packed_merged_intervals.empty()) {
        auto ivs = awgcore::policy::parse_packed_ru_intervals(r.packed_merged_intervals);
        if (!ivs.empty()) {
            (void)g_policy_decider->set_ru_intervals(std::move(ivs));
        }
    }
    std::string js = std::string("{\"ok\":") + (r.ok ? "true" : "false") +
        ",\"base_count\":" + std::to_string(r.base_count) +
        ",\"merged_count\":" + std::to_string(r.merged_count) +
        ",\"vpn_override_count\":" + std::to_string(r.vpn_override_count) +
        ",\"old_sha256\":";
    append_json_escaped(js, r.old_sha256);
    js += ",\"new_sha256\":";
    append_json_escaped(js, r.new_sha256);
    js += ",\"error\":";
    append_json_escaped(js, r.error);
    js.push_back('}');
    return to_jstring_utf8(env, js);
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeRuFeedRollbackJson)(
    JNIEnv* env, jclass, jstring stateDir, jstring expectedSha256, jstring directExceptionsText) {
    bool ok1 = false, ok2 = false, ok3 = false;
    const std::string sdir = to_utf8_str(env, stateDir, 4096U, &ok1);
    const std::string exp = to_utf8_str(env, expectedSha256, 128U, &ok2);
    const std::string dexc = to_utf8_str(env, directExceptionsText, 1024U * 1024U, &ok3);
    if (!ok1 || !ok2 || !ok3 || sdir.empty()) {
        return to_jstring_utf8(env, "{\"ok\":false,\"error\":\"invalid_input\"}");
    }
    const auto r = awgcore::feed::rollback_ru_table(sdir, exp, dexc);
    if (r.ok && !r.packed_intervals.empty()) {
        auto ivs = awgcore::policy::parse_packed_ru_intervals(r.packed_intervals);
        if (!ivs.empty()) {
            (void)g_policy_decider->set_ru_intervals(std::move(ivs));
        }
    }
    std::string js = std::string("{\"ok\":") + (r.ok ? "true" : "false") +
        ",\"previous_sha256\":";
    append_json_escaped(js, r.previous_sha256);
    js += ",\"restored_sha256\":";
    append_json_escaped(js, r.restored_sha256);
    js += ",\"error\":";
    append_json_escaped(js, r.error);
    js.push_back('}');
    return to_jstring_utf8(env, js);
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeFeedValidate)(JNIEnv* env, jclass, jstring candidate, jlong prevRules) {
    bool ok_c = false;
    std::string cand = to_utf8_str(env, candidate, 16U * 1024U * 1024U, &ok_c);
    if (!ok_c) return to_jstring_utf8(env, "{\"ok\":false,\"valid_rules\":0,\"allow_rules\":0,\"ratio_pct\":0,\"error\":\"invalid input\"}");
    const std::size_t prev = prevRules <= 0 ? 0U
        : (static_cast<std::uint64_t>(prevRules) > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())
               ? std::numeric_limits<std::size_t>::max()
               : static_cast<std::size_t>(prevRules));
    const auto v = awgcore::feed::validate_adblock_feed(cand, prev);
    std::string json = std::string("{\"ok\":") + (v.ok ? "true" : "false") +
        ",\"valid_rules\":" + std::to_string(v.valid_rules) +
        ",\"allow_rules\":" + std::to_string(v.allow_rules) +
        ",\"ratio_pct\":" + std::to_string(v.ratio_pct) + ",\"error\":";
    append_json_escaped(json, v.error);
    json.push_back('}');
    return to_jstring_utf8(env, json);
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeAdblockProbeJson)(
    JNIEnv* env, jclass, jstring blockedDomain, jstring controlDomain, jstring verdictStr, jlong netHandle) {
    bool ok1 = false, ok2 = false, ok3 = false;
    const std::string blocked = to_utf8_str(env, blockedDomain, 256U, &ok1);
    const std::string control = to_utf8_str(env, controlDomain, 256U, &ok2);
    const std::string verdict = to_utf8_str(env, verdictStr, 32U, &ok3);
    if (!ok1 || !ok2 || !ok3 || blocked.empty() || control.empty()) {
        return to_jstring_utf8(env, "{\"ok\":false,\"error\":\"invalid_input\"}");
    }
    const std::string eff_verdict = verdict.empty() ? "always_null" : verdict;
#ifdef AWG_HAS_RESOLVER
    const std::uint64_t nh = netHandle != 0 ? to_net_handle(netHandle) : g_current_net_handle.load(std::memory_order_acquire);
    std::shared_ptr<ResolverSession> sess;
    {
        std::lock_guard<std::mutex> lk(g_state_mu);
        sess = g_session;
    }
    struct LiveProbeUpstream final : awgcore::ports::IAsyncResolver {
        std::uint64_t nh{0};
        std::shared_ptr<ResolverSession> sess;
        LiveProbeUpstream(std::uint64_t h, std::shared_ptr<ResolverSession> s) noexcept
            : nh(h), sess(std::move(s)) {}
        bool resolve_wire_async(std::span<const std::uint8_t> query, WireCb cb) noexcept override {
            const auto qv = awgcore::resolver::parse_dns_query(query);
            if (!qv || !cb) {
                return false;
            }
            if (sess) {
                auto w = std::make_shared<WireWait>();
                std::vector<std::uint8_t> qcopy(query.begin(), query.end());
                bool posted = false;
                {
                    std::lock_guard<std::mutex> lk(sess->mu);
                    if (!sess->shutting_down && sess->loop && sess->front) {
                        std::erase_if(sess->waiters, [](const auto& wp) { return wp.expired(); });
                        sess->waiters.push_back(w);
                        auto sp = sess;
                        posted = sess->loop->post([sp, w, qcopy = std::move(qcopy)]() {
                            AsyncDnsFront* front = nullptr;
                            {
                                std::lock_guard<std::mutex> lk(sp->mu);
                                if (!sp->shutting_down) front = sp->front.get();
                            }
                            if (!front || !front->resolve_wire_async(qcopy, [w](std::vector<std::uint8_t> r) {
                                {
                                    std::lock_guard<std::mutex> wlk(w->mu);
                                    w->rep = std::move(r);
                                    w->done = true;
                                }
                                w->cv.notify_all();
                            })) {
                                {
                                    std::lock_guard<std::mutex> wlk(w->mu);
                                    w->done = true;
                                }
                                w->cv.notify_all();
                            }
                        });
                    }
                }
                if (posted) {
                    std::unique_lock<std::mutex> wlk(w->mu);
                    w->cv.wait_for(wlk, std::chrono::milliseconds(5000), [&] { return w->done || w->cancelled; });
                    if (w->done && w->rep.size() >= 12U) {
                        cb(std::move(w->rep));
                        return true;
                    }
                }
            }
            auto ips = android_resolve_for_net(qv->qname, true, nh);
            if (ips.empty() && nh != 0ULL) {
                ips = android_resolve_for_net(qv->qname, true, 0ULL);
            }
            std::vector<std::uint8_t> rep(query.begin(), query.begin() + static_cast<std::ptrdiff_t>(qv->qd_end));
            rep[2] = static_cast<std::uint8_t>(0x80U | (query[2] & 0x01U));
            rep[3] = ips.empty() ? 0x82U : 0x80U;
            std::fill_n(rep.begin() + 6, 6, std::uint8_t{0});
            std::uint16_t an = 0;
            for (const auto& ip : ips) {
                in_addr a4{};
                if (::inet_pton(AF_INET, ip.c_str(), &a4) != 1) continue;
                const std::uint32_t h = ntohl(a4.s_addr);
                rep.insert(rep.end(), {
                    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
                    0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
                    static_cast<std::uint8_t>((h >> 24U) & 0xFFU),
                    static_cast<std::uint8_t>((h >> 16U) & 0xFFU),
                    static_cast<std::uint8_t>((h >> 8U) & 0xFFU),
                    static_cast<std::uint8_t>(h & 0xFFU),
                });
                ++an;
            }
            rep[6] = static_cast<std::uint8_t>((an >> 8U) & 0xFFU);
            rep[7] = static_cast<std::uint8_t>(an & 0xFFU);
            cb(std::move(rep));
            return true;
        }
    };
    LiveProbeUpstream upstream(nh, std::move(sess));
    awgcore::service::FilteredAsyncResolver filtered(upstream, g_filter_engine, g_posix_clock, nullptr);
    auto run_one = [&](const std::string& qname) {
        std::vector<std::uint8_t> wire_rep;
        const auto qwire = build_wire_query(qname, 1);
        if (!qwire.empty()) {
            (void)filtered.resolve_wire_async(qwire, [&](std::vector<std::uint8_t> r) {
                wire_rep = std::move(r);
            });
        }
        return wire_rep;
    };
    const auto blocked_rep = run_one(blocked);
    const auto control_rep = run_one(control);
    const auto eval = awgcore::feed::evaluate_adblock_probe(
        blocked, blocked_rep, control, control_rep, eff_verdict);
    return to_jstring_utf8(env, awgcore::feed::adblock_probe_to_json(eval));
#else
    (void)netHandle;
    return to_jstring_utf8(env, "{\"ok\":false,\"error\":\"resolver_disabled\"}");
#endif
}

JNIEXPORT jboolean JNICALL AWG_JNI(nativeHorizonProbe)(
    JNIEnv* env, jclass, jint fd, jlong netHandle, jboolean spkiMatched) {
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    const std::uint64_t nh = to_net_handle(netHandle);
    JniProtectFd prot(nh, nh == 0ULL);
    awgcore::horizon::HorizonMonitor mon(prot, g_posix_clock);
    const bool trusted = mon.probe(static_cast<int>(fd), nh, spkiMatched == JNI_TRUE);
    g_horizon_trusted.store(trusted, std::memory_order_release);
    g_policy_decider->set_horizon_trusted(trusted);
    return trusted ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeHorizonEvaluateJson)(
    JNIEnv* env, jclass, jstring profilesConfText, jstring uplinksText,
    jlong netHandle, jboolean autoHomeHorizon, jint timeoutMs) {
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    bool ok_p = false, ok_u = false;
    const std::string ptxt = to_utf8_str(env, profilesConfText, 256U * 1024U, &ok_p);
    const std::string utxt = to_utf8_str(env, uplinksText, 64U * 1024U, &ok_u);
    if (!ok_p || !ok_u) {
        return to_jstring_utf8(env, "{\"trusted\":false,\"standby_home_gateway\":false,\"reason\":\"invalid input\"}");
    }
    const auto bundle = parse_horizon_bundle(ptxt);
    const auto uplinks = parse_uplinks_text(utxt);
    const std::uint64_t nh = netHandle != 0 ? to_net_handle(netHandle) : g_current_net_handle.load(std::memory_order_acquire);
    const int tmo = (timeoutMs >= 100 && timeoutMs <= 10000) ? static_cast<int>(timeoutMs) : awgcore::horizon::kHorizonProbeTimeoutMs;
    awgcore::horizon::HorizonEvaluation eval;
    if (bundle.has_malformed) {
        eval.trusted = false;
        eval.standby_home_gateway = false;
        eval.reason = "malformed horizon config";
        eval.sealed_zones.push_back("lan");
        for (const auto& p : bundle.profiles) {
            if (!p.local_zone.empty() && std::find(eval.sealed_zones.begin(), eval.sealed_zones.end(), p.local_zone) == eval.sealed_zones.end()) {
                eval.sealed_zones.push_back(p.local_zone);
            }
        }
        for (const auto& mz : bundle.malformed_zones) {
            if (!mz.empty() && std::find(eval.sealed_zones.begin(), eval.sealed_zones.end(), mz) == eval.sealed_zones.end()) {
                eval.sealed_zones.push_back(mz);
            }
        }
    } else {
        auto prober = [nh](std::string_view host, std::uint16_t port, std::string_view sni, int ptmo) {
            const bool is_lo = (host == "127.0.0.1" || host == "::1");
            JniProtectFd per_call_prot(nh, is_lo || nh == 0ULL);
            return awgcore::horizon::probe_tls_spki_pin(host, port, sni, per_call_prot, nh, ptmo);
        };
        eval = awgcore::horizon::evaluate_horizons(
            bundle.profiles, uplinks, autoHomeHorizon == JNI_TRUE, prober, tmo);
    }
    const bool tun_active = awgcore::jni_rt::is_tunnel_active();
    std::string ca_bundle;
#ifdef AWG_HAS_RESOLVER
    std::shared_ptr<ResolverSession> sess;
    {
        std::lock_guard<std::mutex> lk(g_state_mu);
        sess = g_session;
    }
    if (sess) {
        const auto pin = resolve_with_pinning(sess->state_dir, sess->tls_bundle_path);
        if (pin.ok) ca_bundle = pin.resolved_cert_bundle_path;
    }
#endif
    bool need_dot_probe = false;
    if (!tun_active && eval.trusted && !eval.root_fallback_gateway.empty()) {
        std::lock_guard<std::mutex> lk(g_horizon_mu);
        const bool cached = g_home_dot_recheck.fallback_active() &&
                            g_home_dot_recheck.fallback_gateway() == eval.root_fallback_gateway &&
                            g_posix_clock.monotonic_ms() < g_home_dot_recheck.next_recheck_ms();
        need_dot_probe = !cached;
    }
    bool probed_dot_ok = true;
    if (need_dot_probe && !ca_bundle.empty()) {
        JniProtectFd dprot(nh, nh == 0ULL);
        probed_dot_ok = awgcore::horizon::probe_tls_verified(
            "1.1.1.1", 853, "cloudflare-dns.com", ca_bundle, dprot, nh, awgcore::horizon::kHomeDotProbeTimeoutMs);
        if (!probed_dot_ok) {
            probed_dot_ok = awgcore::horizon::probe_tls_verified(
                "9.9.9.9", 853, "dns.quad9.net", ca_bundle, dprot, nh, awgcore::horizon::kHomeDotProbeTimeoutMs);
        }
    }
    bool dot_fallback = false;
    bool horizon_changed = false;
    {
        std::lock_guard<std::mutex> lk(g_horizon_mu);
        dot_fallback = g_home_dot_recheck.update(eval, tun_active, [&]() { return probed_dot_ok; });
        horizon_changed = (g_horizon_eval.trusted != eval.trusted) ||
                          (g_horizon_eval.local_zone != eval.local_zone) ||
                          (g_horizon_eval.local_dns_servers != eval.local_dns_servers) ||
                          (g_horizon_eval.sealed_zones != eval.sealed_zones) ||
                          (g_horizon_dot_fallback != dot_fallback);
        g_horizon_eval = eval;
        g_horizon_dot_fallback = dot_fallback;
    }
    g_horizon_trusted.store(eval.trusted, std::memory_order_release);
    g_policy_decider->set_horizon_state(eval.trusted, eval.local_zone, eval.local_dns_servers);
#ifdef AWG_HAS_RESOLVER
    if (horizon_changed && sess) {
        const TlsPinningResult pin = resolve_with_pinning(sess->state_dir, sess->tls_bundle_path);
        if (pin.ok) {
            std::string tdns;
            {
                std::lock_guard<std::mutex> lk(g_tunnel_dns_mu);
                tdns = g_tunnel_dns_upstream;
            }
            const std::string direct_cfg = build_ub_cfg(pin, sess->disable_ipv6, "");
            const std::string tun_cfg = build_tunnel_ub_cfg(pin, sess->disable_ipv6, tdns, nullptr);
            std::lock_guard<std::mutex> lk(sess->mu);
            if (!sess->shutting_down && sess->loop && !sess->loop_exited) {
                (void)sess->loop->post([sess, direct_cfg, tun_cfg]() {
                    UnboundEventContext* direct_ctx = nullptr;
                    std::shared_ptr<TunnelLoopState> tls;
                    {
                        std::lock_guard<std::mutex> slk(sess->mu);
                        if (!sess->shutting_down) {
                            direct_ctx = sess->ctx.get();
                            tls = sess->tunnel_loop_state.lock();
                        }
                    }
                    if (direct_ctx) (void)direct_ctx->reconfigure_from_text(direct_cfg, sess->state_dir);
                    if (tls) {
                        std::lock_guard<std::mutex> tlk(tls->mu);
                        if (tls->ctx && !tls->destroyed) (void)tls->ctx->reconfigure_from_text(tun_cfg, sess->state_dir);
                    }
                });
            }
        }
    }
#endif
    std::string js = awgcore::horizon::evaluation_to_json(eval);
    if (!js.empty() && js.back() == '}') {
        js.pop_back();
        js += std::string(",\"home_dot_fallback\":") + (dot_fallback ? "true" : "false") + "}";
    }
    return to_jstring_utf8(env, js);
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeHorizonStatusJson)(JNIEnv* env, jclass) {
    awgcore::horizon::HorizonEvaluation eval;
    bool dot_fallback = false;
    {
        std::lock_guard<std::mutex> lk(g_horizon_mu);
        eval = g_horizon_eval;
        dot_fallback = g_horizon_dot_fallback;
    }
    std::string js = awgcore::horizon::evaluation_to_json(eval);
    if (!js.empty() && js.back() == '}') {
        js.pop_back();
        js += std::string(",\"home_dot_fallback\":") + (dot_fallback ? "true" : "false") + "}";
    }
    return to_jstring_utf8(env, js);
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeTetherEvaluateJson)(
    JNIEnv* env, jclass, jstring configuredMode, jstring dumpsysText, jstring ipAddrJson,
    jboolean tunnelActive, jboolean lockdownEnabled, jboolean killSwitch,
    jboolean rootAvailable, jboolean fullRulesInstalled) {
    bool ok1 = false, ok2 = false, ok3 = false;
    const std::string mode_s = to_utf8_str(env, configuredMode, 32U, &ok1);
    const std::string dump_s = to_utf8_str(env, dumpsysText, 512U * 1024U, &ok2);
    const std::string ip_s = to_utf8_str(env, ipAddrJson, 256U * 1024U, &ok3);
    if (!ok1 || !ok2 || !ok3) {
        return to_jstring_utf8(env, "{\"ok\":false,\"status\":\"error\",\"error\":\"invalid_input\"}");
    }
    const auto mode = awgcore::net::parse_tether_mode(mode_s);
    if (!mode) {
        return to_jstring_utf8(env, "{\"ok\":false,\"status\":\"error\",\"error\":\"invalid_tether_mode\"}");
    }
    const auto dsnap = awgcore::net::parse_dumpsys_tethering(dump_s);
    const auto ip_ifaces = awgcore::net::parse_ip_json_tether_ifaces(ip_s);
    awgcore::net::TetherProbeInput in;
    in.configured_mode = *mode;
    in.tunnel_active = (tunnelActive == JNI_TRUE) || awgcore::jni_rt::is_tunnel_active();
    in.lockdown_enabled = (lockdownEnabled == JNI_TRUE);
    in.kill_switch = (killSwitch == JNI_TRUE);
    in.bpf_offload_enabled = dsnap.bpf_offload_enabled;
    in.root_available = (rootAvailable == JNI_TRUE);
    in.full_rules_installed = (fullRulesInstalled == JNI_TRUE);
    in.upstream_iface = dsnap.upstream_iface;
    in.active_tether_ifaces = dsnap.active_ifaces;
    for (const auto& iface : ip_ifaces) {
        if (std::find(in.active_tether_ifaces.begin(), in.active_tether_ifaces.end(), iface) == in.active_tether_ifaces.end()) {
            in.active_tether_ifaces.push_back(iface);
        }
    }
    return to_jstring_utf8(env, awgcore::net::tether_evaluation_to_json(awgcore::net::evaluate_tether(in)));
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeTetherRootPlanJson)(
    JNIEnv* env, jclass, jstring op, jstring ifacesCsv, jstring tunIface,
    jint fwmark, jint tableId, jint mssClamp) {
    bool ok1 = false, ok2 = false, ok3 = false;
    const std::string op_s = to_utf8_str(env, op, 32U, &ok1);
    const std::string csv = to_utf8_str(env, ifacesCsv, 4096U, &ok2);
    const std::string tun = to_utf8_str(env, tunIface, 64U, &ok3);
    if (!ok1 || !ok2 || !ok3 || fwmark <= 0 || tableId <= 0 || mssClamp <= 0 || mssClamp > 65535) {
        return to_jstring_utf8(env, "{\"ok\":false,\"commands\":[],\"error\":\"invalid_input\"}");
    }
    std::vector<std::string> ifaces;
    std::size_t p = 0;
    while (p < csv.size()) {
        const std::size_t c = csv.find(',', p);
        std::string_view tok = (c == std::string::npos) ? std::string_view(csv).substr(p) : std::string_view(csv).substr(p, c - p);
        p = (c == std::string::npos) ? csv.size() : c + 1U;
        while (!tok.empty() && (tok.front() == ' ' || tok.front() == '\t')) tok.remove_prefix(1);
        while (!tok.empty() && (tok.back() == ' ' || tok.back() == '\t')) tok.remove_suffix(1);
        if (!tok.empty()) ifaces.emplace_back(tok);
    }
    if (op_s != "install" && op_s != "remove") {
        return to_jstring_utf8(env, "{\"ok\":false,\"commands\":[],\"error\":\"invalid_op\"}");
    }
    const auto plan = (op_s == "remove")
        ? awgcore::net::build_full_tether_remove_commands(
              ifaces, tun, static_cast<std::uint32_t>(fwmark), static_cast<std::uint32_t>(tableId), static_cast<std::uint16_t>(mssClamp))
        : awgcore::net::build_full_tether_install_commands(
              ifaces, tun, static_cast<std::uint32_t>(fwmark), static_cast<std::uint32_t>(tableId), static_cast<std::uint16_t>(mssClamp));
    return to_jstring_utf8(env, awgcore::net::tether_root_plan_to_json(plan));
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeTetherDetectLeftoversJson)(
    JNIEnv* env, jclass, jstring ipRuleOut, jstring mangleOut, jstring natOut, jstring filterOut,
    jint fwmark, jint tableId) {
    bool ok1 = false, ok2 = false, ok3 = false, ok4 = false;
    const std::string r_s = to_utf8_str(env, ipRuleOut, 256U * 1024U, &ok1);
    const std::string m_s = to_utf8_str(env, mangleOut, 256U * 1024U, &ok2);
    const std::string n_s = to_utf8_str(env, natOut, 256U * 1024U, &ok3);
    const std::string f_s = to_utf8_str(env, filterOut, 256U * 1024U, &ok4);
    if (!ok1 || !ok2 || !ok3 || !ok4 || fwmark <= 0 || tableId <= 0) {
        return to_jstring_utf8(env, "{\"ok\":false,\"leftovers\":[],\"count\":0}");
    }
    const auto items = awgcore::net::detect_tether_leftovers(
        r_s, m_s, n_s, static_cast<std::uint32_t>(fwmark), static_cast<std::uint32_t>(tableId), f_s);
    std::string js = "{\"ok\":true,\"count\":" + std::to_string(items.size()) + ",\"leftovers\":[";
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0U) js.push_back(',');
        append_json_escaped(js, items[i]);
    }
    js += "]}";
    return to_jstring_utf8(env, js);
}

JNIEXPORT jint JNICALL AWG_JNI(nativePolicySetFirewallJson)(
    JNIEnv* env, jclass, jstring firewallJson, jstring transport) {
    bool ok1 = false, ok2 = false;
    const std::string fjs = to_utf8_str(env, firewallJson, 256U * 1024U, &ok1);
    const std::string tr = to_utf8_str(env, transport, 32U, &ok2);
    if (!ok1 || !ok2) return -EINVAL;
    auto rules = awgcore::policy::parse_app_firewall_json(fjs);
    const jint count = static_cast<jint>(rules.size());
    g_policy_decider->set_firewall_rules(std::move(rules));
    if (!tr.empty()) {
        g_policy_decider->set_net_transport(awgcore::policy::parse_net_transport(tr));
    }
    return count;
}

JNIEXPORT void JNICALL AWG_JNI(nativePolicySetTransport)(JNIEnv* env, jclass, jstring transport) {
    bool ok = false;
    const std::string tr = to_utf8_str(env, transport, 32U, &ok);
    if (ok && !tr.empty()) {
        g_policy_decider->set_net_transport(awgcore::policy::parse_net_transport(tr));
    }
}

JNIEXPORT jstring JNICALL AWG_JNI(nativePauseStartJson)(JNIEnv* env, jclass, jint ttlSec) {
    bool paused = false;
    std::int64_t rem = 0;
    {
        std::lock_guard<std::mutex> lk(g_pause_mu);
        g_pause_lease.start_pause(ttlSec > 0 ? static_cast<std::int64_t>(ttlSec) : awgcore::policy::kDefaultPauseTtlSec);
        paused = g_pause_lease.is_paused();
        rem = g_pause_lease.remaining_sec();
        g_policy_decider->set_pause_until_mono_ms(paused ? g_pause_lease.expires_mono_ms() : 0, &g_posix_clock);
    }
    const std::string js = std::string("{\"ok\":true,\"paused\":") + (paused ? "true" : "false") +
        ",\"remaining_sec\":" + std::to_string(rem) + "}";
    return to_jstring_utf8(env, js);
}

JNIEXPORT jstring JNICALL AWG_JNI(nativePauseResumeJson)(JNIEnv* env, jclass) {
    {
        std::lock_guard<std::mutex> lk(g_pause_mu);
        g_pause_lease.resume();
        g_policy_decider->set_pause_until_mono_ms(0, nullptr);
    }
    return to_jstring_utf8(env, "{\"ok\":true,\"paused\":false,\"remaining_sec\":0}");
}

JNIEXPORT jstring JNICALL AWG_JNI(nativePauseStatusJson)(JNIEnv* env, jclass) {
    bool paused = false;
    std::int64_t rem = 0;
    {
        std::lock_guard<std::mutex> lk(g_pause_mu);
        paused = g_pause_lease.is_paused();
        rem = g_pause_lease.remaining_sec();
        if (!paused) {
            g_policy_decider->set_pause_until_mono_ms(0, nullptr);
        }
    }
    const std::string js = std::string("{\"ok\":true,\"paused\":") + (paused ? "true" : "false") +
        ",\"remaining_sec\":" + std::to_string(rem) + "}";
    return to_jstring_utf8(env, js);
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeParsePhase2ProfileJson)(JNIEnv* env, jclass, jstring rawStr) {
    bool ok = false;
    std::string raw = to_utf8_str(env, rawStr, 512U * 1024U, &ok);
    if (!ok || raw.empty()) {
        awgcore::gateway::secure_clear(raw);
        return to_jstring_utf8(env, "{\"ok\":false,\"error\":\"invalid_input\"}");
    }
    auto parsed = awgcore::awg::parse_phase2_profile(raw);
    awgcore::gateway::secure_clear(raw);
    if (!parsed.ok) {
        awgcore::gateway::secure_clear(parsed.spec.uuid_or_password);
        std::string err = "{\"ok\":false,\"error\":";
        append_json_escaped(err, parsed.error);
        err.push_back('}');
        return to_jstring_utf8(env, err);
    }
    std::string spec_js = awgcore::awg::phase2_spec_to_json(parsed.spec);
    awgcore::gateway::secure_clear(parsed.spec.uuid_or_password);
    jstring ret = nullptr;
    if (spec_js.size() >= 2U && spec_js.front() == '{') {
        spec_js.insert(1U, "\"ok\":true,");
        ret = to_jstring_utf8(env, spec_js);
    } else {
        ret = to_jstring_utf8(env, "{\"ok\":false,\"error\":\"encode_failed\"}");
    }
    awgcore::gateway::secure_clear(spec_js);
    return ret;
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeParseSubscriptionPayloadJson)(
    JNIEnv* env, jclass, jstring urlStr, jstring payloadStr) {
    bool ok1 = false, ok2 = false;
    std::string url = to_utf8_str(env, urlStr, 4096U, &ok1);
    std::string pay = to_utf8_str(env, payloadStr, 1024U * 1024U, &ok2);
    if (!ok1 || !ok2) {
        awgcore::gateway::secure_clear(url);
        awgcore::gateway::secure_clear(pay);
        return to_jstring_utf8(env, "{\"ok\":false,\"error\":\"invalid_input\"}");
    }
    if (!url.empty()) {
        const auto uchk = awgcore::awg::validate_subscription_url(url);
        awgcore::gateway::secure_clear(url);
        if (!uchk.ok) {
            awgcore::gateway::secure_clear(pay);
            std::string err = "{\"ok\":false,\"error\":";
            append_json_escaped(err, uchk.error);
            err.push_back('}');
            return to_jstring_utf8(env, err);
        }
    }
    auto sub = awgcore::awg::parse_subscription_payload(pay);
    awgcore::gateway::secure_clear(pay);
    if (!sub.ok) {
        for (auto& e : sub.entries) awgcore::gateway::secure_clear(e.raw_uri);
        std::string err = "{\"ok\":false,\"count\":0,\"skipped\":" + std::to_string(sub.skipped) + ",\"error\":";
        append_json_escaped(err, sub.error);
        err.push_back('}');
        return to_jstring_utf8(env, err);
    }
    std::string out = "{\"ok\":true,\"count\":" + std::to_string(sub.entries.size()) +
        ",\"skipped\":" + std::to_string(sub.skipped) + ",\"schemes\":[";
    for (std::size_t i = 0; i < sub.entries.size(); ++i) {
        if (i > 0U) out.push_back(',');
        append_json_escaped(out, sub.entries[i].scheme);
        awgcore::gateway::secure_clear(sub.entries[i].raw_uri);
    }
    out += "]}";
    return to_jstring_utf8(env, out);
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeXraySelfTestJson)(JNIEnv* env, jclass, jlong netHandle) {
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    const std::uint64_t nh = to_net_handle(netHandle);
    JniProtectFd protect(nh, nh == 0ULL, true);
    char* raw = awgbridge_xray_self_test(reinterpret_cast<void*>(&awg_gateway_jni_protect), &protect);
    if (!raw) return to_jstring_utf8(env, "{\"ok\":false,\"error\":\"bridge_null\"}");
    std::string js(raw);
    awgbridge_free_str(raw);
    const int pcount = protect.protected_fd_count();
    if (pcount < 4) {
        const auto pos = js.find("\"ok\":true");
        if (pos != std::string::npos) js.replace(pos, 9, "\"ok\":false");
    }
    return to_jstring_utf8(env, js);
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeDoubleVpnPlanJson)(
    JNIEnv* env, jclass, jstring hop1Uapi, jstring hop2Uapi, jint hop1Mtu,
    jstring hop1Country, jstring hop2Country) {
    bool ok1 = false, ok2 = false, ok3 = false, ok4 = false;
    std::string u1 = to_utf8_str(env, hop1Uapi, 65536U, &ok1);
    std::string u2 = to_utf8_str(env, hop2Uapi, 65536U, &ok2);
    const std::string c1 = to_utf8_str(env, hop1Country, 32U, &ok3);
    const std::string c2 = to_utf8_str(env, hop2Country, 32U, &ok4);
    if (!ok1 || !ok2 || !ok3 || !ok4) {
        awgcore::gateway::secure_clear(u1);
        awgcore::gateway::secure_clear(u2);
        return to_jstring_utf8(env, "{\"ok\":false,\"error\":\"invalid_input\"}");
    }
    const std::uint16_t mtu = (hop1Mtu > 0 && hop1Mtu <= 65535) ? static_cast<std::uint16_t>(hop1Mtu) : 1280U;
    const auto plan = awgcore::awg::plan_double_vpn(u1, u2, mtu, c1, c2);
    awgcore::gateway::secure_clear(u1);
    awgcore::gateway::secure_clear(u2);
    return to_jstring_utf8(env, awgcore::awg::double_vpn_plan_to_json(plan));
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeDoubleVpnSelfTestJson)(JNIEnv* env, jclass, jlong netHandle) {
    { pthread_mutex_lock(&g_prot_mu); if (!g_jvm && env) env->GetJavaVM(&g_jvm); pthread_mutex_unlock(&g_prot_mu); }
    const std::uint64_t nh = to_net_handle(netHandle);
    JniProtectFd protect(nh, nh == 0ULL, true);
    char* raw = awgbridge_double_vpn_self_test(reinterpret_cast<void*>(&awg_gateway_jni_protect), &protect);
    if (!raw) return to_jstring_utf8(env, "{\"ok\":false,\"error\":\"bridge_null\"}");
    std::string js(raw);
    awgbridge_free_str(raw);
    const int pcount = protect.protected_fd_count();
    if (pcount < 1) {
        const auto pos = js.find("\"ok\":true");
        if (pos != std::string::npos) js.replace(pos, 9, "\"ok\":false");
    }
    return to_jstring_utf8(env, js);
}

static bool is_valid_abs_ca_dir(const std::string& p) noexcept {
    if (p.empty() || p.front() != '/' || p.find('\0') != std::string::npos) return false;
    for (std::size_t pos = 0; pos < p.size();) {
        const std::size_t sl = p.find('/', pos);
        const std::string_view seg = (sl == std::string::npos) ? std::string_view(p).substr(pos)
                                                               : std::string_view(p).substr(pos, sl - pos);
        if (seg == "..") return false;
        pos = (sl == std::string::npos) ? p.size() : sl + 1U;
    }
    return true;
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeHttpsCaEnsureJson)(JNIEnv* env, jclass, jstring caDirStr) {
    bool ok = false;
    const std::string ca_dir = to_utf8_str(env, caDirStr, 1024U, &ok);
    if (!ok || !is_valid_abs_ca_dir(ca_dir)) {
        return to_jstring_utf8(env, "{\"ok\":false,\"exists\":false,\"error\":\"invalid_ca_dir\"}");
    }
    awgcore::filter::DeviceCaManager mgr;
    const auto st = mgr.ensure_or_load(ca_dir);
    std::string js = std::string("{\"ok\":") + (st.ok ? "true" : "false") +
        ",\"exists\":" + (st.exists ? "true" : "false") + ",\"fingerprint_sha256\":";
    append_json_escaped(js, st.fingerprint_sha256);
    js += ",\"cert_path\":";
    append_json_escaped(js, st.cert_path);
    js += ",\"error\":";
    append_json_escaped(js, st.error);
    js.push_back('}');
    return to_jstring_utf8(env, js);
}

JNIEXPORT jboolean JNICALL AWG_JNI(nativeHttpsCaReset)(JNIEnv* env, jclass, jstring caDirStr) {
    bool ok = false;
    const std::string ca_dir = to_utf8_str(env, caDirStr, 1024U, &ok);
    if (!ok || !is_valid_abs_ca_dir(ca_dir)) return JNI_FALSE;
    awgcore::filter::DeviceCaManager mgr;
    return mgr.reset(ca_dir) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeHttpsPolicyEvaluateJson)(
    JNIEnv* env, jclass, jboolean enabled, jstring optInCsvStr, jstring pkgStr, jstring sniStr) {
    bool ok1 = false, ok2 = false, ok3 = false;
    const std::string csv = to_utf8_str(env, optInCsvStr, 16384U, &ok1);
    const std::string pkg = to_utf8_str(env, pkgStr, 256U, &ok2);
    const std::string sni = to_utf8_str(env, sniStr, 256U, &ok3);
    if (!ok1 || !ok2 || !ok3) return to_jstring_utf8(env, "{\"ok\":false,\"intercept\":false,\"reason\":\"invalid_input\"}");
    awgcore::filter::HttpsFilterPolicy pol;
    pol.set_enabled(enabled == JNI_TRUE);
    std::vector<std::string> pkgs;
    for (std::size_t pos = 0; pos < csv.size();) {
        const std::size_t sep = csv.find_first_of(",\n", pos);
        const std::string tok = (sep == std::string::npos) ? csv.substr(pos) : csv.substr(pos, sep - pos);
        pos = (sep == std::string::npos) ? csv.size() : sep + 1U;
        if (!tok.empty()) pkgs.push_back(tok);
    }
    pol.set_opt_in_packages(std::move(pkgs));
    const auto dec = pol.should_intercept(pkg, sni);
    std::string js = std::string("{\"ok\":true,\"intercept\":") + (dec.intercept ? "true" : "false") + ",\"reason\":";
    append_json_escaped(js, dec.reason);
    js.push_back('}');
    return to_jstring_utf8(env, js);
}

JNIEXPORT jstring JNICALL AWG_JNI(nativeHttpsMitmSelfTestJson)(JNIEnv* env, jclass, jstring caDirStr) {
    bool ok = false;
    const std::string base_dir = to_utf8_str(env, caDirStr, 1024U, &ok);
    if (!ok || !is_valid_abs_ca_dir(base_dir)) {
        return to_jstring_utf8(env, "{\"ok\":false,\"error\":\"invalid_ca_dir\"}");
    }
    (void)::mkdir(base_dir.c_str(), 0700);
    std::string tmpl = base_dir + "/selftest-XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char* sub = ::mkdtemp(buf.data());
    if (!sub) return to_jstring_utf8(env, "{\"ok\":false,\"error\":\"mkdtemp_failed\"}");
    const std::string sub_dir(sub);
    const auto res = awgcore::filter::run_https_mitm_self_test(sub_dir);
    awgcore::filter::DeviceCaManager cleaner;
    (void)cleaner.reset(sub_dir);
    (void)::rmdir(sub_dir.c_str());
    return to_jstring_utf8(env, awgcore::filter::https_mitm_self_test_to_json(res));
}

}  // extern "C"
