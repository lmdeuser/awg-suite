#include "resolver/root_key.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace awgcore::resolver {
namespace {
constexpr std::size_t kMaxRootKeyBytes = 1024U * 1024U;
std::atomic<std::uint64_t> g_rk_seq{0};
bool set_err(std::string* err, std::string_view msg) noexcept { if (err) *err = std::string(msg); return false; }
bool safe_path(std::string_view p) noexcept {
    if (p.empty() || p.front() == '-') return false;
    for (unsigned char c : p) if (c == '\0' || c == '\r' || c == '\n' || c == '"') return false;
    return true;
}
bool has_anchor_token(std::string_view s, bool strict_root) noexcept {
    if (strict_root) return s.find(". IN DS ") != std::string_view::npos || s.find(". IN DNSKEY ") != std::string_view::npos;
    return s.find("IN DS") != std::string_view::npos || s.find("IN DNSKEY") != std::string_view::npos ||
           s.find("IN\tDS") != std::string_view::npos || s.find("IN\tDNSKEY") != std::string_view::npos;
}
bool icontains(std::string_view hay, std::string_view needle) noexcept {
    auto eq = [](char a, char b) {
        auto lo = [](char c) { return (c >= 'A' && c <= 'Z') ? char(c + ('a' - 'A')) : c; };
        return lo(a) == lo(b);
    };
    return std::search(hay.begin(), hay.end(), needle.begin(), needle.end(), eq) != hay.end();
}
}  // namespace

bool RootKeyManager::ensure_initialized(std::string_view asset_bytes, std::string_view dest_path, std::string* err) noexcept {
    if (asset_bytes.empty() || asset_bytes.size() > kMaxRootKeyBytes || !has_anchor_token(asset_bytes, true))
        return set_err(err, "invalid root.key asset");
    if (!safe_path(dest_path)) return set_err(err, "unsafe destination path");
    const std::string dest(dest_path);
    struct stat lst{};
    if (::lstat(dest.c_str(), &lst) == 0) {
        if (S_ISLNK(lst.st_mode)) return set_err(err, "symlink destination rejected");
        if (!S_ISREG(lst.st_mode)) return set_err(err, "non-regular destination rejected");
        if (lst.st_size > 0 && static_cast<std::uint64_t>(lst.st_size) <= kMaxRootKeyBytes) {
            const int rfd = ::open(dest.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (rfd < 0) return set_err(err, "open existing root.key failed");
            struct stat fst{};
            if (::fstat(rfd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_dev != lst.st_dev || fst.st_ino != lst.st_ino) {
                ::close(rfd); return set_err(err, "stat mismatch");
            }
            std::string cur(static_cast<std::size_t>(fst.st_size), '\0');
            std::size_t off = 0;
            while (off < cur.size()) {
                const ssize_t n = ::read(rfd, cur.data() + off, cur.size() - off);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) break;
                off += static_cast<std::size_t>(n);
            }
            ::close(rfd);
            if (off == cur.size() && has_anchor_token(cur, false)) return true;
        }
    } else if (errno != ENOENT) return set_err(err, "lstat failed");
    const std::string tmp = dest + ".tmp." + std::to_string(::getpid()) + "." + std::to_string(g_rk_seq.fetch_add(1, std::memory_order_relaxed));
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return set_err(err, "open temp root.key failed");
    std::size_t off = 0;
    while (off < asset_bytes.size()) {
        const ssize_t n = ::write(fd, asset_bytes.data() + off, asset_bytes.size() - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { ::close(fd); ::unlink(tmp.c_str()); return set_err(err, "write failed"); }
        off += static_cast<std::size_t>(n);
    }
    const bool synced = ::fsync(fd) == 0;
    const bool closed = ::close(fd) == 0;
    if (!synced || !closed || ::rename(tmp.c_str(), dest.c_str()) != 0 || ::chmod(dest.c_str(), 0600) != 0) {
        ::unlink(tmp.c_str()); return set_err(err, "commit root.key failed");
    }
    return true;
}

bool DnssecDegradeMonitor::is_time_skew_bogus(const ResolveResult& res) noexcept {
    if (res.sec != 1 || res.why_bogus.empty()) return false;
    static constexpr std::array<std::string_view, 7> kTimeTokens{{
        "expired", "not yet valid", "inception", "expiration", "clock", "before", "after"}};
    for (const auto tok : kTimeTokens) if (icontains(res.why_bogus, tok)) return true;
    return false;
}

DnssecState DnssecDegradeMonitor::observe(const ResolveResult& res, const ports::IClock& clock,
                                          std::int64_t trusted_ref_ms, bool platform_clock_skew) noexcept {
    if (state_ == DnssecState::Disabled) return state_;
    const std::int64_t now_real = clock.realtime_ms();
    const std::int64_t diff = now_real >= trusted_ref_ms ? now_real - trusted_ref_ms : trusted_ref_ms - now_real;
    const bool clock_skew = platform_clock_skew || (trusted_ref_ms > 0 && diff > kMaxClockSkewMs);
    if (state_ == DnssecState::Degraded && !clock_skew && (trusted_ref_ms > 0 || !platform_clock_skew)) {
        samples_.clear(); state_ = DnssecState::Enforcing;
    }
    const std::int64_t mono_ms = clock.monotonic_ms();
    while (!samples_.empty() && (mono_ms - samples_.front().mono_ms > kWindowMs || mono_ms < samples_.front().mono_ms))
        samples_.pop_front();
    while (samples_.size() >= 1024U) samples_.pop_front();
    samples_.push_back({mono_ms, is_time_skew_bogus(res)});
    std::size_t bogus = 0;
    for (const auto& s : samples_) if (s.time_bogus) ++bogus;
    if (state_ == DnssecState::Enforcing && clock_skew && samples_.size() >= kMinSamples &&
        bogus * 100U >= samples_.size() * kBogusPercent) state_ = DnssecState::Degraded;
    return state_;
}

void DnssecDegradeMonitor::on_network_changed() noexcept {
    samples_.clear();
    if (state_ != DnssecState::Disabled) state_ = DnssecState::Enforcing;
}

std::string_view module_config(DnssecState s) noexcept { return s == DnssecState::Enforcing ? "validator iterator" : "iterator"; }
std::string_view status_label(DnssecState s) noexcept {
    switch (s) {
        case DnssecState::Enforcing: return "enforcing";
        case DnssecState::Degraded: return "degraded";
        case DnssecState::Disabled: return "disabled";
    }
    return "disabled";
}
bool apply_dnssec_to_context(UnboundEventContext& ctx, DnssecState state, std::string_view root_key_path,
                             bool writable_autr) noexcept {
    if (!ctx.ok() || !ctx.set_option("module-config:", module_config(state))) return false;
    if (state == DnssecState::Enforcing &&
        (root_key_path.empty() || !(writable_autr ? ctx.add_ta_autr(root_key_path) : ctx.add_ta_file(root_key_path)))) return false;
    return true;
}
}  // namespace awgcore::resolver
