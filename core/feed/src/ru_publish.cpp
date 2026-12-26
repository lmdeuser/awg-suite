#include "ru_feed_priv.hpp"
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <filesystem>
#include <mutex>
#include <sys/stat.h>
#include <unistd.h>

namespace awgcore::feed {
namespace {

std::mutex g_ru_publish_mu;
std::atomic<std::uint64_t> g_tmp_seq{0};

bool overlaps_reserved_v4(std::uint32_t first, std::uint32_t last) noexcept {
    static constexpr RuInterval kRes[] = {
        {0x00000000U, 0x00FFFFFFU}, {0x0A000000U, 0x0AFFFFFFU}, {0x64400000U, 0x647FFFFFU},
        {0x7F000000U, 0x7FFFFFFFU}, {0xA9FE0000U, 0xA9FEFFFFU}, {0xAC100000U, 0xAC1FFFFFU},
        {0xC0000000U, 0xC00000FFU}, {0xC0000200U, 0xC00002FFU}, {0xC0A80000U, 0xC0A8FFFFU},
        {0xC6120000U, 0xC613FFFFU}, {0xC6336400U, 0xC63364FFU}, {0xCB007100U, 0xCB0071FFU},
        {0xE0000000U, 0xFFFFFFFFU},
    };
    return std::any_of(std::begin(kRes), std::end(kRes), [&](RuInterval r) {
        return first <= r.last && last >= r.first;
    });
}

bool is_valid_published_interval(const RuInterval& iv) noexcept {
    return iv.first <= iv.last &&
           detail::is_public_ipv4(iv.first) &&
           detail::is_public_ipv4(iv.last) &&
           (iv.last - iv.first) <= 0x00FFFFFFU &&
           !overlaps_reserved_v4(iv.first, iv.last);
}

bool looks_like_ipv4_or_cidr(std::string_view tok) noexcept {
    if (tok.empty()) {
        return false;
    }
    if (tok.find('/') != std::string_view::npos) {
        return true;
    }
    bool has_dot = false;
    for (unsigned char c : tok) {
        if (c == '.') {
            has_dot = true;
        } else if (c < '0' || c > '9') {
            return false;
        }
    }
    return has_dot;
}

std::vector<RuInterval> split_range_to_cidrs(std::uint64_t lo, std::uint64_t hi) {
    std::vector<RuInterval> out;
    while (lo <= hi) {
        std::uint64_t sz = (lo == 0ULL) ? (1ULL << 32) : (lo & (~lo + 1ULL));
        const std::uint64_t rem = hi - lo + 1ULL;
        while (sz > rem) {
            sz >>= 1U;
        }
        out.push_back({
            static_cast<std::uint32_t>(lo),
            static_cast<std::uint32_t>(lo + sz - 1ULL)
        });
        lo += sz;
    }
    return out;
}

std::vector<RuInterval> exclude_interval_preserving_cidrs(
    const std::vector<RuInterval>& current,
    RuInterval cut) {
    std::vector<RuInterval> out;
    out.reserve(current.size() + 4U);
    for (const auto& iv : current) {
        if (iv.last < cut.first || iv.first > cut.last) {
            out.push_back(iv);
            continue;
        }
        if (iv.first < cut.first) {
            const auto left = split_range_to_cidrs(iv.first, static_cast<std::uint64_t>(cut.first) - 1ULL);
            out.insert(out.end(), left.begin(), left.end());
        }
        if (iv.last > cut.last) {
            const auto right = split_range_to_cidrs(static_cast<std::uint64_t>(cut.last) + 1ULL, iv.last);
            out.insert(out.end(), right.begin(), right.end());
        }
    }
    return out;
}

bool read_regular_file_bounded(const std::string& path, std::vector<std::uint8_t>& out, bool missing_ok) {
    out.clear();
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return missing_ok && errno == ENOENT;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        static_cast<std::uint64_t>(st.st_size) > kRuFeedMaxBytes) {
        ::close(fd);
        return false;
    }
    out.resize(static_cast<std::size_t>(st.st_size));
    std::size_t off = 0;
    while (off < out.size()) {
        const ssize_t n = ::read(fd, out.data() + off, out.size() - off);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            ::close(fd);
            out.clear();
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    ::close(fd);
    return true;
}

bool fsync_parent_dir(const std::string& path) noexcept {
    const std::filesystem::path parent = std::filesystem::path(path).parent_path();
    const std::string pstr = parent.empty() ? "." : parent.string();
    const int dfd = ::open(pstr.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) {
        return false;
    }
    const bool ok = (::fsync(dfd) == 0);
    ::close(dfd);
    return ok;
}

bool atomic_write_file(const std::string& dest, std::span<const std::uint8_t> data) {
    const std::uint64_t seq = g_tmp_seq.fetch_add(1U, std::memory_order_relaxed);
    const std::string tmp = dest + ".tmp." + std::to_string(::getpid()) + "." + std::to_string(seq);
    ::unlink(tmp.c_str());
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return false;
    }
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            ::close(fd);
            ::unlink(tmp.c_str());
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    const bool synced = (::fsync(fd) == 0);
    const bool closed = (::close(fd) == 0);
    if (!synced || !closed || std::rename(tmp.c_str(), dest.c_str()) != 0) {
        ::unlink(tmp.c_str());
        return false;
    }
    (void)fsync_parent_dir(dest);
    return true;
}

std::string lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

bool apply_direct_exceptions_strict(
    const std::vector<RuInterval>& base_intervals,
    std::string_view direct_exceptions_conf,
    std::vector<RuInterval>& out_merged,
    std::vector<RuInterval>& out_vpn_override,
    std::string& out_error) {
    out_merged = base_intervals;
    out_vpn_override.clear();

    std::size_t pos = 0;
    while (pos < direct_exceptions_conf.size()) {
        const std::size_t nl = direct_exceptions_conf.find('\n', pos);
        std::string_view raw_line = (nl == std::string_view::npos)
            ? direct_exceptions_conf.substr(pos)
            : direct_exceptions_conf.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? direct_exceptions_conf.size() : nl + 1;
        const std::size_t hash = raw_line.find('#');
        if (hash != std::string_view::npos) {
            raw_line = raw_line.substr(0, hash);
        }
        const std::string_view line = detail::trim_ws(raw_line);
        if (line.empty()) {
            continue;
        }
        std::string_view dir_tok = "direct";
        std::string_view val_tok = line;
        const std::size_t sp = line.find_first_of(" \t");
        if (sp != std::string_view::npos) {
            dir_tok = line.substr(0, sp);
            val_tok = detail::trim_ws(line.substr(sp + 1));
            if (val_tok.find_first_of(" \t") != std::string_view::npos) {
                out_error = "invalid direct-exceptions line: extra tokens";
                return false;
            }
        }
        const std::string dir = lower_ascii(dir_tok);
        const bool is_direct = (dir == "direct" || dir == "bypass");
        const bool is_vpn = (dir == "vpn");
        const bool is_reset = (dir == "default" || dir == "reset" || dir == "remove");
        if (!is_direct && !is_vpn && !is_reset) {
            out_error = "invalid direct-exceptions directive: " + dir;
            return false;
        }
        if (val_tok.empty()) {
            out_error = "invalid direct-exceptions line: missing target";
            return false;
        }
        if (!looks_like_ipv4_or_cidr(val_tok)) {
            continue;
        }
        std::string normalized_tok(val_tok);
        if (val_tok.find('/') == std::string_view::npos) {
            normalized_tok += "/32";
        }
        const auto cidr = detail::parse_strict_v4_cidr(
            normalized_tok, kRuFeedMinPrefixLen, kRuFeedMaxPrefixLen, is_direct);
        if (!cidr) {
            out_error = "invalid IPv4 CIDR in direct-exceptions: " + std::string(val_tok);
            return false;
        }
        const RuInterval iv{cidr->first, cidr->last};
        if (is_direct && !is_valid_published_interval(iv)) {
            out_error = "non-public or reserved direct exception CIDR: " + std::string(val_tok);
            return false;
        }
        if (is_direct) {
            out_vpn_override = exclude_interval_preserving_cidrs(out_vpn_override, iv);
            out_merged = exclude_interval_preserving_cidrs(out_merged, iv);
            out_merged.push_back(iv);
        } else if (is_vpn) {
            out_merged = exclude_interval_preserving_cidrs(out_merged, iv);
            out_vpn_override = exclude_interval_preserving_cidrs(out_vpn_override, iv);
            out_vpn_override.push_back(iv);
        } else {
            out_merged = exclude_interval_preserving_cidrs(out_merged, iv);
            out_vpn_override = exclude_interval_preserving_cidrs(out_vpn_override, iv);
        }
    }
    return true;
}

bool validate_coalesced_ru_intervals(
    const std::vector<RuInterval>& coalesced,
    std::size_t min_prefixes,
    std::string& out_error) {
    if (coalesced.size() < min_prefixes) {
        out_error = "merged RU table rejected: coalesced interval count below minimum";
        return false;
    }
    for (const auto& iv : coalesced) {
        if (!is_valid_published_interval(iv)) {
            out_error = "merged RU table rejected: interval exceeds /8 or overlaps reserved range";
            return false;
        }
    }
    return true;
}

}  // namespace

RuPublishResult publish_ru_prefixes(
    std::string_view raw_zone_bytes,
    std::string_view direct_exceptions_conf,
    std::string_view state_dir,
    std::size_t min_prefixes) {
    RuPublishResult res;
    if (state_dir.empty()) {
        res.error = "state_dir is required";
        return res;
    }
    const auto parsed = parse_and_validate_ru_prefixes(raw_zone_bytes, min_prefixes);
    if (!parsed.ok) {
        res.error = parsed.error;
        return res;
    }

    std::vector<RuInterval> merged_cidrs;
    std::vector<RuInterval> vpn_override;
    if (!apply_direct_exceptions_strict(
            parsed.intervals, direct_exceptions_conf, merged_cidrs, vpn_override, res.error)) {
        return res;
    }
    if (merged_cidrs.size() < min_prefixes) {
        res.error = "merged RU table rejected: count below minimum";
        return res;
    }

    const auto coalesced = detail::coalesce_intervals(merged_cidrs);
    if (!validate_coalesced_ru_intervals(coalesced, min_prefixes, res.error)) {
        return res;
    }
    const auto packed = detail::pack_intervals_be(coalesced);

    std::string canonical_payload;
    canonical_payload.reserve(parsed.cidrs.size() * 19U);
    for (const auto& c : parsed.cidrs) {
        canonical_payload += c;
        canonical_payload.push_back('\n');
    }
    const std::span<const std::uint8_t> payload_bytes(
        reinterpret_cast<const std::uint8_t*>(canonical_payload.data()),
        canonical_payload.size());
    const std::string new_sha = sha256_hex(payload_bytes);

    std::lock_guard<std::mutex> lock(g_ru_publish_mu);
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(state_dir), ec);

    const std::string dir_str(state_dir);
    const std::string table_path = dir_str + "/ru_bypass.table";
    const std::string bak_path = dir_str + "/ru_bypass.table.bak";
    const std::string bin_path = dir_str + "/ru-ipv4.bin";

    std::vector<std::uint8_t> previous;
    if (!read_regular_file_bounded(table_path, previous, true)) {
        res.error = "failed to read existing RU table";
        return res;
    }
    const std::string old_sha = sha256_hex(previous);

    if (!previous.empty() && !atomic_write_file(bak_path, previous)) {
        res.error = "failed to write RU table backup";
        return res;
    }
    if (!atomic_write_file(bin_path, packed) || !atomic_write_file(table_path, payload_bytes)) {
        res.error = "failed to atomically publish RU table";
        return res;
    }

    res.ok = true;
    res.base_count = parsed.cidrs.size();
    res.merged_count = coalesced.size();
    res.vpn_override_count = vpn_override.size();
    res.old_sha256 = old_sha;
    res.new_sha256 = new_sha;
    res.packed_merged_intervals = packed;
    return res;
}

RuRollbackResult rollback_ru_table(
    std::string_view state_dir,
    std::string_view expected_sha256,
    std::string_view direct_exceptions_conf) {
    RuRollbackResult res;
    if (state_dir.empty()) {
        res.error = "state_dir is required";
        return res;
    }
    std::lock_guard<std::mutex> lock(g_ru_publish_mu);
    const std::string dir_str(state_dir);
    const std::string table_path = dir_str + "/ru_bypass.table";
    const std::string bak_path = dir_str + "/ru_bypass.table.bak";
    const std::string bin_path = dir_str + "/ru-ipv4.bin";

    std::vector<std::uint8_t> current;
    if (!read_regular_file_bounded(table_path, current, true)) {
        res.error = "failed to read current RU table";
        return res;
    }
    const std::string cur_sha = sha256_hex(current);
    if (!expected_sha256.empty() && lower_ascii(expected_sha256) != cur_sha) {
        res.error = "RU table changed concurrently; rollback refused";
        return res;
    }

    std::vector<std::uint8_t> backup;
    if (!read_regular_file_bounded(bak_path, backup, false) || backup.empty()) {
        res.error = "backup RU table is missing or invalid";
        return res;
    }
    const std::string_view bak_sv(reinterpret_cast<const char*>(backup.data()), backup.size());
    const auto parsed = parse_and_validate_ru_prefixes(bak_sv, kRuFeedMinPrefixes);
    if (!parsed.ok) {
        res.error = "backup RU table failed validation: " + parsed.error;
        return res;
    }

    std::vector<RuInterval> merged_cidrs;
    std::vector<RuInterval> vpn_override;
    if (!apply_direct_exceptions_strict(
            parsed.intervals, direct_exceptions_conf, merged_cidrs, vpn_override, res.error)) {
        return res;
    }
    const auto coalesced = detail::coalesce_intervals(merged_cidrs);
    if (!validate_coalesced_ru_intervals(coalesced, kRuFeedMinPrefixes, res.error)) {
        return res;
    }
    const auto packed = detail::pack_intervals_be(coalesced);
    if (!atomic_write_file(bin_path, packed) || !atomic_write_file(table_path, backup)) {
        res.error = "failed to restore RU table from backup";
        return res;
    }

    res.ok = true;
    res.previous_sha256 = cur_sha;
    res.restored_sha256 = sha256_hex(backup);
    res.packed_intervals = packed;
    return res;
}

}  // namespace awgcore::feed
