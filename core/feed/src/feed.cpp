#include "feed/feed.hpp"
#include <algorithm>
#include <cstdint>

namespace awgcore::feed {
namespace {
constexpr std::size_t kMaxAdblockFeedBytes = 16U * 1024U * 1024U;
constexpr std::size_t kMaxAdblockRules = 400000U;

std::string_view trim_ascii(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r')) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r')) {
        sv.remove_suffix(1);
    }
    return sv;
}

bool has_space(std::string_view sv) noexcept {
    return sv.find(' ') != std::string_view::npos || sv.find('\t') != std::string_view::npos;
}

bool is_valid_hosts_token(std::string_view host) noexcept {
    if (host.empty() || host.front() == '#' || host.front() == '.') return false;
    bool has_dot = false;
    for (char c : host) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) return false;
        if (c == '.') has_dot = true;
    }
    return has_dot;
}

bool parse_hosts_rule(std::string_view line) noexcept {
    static constexpr std::string_view kPrefixes[] = {"0.0.0.0", "127.0.0.1", "::", "::1"};
    for (std::string_view pfx : kPrefixes) {
        if (line.size() > pfx.size() && line.substr(0, pfx.size()) == pfx &&
            (line[pfx.size()] == ' ' || line[pfx.size()] == '\t')) {
            std::string_view rest = trim_ascii(line.substr(pfx.size() + 1));
            const std::size_t hash = rest.find('#');
            if (hash != std::string_view::npos) rest = trim_ascii(rest.substr(0, hash));
            const std::size_t sp = rest.find_first_of(" \t");
            if (sp != std::string_view::npos) rest = rest.substr(0, sp);
            return is_valid_hosts_token(rest);
        }
    }
    return false;
}
}  // namespace

FeedLoader::FeedLoader(ports::IFeedSource& source) noexcept : source_(source) {}
std::size_t FeedLoader::refresh(std::string_view id, std::span<std::uint8_t> buf) noexcept {
    if (id.empty() || buf.empty()) return 0;
    return source_.read_feed(id, buf);
}

AdblockFeedValidation validate_adblock_feed(
    std::string_view candidate,
    std::size_t previous_valid_rules,
    int min_ratio_pct,
    std::size_t min_rules) noexcept {
    AdblockFeedValidation out;
    if (candidate.empty()) {
        out.error = "empty feed";
        return out;
    }
    if (candidate.size() > kMaxAdblockFeedBytes) {
        out.error = "feed exceeds 16 MiB limit";
        return out;
    }
    std::size_t pos = 0;
    while (pos < candidate.size()) {
        const std::size_t nl = candidate.find('\n', pos);
        const std::string_view raw = (nl == std::string_view::npos)
            ? candidate.substr(pos)
            : candidate.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? candidate.size() : nl + 1;

        const std::string_view line = trim_ascii(raw);
        if (line.empty() || line.front() == '#' || line.front() == '!') continue;

        if (line.size() > 2 && line.substr(0, 2) == "@@") {
            const std::string_view body = line.substr(2);
            if (!body.empty() && !has_space(body)) {
                ++out.valid_rules;
                ++out.allow_rules;
            }
            continue;
        }
        if (line.size() > 3 && line.substr(0, 2) == "||") {
            const std::string_view body = line.substr(2);
            const std::size_t sep = body.find_first_of("^$");
            if (sep != std::string_view::npos && sep > 0 && !has_space(body)) {
                ++out.valid_rules;
            }
            continue;
        }
        if (line.size() >= 3 && line.front() == '/') {
            const std::size_t end_slash = line.find('/', 1);
            if (end_slash != std::string_view::npos && end_slash > 1 &&
                (end_slash + 1 == line.size() || line[end_slash + 1] == '$')) {
                ++out.valid_rules;
            }
            continue;
        }
        if (parse_hosts_rule(line)) {
            ++out.valid_rules;
        }
    }
    if (out.valid_rules < min_rules) {
        out.error = "valid rule count below minimum";
        return out;
    }
    if (out.valid_rules > kMaxAdblockRules) {
        out.error = "valid rule count exceeds 400000 limit";
        return out;
    }
    if (previous_valid_rules > 0) {
        const std::uint64_t pct =
            (static_cast<std::uint64_t>(out.valid_rules) * 100ULL) / previous_valid_rules;
        out.ratio_pct = static_cast<int>(std::min<std::uint64_t>(pct, 10000ULL));
        if (out.ratio_pct < min_ratio_pct) {
            out.error = "feed shrank below minimum ratio";
            return out;
        }
    } else {
        out.ratio_pct = 100;
    }
    out.ok = true;
    return out;
}
}  // namespace awgcore::feed
