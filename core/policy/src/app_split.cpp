#include "policy/app_split.hpp"
#include "parse_util.hpp"

namespace awgcore::policy {
namespace {

bool is_allowed_target_char(unsigned char c) noexcept {
    return std::isalnum(c) || c == '@' || c == '.' || c == '_' || c == '*' ||
           c == '?' || c == '[' || c == ']' || c == '/' || c == ':' || c == '-';
}

bool is_broad_target(std::string_view t) noexcept {
    static constexpr std::string_view kBroad[] = {
        "*", "/", "*.slice", "*.service", "*.scope",
        "system.slice", "user.slice", "init.scope",
    };
    return std::any_of(std::begin(kBroad), std::end(kBroad),
                       [&](std::string_view b) { return t == b; });
}

}  // namespace

bool is_valid_android_package(std::string_view pkg) noexcept {
    if (pkg.empty() || pkg.size() > 255) {
        return false;
    }
    std::size_t segments = 0;
    std::size_t pos = 0;
    while (pos <= pkg.size()) {
        const std::size_t dot = pkg.find('.', pos);
        const std::size_t end = (dot == std::string_view::npos) ? pkg.size() : dot;
        const std::size_t len = end - pos;
        if (len == 0 || !std::isalpha(static_cast<unsigned char>(pkg[pos]))) {
            return false;
        }
        for (std::size_t i = pos; i < end; ++i) {
            const unsigned char c = static_cast<unsigned char>(pkg[i]);
            if (!std::isalnum(c) && c != '_') {
                return false;
            }
        }
        ++segments;
        if (dot == std::string_view::npos) {
            break;
        }
        pos = dot + 1;
    }
    return segments >= 2;
}

std::optional<std::pair<std::string, bool>> normalize_app_target(
    std::string_view raw,
    std::string* err) {
    auto fail = [&](std::string msg) -> std::optional<std::pair<std::string, bool>> {
        if (err) {
            *err = std::move(msg);
        }
        return std::nullopt;
    };

    const std::string_view s = detail::trim_ws(raw);
    if (s.empty() || s.find("..") != std::string_view::npos ||
        s.find('\0') != std::string_view::npos) {
        return fail("invalid or unsafe app-split target");
    }
    for (unsigned char c : s) {
        if (std::isspace(c) || !is_allowed_target_char(c)) {
            return fail("unsupported character in app-split target");
        }
    }

    const bool is_cgroup = s.find('/') != std::string_view::npos;
    std::string_view cleaned = s;
    if (is_cgroup) {
        while (!cleaned.empty() && cleaned.front() == '/') {
            cleaned.remove_prefix(1);
        }
        while (!cleaned.empty() && cleaned.back() == '/') {
            cleaned.remove_suffix(1);
        }
    }
    if (cleaned.empty() || is_broad_target(cleaned)) {
        return fail("refusing overly broad app-split target");
    }
    return std::make_pair(std::string(cleaned), is_cgroup);
}

AppSplitParseResult parse_app_split(std::string_view text) {
    AppSplitParseResult res;
    std::vector<std::string> seen;
    std::size_t pos = 0;
    std::size_t ln = 0;
    while (pos < text.size()) {
        const std::size_t nl = text.find('\n', pos);
        const std::string_view line = detail::trim_ws(
            (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos));
        pos = (nl == std::string_view::npos) ? text.size() : nl + 1;
        ++ln;

        if (line.empty() || line.front() == '#') {
            continue;
        }
        const auto parts = detail::split_ws(line);
        if (parts.size() != 2) {
            res.error = "app-split line " + std::to_string(ln) + ": expected 'direct|vpn <target>'";
            return res;
        }
        const std::string dir = detail::lower_ascii(parts[0]);
        if (dir != "direct" && dir != "vpn") {
            res.error = "app-split line " + std::to_string(ln) + ": invalid direction";
            return res;
        }
        std::string err;
        auto norm = normalize_app_target(parts[1], &err);
        if (!norm) {
            res.error = "app-split line " + std::to_string(ln) + ": " + err;
            return res;
        }
        if (std::find(seen.begin(), seen.end(), norm->first) == seen.end()) {
            seen.push_back(norm->first);
            const auto d = (dir == "vpn") ? ports::Direction::Vpn : ports::Direction::Direct;
            res.rules.push_back({d, std::move(norm->first), norm->second});
        }
    }
    res.ok = true;
    return res;
}

std::vector<AppSplitEntry> parse_profile_split_apps(
    std::span<const std::string_view> raw_apps,
    std::string_view default_mode) {
    const ports::Direction def_dir =
        (detail::lower_ascii(detail::trim_ws(default_mode)) == "direct")
            ? ports::Direction::Vpn
            : ports::Direction::Direct;
    std::vector<AppSplitEntry> out;
    std::vector<std::string> seen;
    for (std::string_view raw : raw_apps) {
        const auto parts = detail::split_ws(detail::trim_ws(raw));
        if (parts.empty()) {
            continue;
        }
        ports::Direction dir = def_dir;
        std::string_view tgt;
        if (parts.size() == 2) {
            const std::string d = detail::lower_ascii(parts[0]);
            if (d != "direct" && d != "vpn") {
                continue;
            }
            dir = (d == "vpn") ? ports::Direction::Vpn : ports::Direction::Direct;
            tgt = parts[1];
        } else if (parts.size() == 1) {
            tgt = parts[0];
        } else {
            continue;
        }
        auto norm = normalize_app_target(tgt);
        if (!norm) {
            continue;
        }
        if (std::find(seen.begin(), seen.end(), norm->first) == seen.end()) {
            seen.push_back(norm->first);
            out.push_back({dir, std::move(norm->first), norm->second});
        }
    }
    return out;
}

std::vector<AppSplitEntry> merge_app_split_rules(
    std::span<const AppSplitEntry> file_rules,
    std::span<const AppSplitEntry> profile_rules) {
    std::vector<AppSplitEntry> out(file_rules.begin(), file_rules.end());
    for (const auto& pr : profile_rules) {
        auto it = std::find_if(out.begin(), out.end(),
                               [&](const AppSplitEntry& e) { return e.target == pr.target; });
        if (it != out.end()) {
            it->direction = pr.direction;
        } else {
            out.push_back(pr);
        }
    }
    return out;
}

ResolvedAppRules resolve_app_rules_to_uids(
    std::span<const AppSplitEntry> rules,
    const std::function<std::optional<std::int32_t>(std::string_view)>& lookup_uid) {
    ResolvedAppRules out;
    for (const auto& r : rules) {
        if (!lookup_uid) {
            out.warnings.push_back("unresolved package: " + r.target);
            continue;
        }
        const auto uid = lookup_uid(r.target);
        if (!uid || *uid < 0) {
            out.warnings.push_back("uninstalled package: " + r.target);
        } else {
            out.rules.push_back({*uid, r.direction});
        }
    }
    return out;
}

}  // namespace awgcore::policy
