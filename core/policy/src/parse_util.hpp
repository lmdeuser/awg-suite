#pragma once
#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace awgcore::policy::detail {

inline std::string_view trim_ws(std::string_view sv) noexcept {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
        sv.remove_suffix(1);
    }
    return sv;
}

inline std::string lower_ascii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (unsigned char c : sv) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

inline bool has_ws_or_ctrl(std::string_view sv) noexcept {
    return std::any_of(sv.begin(), sv.end(), [](unsigned char c) {
        return c < 32U || std::isspace(c);
    });
}

inline std::vector<std::string_view> split_ws(std::string_view sv) {
    std::vector<std::string_view> parts;
    for (std::size_t i = 0; i < sv.size();) {
        while (i < sv.size() && std::isspace(static_cast<unsigned char>(sv[i]))) {
            ++i;
        }
        const std::size_t start = i;
        while (i < sv.size() && !std::isspace(static_cast<unsigned char>(sv[i]))) {
            ++i;
        }
        if (i > start) {
            parts.push_back(sv.substr(start, i - start));
        }
    }
    return parts;
}

inline std::vector<std::string_view> split_tokens(std::string_view sv) {
    std::vector<std::string_view> out;
    for (std::size_t i = 0; i < sv.size();) {
        while (i < sv.size() && (std::isspace(static_cast<unsigned char>(sv[i])) || sv[i] == ',')) {
            ++i;
        }
        const std::size_t start = i;
        while (i < sv.size() && !std::isspace(static_cast<unsigned char>(sv[i])) && sv[i] != ',') {
            ++i;
        }
        if (i > start) {
            out.push_back(sv.substr(start, i - start));
        }
    }
    return out;
}

inline bool parse_int_range(std::string_view raw, int lo, int hi, int& out) noexcept {
    raw = trim_ws(raw);
    if (raw.empty()) {
        return false;
    }
    int v = 0;
    const auto [ptr, ec] = std::from_chars(raw.data(), raw.data() + raw.size(), v, 10);
    if (ec != std::errc{} || ptr != raw.data() + raw.size() || v < lo || v > hi) {
        return false;
    }
    out = v;
    return true;
}

inline bool parse_bool_token(std::string_view raw, bool& out) noexcept {
    const std::string low = lower_ascii(trim_ws(raw));
    if (low == "1" || low == "true" || low == "yes" || low == "on") {
        out = true;
        return true;
    }
    if (low == "0" || low == "false" || low == "no" || low == "off") {
        out = false;
        return true;
    }
    return false;
}

}  // namespace awgcore::policy::detail
