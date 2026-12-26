#include "policy/mode.hpp"
#include <algorithm>
#include <cctype>

namespace awgcore::policy {
namespace {
std::string trim_lower(std::string_view raw) {
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.front()))) raw.remove_prefix(1);
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.back()))) raw.remove_suffix(1);
    std::string out;
    out.reserve(raw.size());
    for (unsigned char c : raw) out.push_back(static_cast<char>(std::tolower(c)));
    return out;
}
}  // namespace

std::string_view normalize_split_mode(std::string_view raw) noexcept {
    while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t' || raw.front() == '\r' || raw.front() == '\n')) {
        raw.remove_prefix(1);
    }
    while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t' || raw.back() == '\r' || raw.back() == '\n')) {
        raw.remove_suffix(1);
    }
    auto eq_ci = [](std::string_view a, std::string_view b) noexcept {
        if (a.size() != b.size()) return false;
        for (std::size_t i = 0; i < a.size(); ++i) {
            const char ca = (a[i] >= 'A' && a[i] <= 'Z') ? static_cast<char>(a[i] + ('a' - 'A')) : a[i];
            if (ca != b[i]) return false;
        }
        return true;
    };
    if (eq_ci(raw, "all") || eq_ci(raw, "full") || eq_ci(raw, "all_traffic")) return "full";
    if (eq_ci(raw, "bypass-lan") || eq_ci(raw, "bypass_lan")) return "bypass-lan";
    if (eq_ci(raw, "exclude") || eq_ci(raw, "ru-bypass") || eq_ci(raw, "ru_bypass") || eq_ci(raw, "split_exclude")) {
        return "ru-bypass";
    }
    if (eq_ci(raw, "include") || eq_ci(raw, "direct") || eq_ci(raw, "split_include")) return "direct";
    return "policy";
}

EffectiveFlags compute_effective_flags(const EffectiveFlagsInput& in) noexcept {
    EffectiveFlags out;
    const std::string_view sm = normalize_split_mode(in.split_mode);
    out.split_mode = std::string(sm);
    if (sm == "full" || sm == "bypass-lan") {
        out.default_mode = "vpn";
        out.ru_bypass = false;
    } else if (sm == "ru-bypass") {
        out.default_mode = "vpn";
        out.ru_bypass = true;
    } else if (sm == "direct") {
        out.default_mode = "direct";
        out.ru_bypass = false;
    } else {
        const std::string pdm = trim_lower(in.policy_default_mode);
        out.default_mode = (pdm == "direct") ? "direct" : "vpn";
        out.ru_bypass = in.policy_ru_bypass_enabled;
    }
    out.bypass_lan = (sm != "full");
    out.kill_switch = in.kill_switch_override.value_or(in.policy_kill_switch);
    out.auto_home_horizon = in.auto_home_horizon_override.value_or(in.policy_auto_home_horizon);
    if (!in.tunnel_active && out.auto_home_horizon && in.horizon_trusted && in.horizon_standby_home_gateway) {
        out.kill_switch = false;
    }
    return out;
}

}  // namespace awgcore::policy
