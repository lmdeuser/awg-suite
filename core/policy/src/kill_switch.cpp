#include "policy/kill_switch.hpp"
#include <algorithm>
#include <cctype>
#include <charconv>

namespace awgcore::policy {
namespace {

std::string lower_ascii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (unsigned char c : sv) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

struct FwJsonRd {
    std::string_view sv;
    std::size_t pos{0};

    void ws() noexcept {
        while (pos < sv.size() && (sv[pos] == ' ' || sv[pos] == '\t' || sv[pos] == '\r' || sv[pos] == '\n')) ++pos;
    }
    bool eat(char c) noexcept {
        ws();
        if (pos < sv.size() && sv[pos] == c) { ++pos; return true; }
        return false;
    }
    bool str(std::string& out) {
        if (!eat('"')) return false;
        out.clear();
        while (pos < sv.size()) {
            const unsigned char c = static_cast<unsigned char>(sv[pos++]);
            if (c == '"') return true;
            if (c < 0x20U) return false;
            if (c != '\\') { out.push_back(static_cast<char>(c)); continue; }
            if (pos >= sv.size()) return false;
            const char e = sv[pos++];
            if (e == '"' || e == '\\' || e == '/') out.push_back(e);
            else if (e == 'n') out.push_back('\n');
            else if (e == 'r') out.push_back('\r');
            else if (e == 't') out.push_back('\t');
            else if (e == 'b') out.push_back('\b');
            else if (e == 'f') out.push_back('\f');
            else if (e == 'u') {
                if (pos + 4U > sv.size()) return false;
                for (int i = 0; i < 4; ++i) {
                    const char h = sv[pos++];
                    const bool ok = (h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F');
                    if (!ok) return false;
                }
                out.push_back('?');
            } else {
                return false;
            }
        }
        return false;
    }
    static bool is_delim(char c) noexcept {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' || c == '}' || c == ']';
    }
    bool bval(bool& out) noexcept {
        ws();
        if (sv.substr(pos).starts_with("true") && (pos + 4U == sv.size() || is_delim(sv[pos + 4U]))) {
            pos += 4U; out = true; return true;
        }
        if (sv.substr(pos).starts_with("false") && (pos + 5U == sv.size() || is_delim(sv[pos + 5U]))) {
            pos += 5U; out = false; return true;
        }
        return false;
    }
    bool i32val(std::int32_t& out) noexcept {
        ws();
        const std::size_t st = pos;
        if (pos < sv.size() && sv[pos] == '-') ++pos;
        if (pos >= sv.size()) return false;
        if (sv[pos] == '0') {
            ++pos;
        } else if (sv[pos] >= '1' && sv[pos] <= '9') {
            while (pos < sv.size() && sv[pos] >= '0' && sv[pos] <= '9') ++pos;
        } else {
            return false;
        }
        if (pos < sv.size() && !is_delim(sv[pos])) return false;
        const auto [ptr, ec] = std::from_chars(sv.data() + st, sv.data() + pos, out, 10);
        return ec == std::errc{} && ptr == sv.data() + pos;
    }
    bool skip(int depth) {
        ws();
        if (pos >= sv.size() || depth > 16) return false;
        if (sv[pos] == '"') { std::string tmp; return str(tmp); }
        if (sv[pos] == '{' || sv[pos] == '[') {
            const bool is_obj = (sv[pos] == '{');
            const char close_ch = is_obj ? '}' : ']';
            ++pos;
            if (eat(close_ch)) return true;
            for (;;) {
                if (is_obj) {
                    std::string k;
                    if (!str(k) || !eat(':')) return false;
                }
                if (!skip(depth + 1)) return false;
                if (!eat(',')) return eat(close_ch);
            }
        }
        if (sv.substr(pos).starts_with("null") && (pos + 4U == sv.size() || is_delim(sv[pos + 4U]))) {
            pos += 4U; return true;
        }
        bool bv = false;
        if (bval(bv)) return true;
        const std::size_t st = pos;
        if (sv[pos] == '-') ++pos;
        if (pos >= sv.size() || !std::isdigit(static_cast<unsigned char>(sv[pos]))) { pos = st; return false; }
        while (pos < sv.size() && (std::isdigit(static_cast<unsigned char>(sv[pos])) ||
               sv[pos] == '.' || sv[pos] == 'e' || sv[pos] == 'E' || sv[pos] == '+' || sv[pos] == '-')) {
            ++pos;
        }
        return pos == sv.size() || is_delim(sv[pos]);
    }
};

}  // namespace

void PauseLease::start_pause(std::int64_t ttl_sec) noexcept {
    const std::int64_t clamped = std::clamp(ttl_sec, kMinPauseTtlSec, kMaxPauseTtlSec);
    expires_mono_ms_ = clock_->monotonic_ms() + clamped * 1000LL;
}

void PauseLease::resume() noexcept {
    expires_mono_ms_ = 0;
}

bool PauseLease::is_paused() const noexcept {
    return expires_mono_ms_ > 0 && clock_->monotonic_ms() < expires_mono_ms_;
}

std::int64_t PauseLease::remaining_sec() const noexcept {
    if (!is_paused()) return 0;
    const std::int64_t rem_ms = expires_mono_ms_ - clock_->monotonic_ms();
    return (rem_ms > 0) ? ((rem_ms + 999LL) / 1000LL) : 0;
}

KillSwitchEvaluation evaluate_kill_switch(const KillSwitchInput& in) {
    KillSwitchEvaluation ev;
    if (in.tunnel_active) {
        ev.blocking = false;
        ev.direct_passthrough = false;
        ev.reason = "tunnel_active";
        return ev;
    }
    if (in.pause_active) {
        ev.blocking = false;
        ev.direct_passthrough = true;
        ev.reason = "pause_passthrough";
        return ev;
    }
    if (in.horizon_standby) {
        ev.blocking = false;
        ev.direct_passthrough = true;
        ev.reason = "horizon_standby_release";
        return ev;
    }
    if (in.kill_switch_configured) {
        ev.blocking = true;
        ev.direct_passthrough = false;
        ev.reason = "kill_switch_active";
        return ev;
    }
    ev.blocking = false;
    ev.direct_passthrough = false;
    ev.reason = in.lockdown_enabled ? "lockdown_idle" : "idle";
    return ev;
}

NetTransport parse_net_transport(std::string_view raw) noexcept {
    const std::string low = lower_ascii(raw);
    if (low == "wifi" || low == "wlan") return NetTransport::Wifi;
    if (low == "cellular" || low == "cell" || low == "lte" || low == "mobile") return NetTransport::Cellular;
    return NetTransport::Other;
}

std::vector<AppFirewallRule> parse_app_firewall_json(std::string_view json_text) {
    std::vector<AppFirewallRule> out;
    if (json_text.size() > 256U * 1024U) return out;
    FwJsonRd rd{json_text, 0};
    if (!rd.eat('[')) return out;
    if (rd.eat(']')) {
        rd.ws();
        return (rd.pos == json_text.size()) ? out : std::vector<AppFirewallRule>{};
    }
    for (;;) {
        if (out.size() >= 4096U || !rd.eat('{')) return {};
        std::int32_t uid = -1;
        bool has_uid = false;
        std::string act_s = "allow";
        bool action_valid = true;
        bool wifi = true;
        bool cell = true;
        if (!rd.eat('}')) {
            for (;;) {
                std::string k;
                if (!rd.str(k) || !rd.eat(':')) return {};
                if (k == "uid") {
                    if (!rd.i32val(uid)) return {};
                    has_uid = true;
                } else if (k == "action") {
                    if (!rd.str(act_s)) return {};
                } else if (k == "wifi") {
                    if (!rd.bval(wifi)) return {};
                } else if (k == "cellular") {
                    if (!rd.bval(cell)) return {};
                } else {
                    if (!rd.skip(0)) return {};
                }
                if (!rd.eat(',')) {
                    if (!rd.eat('}')) return {};
                    break;
                }
            }
        }
        const std::string act = lower_ascii(act_s);
        FirewallAction action = FirewallAction::Allow;
        if (act == "block") action = FirewallAction::Block;
        else if (act == "direct") action = FirewallAction::Direct;
        else if (act == "vpn") action = FirewallAction::Vpn;
        else if (act == "allow") action = FirewallAction::Allow;
        else action_valid = false;
        if (has_uid && uid >= 0 && action_valid) {
            std::erase_if(out, [&](const AppFirewallRule& r) { return r.uid == uid; });
            out.push_back({uid, action, wifi, cell});
        }
        if (!rd.eat(',')) {
            if (!rd.eat(']')) return {};
            break;
        }
    }
    rd.ws();
    if (rd.pos != json_text.size()) return {};
    return out;
}

std::optional<ports::Decision> evaluate_app_firewall(
    std::span<const AppFirewallRule> rules,
    std::int32_t uid,
    NetTransport transport) noexcept {
    if (uid < 0) return std::nullopt;
    for (const auto& r : rules) {
        if (r.uid != uid) continue;
        if (r.action == FirewallAction::Block) {
            return ports::Decision{ports::Direction::Block, "app_firewall_block"};
        }
        if (transport == NetTransport::Wifi && !r.allow_wifi) {
            return ports::Decision{ports::Direction::Block, "app_firewall_wifi_block"};
        }
        if (transport == NetTransport::Cellular && !r.allow_cellular) {
            return ports::Decision{ports::Direction::Block, "app_firewall_cellular_block"};
        }
        if (r.action == FirewallAction::Direct) {
            return ports::Decision{ports::Direction::Direct, "app_firewall_direct"};
        }
        if (r.action == FirewallAction::Vpn) {
            return ports::Decision{ports::Direction::Vpn, "app_firewall_vpn"};
        }
        return std::nullopt;
    }
    return std::nullopt;
}

}  // namespace awgcore::policy
