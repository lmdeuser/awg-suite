#include "net/tether.hpp"
#include <algorithm>
#include <cctype>

namespace awgcore::net {
namespace {

std::string_view trim_ws(std::string_view sv) noexcept {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
        sv.remove_suffix(1);
    }
    return sv;
}

std::string lower_ascii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (unsigned char c : sv) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

bool is_tether_iface_prefix(std::string_view iface) noexcept {
    static constexpr std::string_view kPrefixes[] = {
        "ap", "softap", "rndis", "usb", "bt-pan", "wlan_ap", "swlan", "p2p-",
    };
    for (std::string_view p : kPrefixes) {
        if (iface.starts_with(p)) {
            return true;
        }
    }
    return false;
}

void push_unique_valid(std::vector<std::string>& out, std::string_view iface) {
    if (!validate_iface_name(iface)) {
        return;
    }
    const std::string s(iface);
    if (std::find(out.begin(), out.end(), s) == out.end()) {
        out.push_back(s);
    }
}

void append_json_str(std::string& out, std::string_view sv) {
    static constexpr char kHex[] = "0123456789abcdef";
    out.push_back('"');
    for (unsigned char c : sv) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(static_cast<char>(c));
        } else if (c < 0x20U) {
            out += "\\u00";
            out.push_back(kHex[c >> 4U]);
            out.push_back(kHex[c & 0x0FU]);
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    out.push_back('"');
}

}  // namespace

std::optional<TetherMode> parse_tether_mode(std::string_view raw) noexcept {
    const std::string low = lower_ascii(trim_ws(raw));
    if (low == "off" || low == "disabled" || low == "none") return TetherMode::Off;
    if (low == "dns") return TetherMode::Dns;
    if (low == "full") return TetherMode::Full;
    return std::nullopt;
}

std::string_view tether_mode_name(TetherMode mode) noexcept {
    switch (mode) {
        case TetherMode::Off: return "off";
        case TetherMode::Dns: return "dns";
        case TetherMode::Full: return "full";
    }
    return "off";
}

bool validate_iface_name(std::string_view name) noexcept {
    if (name.empty() || name.size() > 15U || name.front() == '-' || name == "." || name == "..") {
        return false;
    }
    for (unsigned char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) {
            return false;
        }
    }
    return true;
}

DumpsysTetheringSnapshot parse_dumpsys_tethering(std::string_view dumpsys_text) {
    DumpsysTetheringSnapshot snap;
    std::size_t pos = 0;
    while (pos < dumpsys_text.size()) {
        const std::size_t nl = dumpsys_text.find('\n', pos);
        const std::string_view line = trim_ws(
            (nl == std::string_view::npos) ? dumpsys_text.substr(pos) : dumpsys_text.substr(pos, nl - pos));
        pos = (nl == std::string_view::npos) ? dumpsys_text.size() : nl + 1U;
        if (line.empty()) continue;

        if (line.starts_with("enableBpfOffload:") || line.starts_with("enableBpfOffload=") ||
            line.starts_with("mIsBpfEnabled:") || line.starts_with("mIsBpfEnabled=")) {
            const std::size_t sep = line.find_first_of(":=");
            if (sep != std::string_view::npos) {
                const std::string val = lower_ascii(trim_ws(line.substr(sep + 1U)));
                if (val == "true" || val == "1") {
                    snap.bpf_offload_enabled = true;
                }
            }
            continue;
        }
        if (line.find("- TetheredState") != std::string_view::npos) {
            const std::size_t dash = line.find(" - ");
            if (dash != std::string_view::npos) {
                push_unique_valid(snap.active_ifaces, trim_ws(line.substr(0, dash)));
            }
            continue;
        }
        if (line.starts_with("Current upstream interface")) {
            const std::size_t lb = line.find('[');
            const std::size_t rb = line.find(']');
            if (lb != std::string_view::npos && rb != std::string_view::npos && rb > lb + 1U) {
                const std::string_view inner = line.substr(lb + 1U, rb - lb - 1U);
                const std::size_t comma = inner.find(',');
                const std::string_view first = trim_ws(
                    (comma == std::string_view::npos) ? inner : inner.substr(0, comma));
                if (validate_iface_name(first)) {
                    snap.upstream_iface = std::string(first);
                }
            }
        }
    }
    return snap;
}

std::vector<std::string> parse_ip_json_tether_ifaces(std::string_view ip_addr_json) {
    std::vector<std::string> out;
    std::size_t pos = 0;
    while (pos < ip_addr_json.size()) {
        const std::size_t key = ip_addr_json.find("\"ifname\"", pos);
        if (key == std::string_view::npos) break;
        const std::size_t col = ip_addr_json.find(':', key + 8U);
        if (col == std::string_view::npos) break;
        const std::size_t q1 = ip_addr_json.find('"', col + 1U);
        if (q1 == std::string_view::npos) break;
        const std::size_t q2 = ip_addr_json.find('"', q1 + 1U);
        if (q2 == std::string_view::npos) break;
        const std::string_view ifname = ip_addr_json.substr(q1 + 1U, q2 - q1 - 1U);
        const std::size_t next_if = ip_addr_json.find("\"ifname\"", q2 + 1U);
        const std::string_view chunk = (next_if == std::string_view::npos)
            ? ip_addr_json.substr(q2 + 1U)
            : ip_addr_json.substr(q2 + 1U, next_if - (q2 + 1U));
        const bool is_up = (chunk.find("\"operstate\":\"UP\"") != std::string_view::npos) ||
                           (chunk.find("\"operstate\": \"UP\"") != std::string_view::npos);
        if (is_up && is_tether_iface_prefix(ifname)) {
            push_unique_valid(out, ifname);
        }
        pos = q2 + 1U;
    }
    return out;
}

TetherEvaluation evaluate_tether(const TetherProbeInput& in) {
    TetherEvaluation ev;
    ev.configured_mode = in.configured_mode;
    ev.lockdown_enabled = in.lockdown_enabled;
    ev.kill_switch = in.kill_switch;
    ev.bpf_offload_enabled = in.bpf_offload_enabled;
    ev.root_available = in.root_available;
    ev.active_ifaces = in.active_tether_ifaces;
    ev.upstream_iface = in.upstream_iface;

    if (in.configured_mode == TetherMode::Off) {
        ev.status_label = "off";
        ev.clients_filtered_dns = false;
        ev.clients_routed_vpn = false;
        ev.clients_direct_data = !in.active_tether_ifaces.empty();
        ev.clients_keep_internet_under_lockdown = !in.kill_switch;
        ev.reason = in.active_tether_ifaces.empty() ? "tether_off" : "tether_off_clients_direct";
        return ev;
    }

    if (in.configured_mode == TetherMode::Dns) {
        ev.status_label = in.bpf_offload_enabled ? "offload-risk" : "degraded";
        ev.clients_filtered_dns = true;
        ev.clients_routed_vpn = false;
        ev.clients_direct_data = true;
        ev.clients_keep_internet_under_lockdown = !in.kill_switch;
        ev.reason = in.bpf_offload_enabled ? "dns_tier_bpf_offload_active" : "dns_tier_data_direct";
        return ev;
    }

    if (!in.root_available) {
        ev.status_label = "na";
        ev.clients_filtered_dns = false;
        ev.clients_routed_vpn = false;
        ev.clients_direct_data = !in.active_tether_ifaces.empty();
        ev.clients_keep_internet_under_lockdown = !in.kill_switch;
        ev.reason = "full_tier_requires_root";
        return ev;
    }
    if (!in.full_rules_installed) {
        ev.status_label = "error";
        ev.clients_filtered_dns = true;
        ev.clients_routed_vpn = false;
        ev.clients_direct_data = true;
        ev.clients_keep_internet_under_lockdown = !in.kill_switch;
        ev.reason = "full_tier_rules_not_installed";
        return ev;
    }
    ev.status_label = in.bpf_offload_enabled ? "full-offload-risk" : "full";
    ev.clients_filtered_dns = true;
    ev.clients_routed_vpn = in.tunnel_active;
    ev.clients_direct_data = !in.tunnel_active;
    ev.clients_keep_internet_under_lockdown = in.tunnel_active || !in.kill_switch;
    ev.reason = in.bpf_offload_enabled ? "full_tier_bpf_offload_warning" : "full_tier_active";
    return ev;
}

std::string tether_evaluation_to_json(const TetherEvaluation& ev) {
    std::string o = "{\"ok\":true,\"mode\":";
    append_json_str(o, tether_mode_name(ev.configured_mode));
    o += ",\"status\":";
    append_json_str(o, ev.status_label);
    o += ",\"clients_filtered_dns\":";
    o += ev.clients_filtered_dns ? "true" : "false";
    o += ",\"clients_routed_vpn\":";
    o += ev.clients_routed_vpn ? "true" : "false";
    o += ",\"clients_direct_data\":";
    o += ev.clients_direct_data ? "true" : "false";
    o += ",\"clients_keep_internet_under_lockdown\":";
    o += ev.clients_keep_internet_under_lockdown ? "true" : "false";
    o += ",\"lockdown_enabled\":";
    o += ev.lockdown_enabled ? "true" : "false";
    o += ",\"kill_switch\":";
    o += ev.kill_switch ? "true" : "false";
    o += ",\"bpf_offload_enabled\":";
    o += ev.bpf_offload_enabled ? "true" : "false";
    o += ",\"root_available\":";
    o += ev.root_available ? "true" : "false";
    o += ",\"upstream_iface\":";
    append_json_str(o, ev.upstream_iface);
    o += ",\"active_ifaces\":[";
    for (std::size_t i = 0; i < ev.active_ifaces.size(); ++i) {
        if (i > 0U) o.push_back(',');
        append_json_str(o, ev.active_ifaces[i]);
    }
    o += "],\"reason\":";
    append_json_str(o, ev.reason);
    o.push_back('}');
    return o;
}

}  // namespace awgcore::net
