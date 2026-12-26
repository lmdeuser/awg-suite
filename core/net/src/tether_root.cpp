#include "net/tether.hpp"
#include <cctype>
#include <cstdio>
#include <sstream>

namespace awgcore::net {
namespace {

constexpr std::string_view kTetherTag = "awg_tether_v1";

std::string hex_mark(std::uint32_t mark) {
    char buf[16]{};
    std::snprintf(buf, sizeof(buf), "0x%x", mark);
    return std::string(buf);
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

TetherRootPlan build_full_tether_install_commands(
    std::span<const std::string> tether_ifaces,
    std::string_view tun_iface,
    std::uint32_t fwmark,
    std::uint32_t table_id,
    std::uint16_t mss_clamp) {
    TetherRootPlan plan;
    if (tether_ifaces.empty()) {
        plan.error = "no active tether interfaces";
        return plan;
    }
    if (!validate_iface_name(tun_iface)) {
        plan.error = "invalid tunnel interface name";
        return plan;
    }
    if (fwmark == 0U || table_id == 0U || mss_clamp < 536U || mss_clamp > 1460U) {
        plan.error = "invalid mark, table, or mss_clamp";
        return plan;
    }
    for (const auto& iface : tether_ifaces) {
        if (!validate_iface_name(iface)) {
            plan.error = "invalid tether interface name";
            return plan;
        }
    }

    const std::string mark_s = hex_mark(fwmark);
    const std::string tbl_s = std::to_string(table_id);
    const std::string tun_s(tun_iface);
    const std::string mss_s = std::to_string(mss_clamp);
    const std::string tag(kTetherTag);

    plan.commands.push_back("ip -4 route replace default dev " + tun_s + " table " + tbl_s);
    plan.commands.push_back("ip -4 rule add pref 10000 fwmark " + mark_s + " lookup " + tbl_s);
    for (const auto& iface : tether_ifaces) {
        plan.commands.push_back(
            "iptables -w -t mangle -A PREROUTING -i " + iface +
            " -m comment --comment " + tag + " -j MARK --set-mark " + mark_s);
        plan.commands.push_back(
            "iptables -w -t mangle -A FORWARD -i " + iface + " -o " + tun_s +
            " -p tcp --tcp-flags SYN,RST SYN -m comment --comment " + tag +
            " -j TCPMSS --set-mss " + mss_s);
        plan.commands.push_back(
            "iptables -w -t filter -A FORWARD -i " + iface + " -o " + tun_s +
            " -m comment --comment " + tag + " -j ACCEPT");
    }
    plan.commands.push_back(
        "iptables -w -t nat -A POSTROUTING -o " + tun_s +
        " -m comment --comment " + tag + " -j MASQUERADE");
    plan.ok = true;
    return plan;
}

TetherRootPlan build_full_tether_remove_commands(
    std::span<const std::string> tether_ifaces,
    std::string_view tun_iface,
    std::uint32_t fwmark,
    std::uint32_t table_id,
    std::uint16_t mss_clamp) {
    TetherRootPlan plan;
    if (!validate_iface_name(tun_iface) || fwmark == 0U || table_id == 0U || mss_clamp < 536U || mss_clamp > 1460U) {
        plan.error = "invalid tunnel interface, mark, table, or mss_clamp";
        return plan;
    }
    for (const auto& iface : tether_ifaces) {
        if (!validate_iface_name(iface)) {
            plan.error = "invalid tether interface name";
            return plan;
        }
    }
    const std::string mark_s = hex_mark(fwmark);
    const std::string tbl_s = std::to_string(table_id);
    const std::string tun_s(tun_iface);
    const std::string mss_s = std::to_string(mss_clamp);
    const std::string tag(kTetherTag);

    for (const auto& iface : tether_ifaces) {
        plan.commands.push_back(
            "iptables -w -t mangle -D PREROUTING -i " + iface +
            " -m comment --comment " + tag + " -j MARK --set-mark " + mark_s);
        plan.commands.push_back(
            "iptables -w -t mangle -D FORWARD -i " + iface + " -o " + tun_s +
            " -p tcp --tcp-flags SYN,RST SYN -m comment --comment " + tag +
            " -j TCPMSS --set-mss " + mss_s);
        plan.commands.push_back(
            "iptables -w -t filter -D FORWARD -i " + iface + " -o " + tun_s +
            " -m comment --comment " + tag + " -j ACCEPT");
    }
    plan.commands.push_back(
        "iptables -w -t nat -D POSTROUTING -o " + tun_s +
        " -m comment --comment " + tag + " -j MASQUERADE");
    plan.commands.push_back("ip -4 rule del fwmark " + mark_s + " lookup " + tbl_s);
    plan.commands.push_back("ip -4 route flush table " + tbl_s);
    plan.ok = true;
    return plan;
}

std::vector<std::string> detect_tether_leftovers(
    std::string_view ip_rule_output,
    std::string_view iptables_mangle_output,
    std::string_view iptables_nat_output,
    std::uint32_t fwmark,
    std::uint32_t table_id,
    std::string_view iptables_filter_output) {
    std::vector<std::string> out;
    const std::string mark_s = hex_mark(fwmark);
    const std::string tbl_s = "lookup " + std::to_string(table_id);

    auto has_word = [](std::string_view ln, std::string_view needle) noexcept -> bool {
        std::size_t p = 0;
        while ((p = ln.find(needle, p)) != std::string_view::npos) {
            const bool left_ok = (p == 0U) || std::isspace(static_cast<unsigned char>(ln[p - 1U]));
            const std::size_t end = p + needle.size();
            const bool right_ok = (end == ln.size()) || std::isspace(static_cast<unsigned char>(ln[end])) || ln[end] == '/';
            if (left_ok && right_ok) {
                return true;
            }
            p = end;
        }
        return false;
    };

    auto scan_lines = [&](std::string_view text, bool check_rule) {
        std::size_t pos = 0;
        while (pos < text.size()) {
            const std::size_t nl = text.find('\n', pos);
            const std::string_view ln = (nl == std::string_view::npos)
                ? text.substr(pos) : text.substr(pos, nl - pos);
            pos = (nl == std::string_view::npos) ? text.size() : nl + 1U;
            if (ln.empty()) continue;
            if (check_rule) {
                if (has_word(ln, mark_s) && has_word(ln, tbl_s)) {
                    out.emplace_back(ln);
                }
            } else if (ln.find(kTetherTag) != std::string_view::npos) {
                out.emplace_back(ln);
            }
        }
    };

    scan_lines(ip_rule_output, true);
    scan_lines(iptables_mangle_output, false);
    scan_lines(iptables_nat_output, false);
    scan_lines(iptables_filter_output, false);
    return out;
}

std::string tether_root_plan_to_json(const TetherRootPlan& plan) {
    std::string o = std::string("{\"ok\":") + (plan.ok ? "true" : "false") + ",\"commands\":[";
    for (std::size_t i = 0; i < plan.commands.size(); ++i) {
        if (i > 0U) o.push_back(',');
        append_json_str(o, plan.commands[i]);
    }
    o += "],\"error\":";
    append_json_str(o, plan.error);
    o.push_back('}');
    return o;
}

}  // namespace awgcore::net
