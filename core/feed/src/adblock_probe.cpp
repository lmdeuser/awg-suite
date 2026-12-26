#include "feed/adblock_probe.hpp"
#include <algorithm>
#include <arpa/inet.h>

namespace awgcore::feed {
namespace {

bool skip_dns_name(std::span<const std::uint8_t> pkt, std::size_t& off) noexcept {
    std::size_t hops = 0;
    while (off < pkt.size() && hops < 128U) {
        const std::uint8_t len = pkt[off];
        if (len == 0U) {
            ++off;
            return true;
        }
        if ((len & 0xC0U) == 0xC0U) {
            if (off + 2U > pkt.size()) {
                return false;
            }
            off += 2U;
            return true;
        }
        if ((len & 0xC0U) != 0U || off + 1U + len > pkt.size()) {
            return false;
        }
        off += 1U + len;
        ++hops;
    }
    return false;
}

void append_json_str(std::string& out, std::string_view s) {
    static constexpr char kHex[] = "0123456789abcdef";
    out.push_back('"');
    for (unsigned char c : s) {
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

void append_answer_json(std::string& out, const DnsProbeAnswer& ans) {
    out += "{\"name\":";
    append_json_str(out, ans.name);
    out += ",\"ok\":";
    out += ans.ok ? "true" : "false";
    out += ",\"rcode\":" + std::to_string(ans.rcode);
    out += ",\"addresses\":[";
    for (std::size_t i = 0; i < ans.ipv4_answers.size(); ++i) {
        if (i > 0) {
            out.push_back(',');
        }
        append_json_str(out, ans.ipv4_answers[i]);
    }
    out += "],\"error\":";
    append_json_str(out, ans.error);
    out.push_back('}');
}

}  // namespace

DnsProbeAnswer inspect_dns_a_reply(std::string_view qname, std::span<const std::uint8_t> wire_reply) {
    DnsProbeAnswer out;
    out.name = std::string(qname);
    if (wire_reply.size() < 12U) {
        out.error = "empty or truncated DNS reply";
        return out;
    }
    out.rcode = static_cast<int>(wire_reply[3] & 0x0FU);
    const std::uint16_t qdcount = static_cast<std::uint16_t>((wire_reply[4] << 8U) | wire_reply[5]);
    const std::uint16_t ancount = static_cast<std::uint16_t>((wire_reply[6] << 8U) | wire_reply[7]);

    std::size_t off = 12U;
    for (std::uint16_t q = 0; q < qdcount; ++q) {
        if (!skip_dns_name(wire_reply, off) || off + 4U > wire_reply.size()) {
            out.error = "malformed DNS question";
            return out;
        }
        off += 4U;
    }
    for (std::uint16_t a = 0; a < ancount; ++a) {
        if (!skip_dns_name(wire_reply, off) || off + 10U > wire_reply.size()) {
            out.error = "malformed DNS answer";
            return out;
        }
        const std::uint16_t rtype = static_cast<std::uint16_t>((wire_reply[off] << 8U) | wire_reply[off + 1U]);
        const std::uint16_t rclass = static_cast<std::uint16_t>((wire_reply[off + 2U] << 8U) | wire_reply[off + 3U]);
        const std::uint16_t rdlen = static_cast<std::uint16_t>((wire_reply[off + 8U] << 8U) | wire_reply[off + 9U]);
        off += 10U;
        if (off + rdlen > wire_reply.size()) {
            out.error = "truncated DNS RDATA";
            return out;
        }
        if (rtype == 1U && rclass == 1U && rdlen == 4U) {
            in_addr addr{};
            addr.s_addr = htonl(
                (static_cast<std::uint32_t>(wire_reply[off]) << 24U) |
                (static_cast<std::uint32_t>(wire_reply[off + 1U]) << 16U) |
                (static_cast<std::uint32_t>(wire_reply[off + 2U]) << 8U) |
                static_cast<std::uint32_t>(wire_reply[off + 3U]));
            char buf[INET_ADDRSTRLEN]{};
            if (::inet_ntop(AF_INET, &addr, buf, sizeof(buf)) != nullptr) {
                const std::string ip(buf);
                if (std::find(out.ipv4_answers.begin(), out.ipv4_answers.end(), ip) == out.ipv4_answers.end()) {
                    out.ipv4_answers.push_back(ip);
                }
            }
        }
        off += rdlen;
    }
    return out;
}

AdblockProbeResult evaluate_adblock_probe(
    std::string_view blocked_domain,
    std::span<const std::uint8_t> blocked_wire_reply,
    std::string_view control_domain,
    std::span<const std::uint8_t> control_wire_reply,
    std::string_view verdict) {
    AdblockProbeResult res;
    res.verdict = std::string(verdict);
    if (blocked_domain.empty() || control_domain.empty() ||
        (verdict != "always_null" && verdict != "always_nxdomain" && verdict != "always_refuse")) {
        res.error = "valid blocked/control domains and verdict required";
        return res;
    }

    res.blocked = inspect_dns_a_reply(blocked_domain, blocked_wire_reply);
    res.control = inspect_dns_a_reply(control_domain, control_wire_reply);

    if (verdict == "always_null") {
        res.blocked.ok =
            res.blocked.error.empty() &&
            res.blocked.rcode == 0 &&
            !res.blocked.ipv4_answers.empty() &&
            std::all_of(res.blocked.ipv4_answers.begin(), res.blocked.ipv4_answers.end(),
                        [](const std::string& ip) { return ip == "0.0.0.0"; });
    } else if (verdict == "always_nxdomain") {
        res.blocked.ok = res.blocked.error.empty() && res.blocked.rcode == 3;
    } else {
        res.blocked.ok = res.blocked.error.empty() && res.blocked.rcode == 5;
    }

    res.control.ok =
        res.control.error.empty() &&
        res.control.rcode == 0 &&
        std::any_of(res.control.ipv4_answers.begin(), res.control.ipv4_answers.end(),
                    [](const std::string& ip) { return ip != "0.0.0.0"; });

    res.ok = res.blocked.ok && res.control.ok;
    return res;
}

std::string adblock_probe_to_json(const AdblockProbeResult& res) {
    std::string out = "{\"ok\":";
    out += res.ok ? "true" : "false";
    out += ",\"verdict\":";
    append_json_str(out, res.verdict);
    out += ",\"blocked\":";
    append_answer_json(out, res.blocked);
    out += ",\"control\":";
    append_answer_json(out, res.control);
    out += ",\"error\":";
    append_json_str(out, res.error);
    out.push_back('}');
    return out;
}

}  // namespace awgcore::feed
