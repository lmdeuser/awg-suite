#include "awg/profile.hpp"
#include "awg/codec.hpp"
#include <arpa/inet.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <sstream>

namespace awgcore::awg {
bool is_valid_ip_literal(std::string_view ip) noexcept {
    if (ip.empty() || ip.size() >= INET6_ADDRSTRLEN || ip.find('\0') != std::string_view::npos) return false;
    std::string buf(ip);
    std::array<std::uint8_t, 16> raw{};
    return inet_pton(AF_INET, buf.c_str(), raw.data()) == 1 || inet_pton(AF_INET6, buf.c_str(), raw.data()) == 1;
}

namespace {

constexpr bool is_ascii_digit(char c) noexcept { return c >= '0' && c <= '9'; }
constexpr bool is_ascii_hex(char c) noexcept {
    return is_ascii_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
constexpr bool is_ascii_space(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}
constexpr char ascii_tolower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}
bool ascii_iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) if (ascii_tolower(a[i]) != ascii_tolower(b[i])) return false;
    return true;
}
std::string_view trim_ascii(std::string_view sv) noexcept {
    while (!sv.empty() && is_ascii_space(sv.front())) sv.remove_prefix(1);
    while (!sv.empty() && is_ascii_space(sv.back())) sv.remove_suffix(1);
    return sv;
}
std::optional<std::uint16_t> parse_u16_ascii(std::string_view text) noexcept {
    if (text.empty()) return std::nullopt;
    std::uint32_t acc = 0;
    for (char c : text) {
        if (!is_ascii_digit(c)) return std::nullopt;
        acc = acc * 10U + static_cast<std::uint32_t>(c - '0');
        if (acc > std::numeric_limits<std::uint16_t>::max()) return std::nullopt;
    }
    return static_cast<std::uint16_t>(acc);
}
bool is_valid_cidr(std::string_view cidr) noexcept {
    const std::size_t slash = cidr.find('/');
    const std::string_view ip_part = (slash == std::string_view::npos) ? cidr : cidr.substr(0, slash);
    if (ip_part.empty() || ip_part.size() >= INET6_ADDRSTRLEN) return false;
    std::string ip_str(ip_part);
    std::array<std::uint8_t, 16> raw{};
    int max_pfx = -1;
    if (inet_pton(AF_INET, ip_str.c_str(), raw.data()) == 1) max_pfx = 32;
    else if (inet_pton(AF_INET6, ip_str.c_str(), raw.data()) == 1) max_pfx = 128;
    else return false;
    if (slash == std::string_view::npos) return true;
    const auto pfx = parse_u16_ascii(cidr.substr(slash + 1U));
    return pfx.has_value() && *pfx <= static_cast<std::uint16_t>(max_pfx);
}
bool is_valid_host_or_ip(std::string_view host) noexcept {
    if (host.empty() || !is_valid_utf8(host)) return false;
    if (is_valid_ip_literal(host)) return true;
    for (char c : host) {
        if (is_ascii_space(c) || c == '/' || c == '[' || c == ']' || c == ':' ||
            static_cast<unsigned char>(c) < 0x20U || static_cast<unsigned char>(c) == 0x7FU) return false;
    }
    return true;
}
bool is_valid_endpoint(std::string_view ep) noexcept {
    if (ep.empty()) return false;
    std::string_view port_str;
    if (ep.front() == '[') {
        const std::size_t close = ep.find(']');
        if (close == std::string_view::npos || close <= 1U || close + 2U >= ep.size() || ep[close + 1U] != ':') return false;
        const std::string host(ep.substr(1U, close - 1U));
        std::array<std::uint8_t, 16> raw6{};
        if (host.size() >= INET6_ADDRSTRLEN || inet_pton(AF_INET6, host.c_str(), raw6.data()) != 1) return false;
        port_str = ep.substr(close + 2U);
    } else {
        const std::size_t colon = ep.rfind(':');
        if (colon == std::string_view::npos || colon == 0 || colon + 1U >= ep.size()) return false;
        if (!is_valid_host_or_ip(ep.substr(0, colon))) return false;
        port_str = ep.substr(colon + 1U);
    }
    const auto port = parse_u16_ascii(port_str);
    return port.has_value() && *port >= 1U;
}
Status validate_send_payload_tags(std::string_view expr) {
    if (expr.empty() || expr.size() > 4096U || !is_valid_utf8(expr)) return Status::failure("invalid send_payload expr");
    std::size_t pos = 0, tags = 0, expanded = 0;
    while (pos < expr.size()) {
        while (pos < expr.size() && is_ascii_space(expr[pos])) ++pos;
        if (pos >= expr.size()) break;
        if (expr[pos] != '<') return Status::failure("unexpected char outside send_payload tag");
        const std::size_t close = expr.find('>', pos + 1U);
        if (close == std::string_view::npos) return Status::failure("unclosed send_payload tag");
        const std::string_view inside = trim_ascii(expr.substr(pos + 1U, close - pos - 1U));
        if (inside.empty() || inside.find('<') != std::string_view::npos) return Status::failure("malformed send_payload tag");
        std::size_t sep = 0;
        while (sep < inside.size() && !is_ascii_space(inside[sep])) ++sep;
        const std::string_view name = inside.substr(0, sep), arg = (sep < inside.size()) ? trim_ascii(inside.substr(sep + 1U)) : std::string_view{};
        if (name == "r") {
            const auto n = parse_u16_ascii(arg);
            if (!n || *n < 1U || *n > 1000U) return Status::failure("send_payload <r N> out of 1..1000");
            expanded += *n;
        } else if (name == "b") {
            if (arg.size() < 4U || arg[0] != '0' || (arg[1] != 'x' && arg[1] != 'X')) return Status::failure("send_payload <b> needs 0xHEX");
            const std::string_view hex = arg.substr(2U);
            if (hex.empty() || (hex.size() % 2U) != 0U) return Status::failure("send_payload <b> odd hex");
            for (char c : hex) if (!is_ascii_hex(c)) return Status::failure("send_payload <b> non-hex");
            expanded += hex.size() / 2U;
        } else {
            return Status::failure("unsupported send_payload tag");
        }
        if (expanded > 8192U) return Status::failure("send_payload exceeds 8192 bytes");
        ++tags;
        pos = close + 1U;
    }
    return tags > 0U ? Status::success() : Status::failure("empty send_payload");
}
std::string join_comma(const std::vector<std::string>& items) {
    std::string out;
    for (std::size_t i = 0; i < items.size(); ++i) { if (i > 0U) out += ", "; out += items[i]; }
    return out;
}

}  // namespace

ProtocolVersion AwgProfile::detected_version() const noexcept {
    if (interface.random_trailers.has_value() || interface.disable_cookies.has_value()) return ProtocolVersion::Awg31;
    const bool awg2 = interface.header_protection_key || interface.content_padding_addition || interface.rekey_after_time ||
                      interface.rekey_timeout || interface.reject_after_time || interface.keepalive_timeout ||
                      interface.max_handshake_attempts ||
                      std::any_of(peers.begin(), peers.end(), [](const AwgPeer& p) {
                          return p.advanced_security.has_value() || (p.persistent_keepalive && p.persistent_keepalive->is_range());
                      });
    if (awg2) return ProtocolVersion::Awg20;
    const bool awg15 = interface.jc || interface.jmin || interface.jmax || interface.s1 || interface.s2 ||
                       interface.s3 || interface.s4 || interface.h1 || interface.h2 || interface.h3 || interface.h4 ||
                       interface.i1 || interface.i2 || interface.i3 || interface.i4 || interface.i5;
    return awg15 ? ProtocolVersion::Awg15 : ProtocolVersion::WireGuard10;
}

bool AwgProfile::requires_awg2_container() const noexcept {
    const auto v = detected_version();
    if (v == ProtocolVersion::Awg20 || v == ProtocolVersion::Awg31) return true;
    return interface.s3 || interface.s4 || interface.i1 || interface.i2 || interface.i3 || interface.i4 || interface.i5 ||
           (interface.h1 && interface.h1->is_range()) || (interface.h2 && interface.h2->is_range()) ||
           (interface.h3 && interface.h3->is_range()) || (interface.h4 && interface.h4->is_range());
}

std::vector<ValidationError> validate_profile(const AwgProfile& profile, const ParseOptions& opts) {
    std::vector<ValidationError> errors;
    const auto& iface = profile.interface;
    if (!is_valid_wg_key_base64(iface.private_key)) errors.push_back({"PrivateKey", "Must be canonical 44-char base64 32-byte key"});
    for (const auto& addr : iface.addresses) if (!is_valid_cidr(addr)) errors.push_back({"Address", "Invalid CIDR: " + addr});
    for (const auto& dns : iface.dns) if (!is_valid_ip_literal(dns)) errors.push_back({"DNS", "Invalid DNS IP: " + dns});
    if (iface.mtu < 576U || iface.mtu > 9000U) errors.push_back({"MTU", "MTU must be in 576..9000"});
    if (iface.jmin && iface.jmax && *iface.jmax > 0U && *iface.jmin > *iface.jmax) errors.push_back({"Jmin", "Jmin must be <= Jmax"});
    if (iface.header_protection_key) {
        if (!is_valid_wg_key_base64(*iface.header_protection_key)) errors.push_back({"HeaderProtectionKey", "Invalid 32-byte base64 key"});
        const std::array<std::pair<const char*, std::optional<std::uint16_t>>, 4> pads{{{"S1", iface.s1}, {"S2", iface.s2}, {"S3", iface.s3}, {"S4", iface.s4}}};
        for (std::size_t i = 0; i < 4U; ++i) {
            if (iface.padding_below_min[i] || !pads[i].second || *pads[i].second < 12U) {
                errors.push_back({pads[i].first, std::string(pads[i].first) + " must be set and >= 12 with HeaderProtectionKey"});
            }
        }
    }
    const std::array<std::pair<const char*, std::optional<Uint32Range>>, 4> hdrs{{{"H1", iface.h1}, {"H2", iface.h2}, {"H3", iface.h3}, {"H4", iface.h4}}};
    for (const auto& [nm, h] : hdrs) {
        if (!h) continue;
        if (h->lo == 0U) errors.push_back({nm, std::string(nm) + " must be >= 1"});
        if (h->lo > h->hi) errors.push_back({nm, std::string(nm) + " range lo > hi"});
    }
    const std::array<std::pair<const char*, Uint32Range>, 4> eff{{
        {"H1", iface.h1.value_or(Uint32Range::single(1U))}, {"H2", iface.h2.value_or(Uint32Range::single(2U))},
        {"H3", iface.h3.value_or(Uint32Range::single(3U))}, {"H4", iface.h4.value_or(Uint32Range::single(4U))},
    }};
    for (std::size_t i = 0; i < 4U; ++i) for (std::size_t j = i + 1U; j < 4U; ++j) {
        if (!hdrs[i].second && !hdrs[j].second) continue;
        if (eff[i].second.overlaps(eff[j].second)) errors.push_back({eff[i].first, std::string(eff[i].first) + " overlaps " + eff[j].first});
    }
    if (const auto cps = validate_cps_expressions(iface, opts.awg_go_cps_strict); !cps) errors.push_back({"CPS", cps.error});
    if (has_awg31_packet_loss_combo(profile)) errors.push_back({"RandomTrailers", "AWG 3.1 hazard: RandomTrailers=on with S1..S4 > 0 and ranged H1..H4"});
    for (std::size_t idx = 0; idx < profile.peers.size(); ++idx) {
        const auto& p = profile.peers[idx];
        const std::string pfx = "Peer[" + std::to_string(idx) + "].";
        if (!is_valid_wg_key_base64(p.public_key)) errors.push_back({pfx + "PublicKey", "Invalid peer PublicKey"});
        if (p.preshared_key && !is_valid_wg_key_base64(*p.preshared_key)) errors.push_back({pfx + "PresharedKey", "Invalid peer PresharedKey"});
        for (const auto& ip : p.allowed_ips) if (!is_valid_cidr(ip)) errors.push_back({pfx + "AllowedIPs", "Invalid CIDR: " + ip});
        if (!p.endpoint.empty() && !is_valid_endpoint(p.endpoint)) errors.push_back({pfx + "Endpoint", "Invalid endpoint: " + p.endpoint});
    }
    for (std::size_t idx = 0; idx < profile.send_payload.size(); ++idx) {
        const auto& sp = profile.send_payload[idx];
        const std::string pfx = "SendPayload[" + std::to_string(idx) + "].";
        if (!is_valid_endpoint(sp.endpoint)) errors.push_back({pfx + "Endpoint", "Invalid endpoint"});
        if (!ascii_iequals(sp.protocol, "udp") && !ascii_iequals(sp.protocol, "tcp")) errors.push_back({pfx + "Protocol", "Protocol must be udp or tcp"});
        if (sp.timeout_ms < 1U || sp.timeout_ms > 30000U) errors.push_back({pfx + "TimeoutMs", "timeout_ms must be 1..30000"});
        if (const auto st = validate_send_payload_tags(sp.payload); !st) errors.push_back({pfx + "Payload", st.error});
        if (!is_valid_utf8(sp.expected_response) || sp.expected_response.size() > 4096U) errors.push_back({pfx + "ExpectedResponse", "Invalid expected_response"});
    }
    if (!profile.cascade_endpoint.empty() || profile.cascade_port > 0U) {
        if (!is_valid_host_or_ip(profile.cascade_endpoint)) errors.push_back({"CascadeEndpoint", "Invalid cascade_endpoint"});
        if (profile.cascade_port == 0U) errors.push_back({"CascadePort", "cascade_port must be 1..65535"});
    }
    return errors;
}

std::string to_conf(const AwgProfile& profile) {
    std::ostringstream os;
    const auto& iface = profile.interface;
    os << "[Interface]\nPrivateKey = " << iface.private_key << "\n";
    if (!iface.addresses.empty()) os << "Address = " << join_comma(iface.addresses) << "\n";
    if (iface.listen_port > 0U) os << "ListenPort = " << iface.listen_port << "\n";
    if (!iface.dns.empty()) os << "DNS = " << join_comma(iface.dns) << "\n";
    os << "MTU = " << iface.mtu << "\n";
    if (!iface.table.empty()) os << "Table = " << iface.table << "\n";
    if (iface.fwmark) os << "FwMark = " << *iface.fwmark << "\n";
    if (iface.jc) os << "Jc = " << *iface.jc << "\n";
    if (iface.jmin) os << "Jmin = " << *iface.jmin << "\n";
    if (iface.jmax) os << "Jmax = " << *iface.jmax << "\n";
    if (iface.s1) os << "S1 = " << *iface.s1 << "\n";
    if (iface.s2) os << "S2 = " << *iface.s2 << "\n";
    if (iface.s3) os << "S3 = " << *iface.s3 << "\n";
    if (iface.s4) os << "S4 = " << *iface.s4 << "\n";
    if (iface.h1) os << "H1 = " << iface.h1->to_string() << "\n";
    if (iface.h2) os << "H2 = " << iface.h2->to_string() << "\n";
    if (iface.h3) os << "H3 = " << iface.h3->to_string() << "\n";
    if (iface.h4) os << "H4 = " << iface.h4->to_string() << "\n";
    if (iface.i1) os << "I1 = " << *iface.i1 << "\n";
    if (iface.i2) os << "I2 = " << *iface.i2 << "\n";
    if (iface.i3) os << "I3 = " << *iface.i3 << "\n";
    if (iface.i4) os << "I4 = " << *iface.i4 << "\n";
    if (iface.i5) os << "I5 = " << *iface.i5 << "\n";
    if (iface.header_protection_key) os << "HeaderProtectionKey = " << *iface.header_protection_key << "\n";
    if (iface.content_padding_addition) os << "ContentPaddingAddition = " << iface.content_padding_addition->to_string() << "\n";
    if (iface.rekey_after_time) os << "RekeyAfterTime = " << iface.rekey_after_time->to_string() << "\n";
    if (iface.rekey_timeout) os << "RekeyTimeout = " << iface.rekey_timeout->to_string() << "\n";
    if (iface.reject_after_time) os << "RejectAfterTime = " << iface.reject_after_time->to_string() << "\n";
    if (iface.keepalive_timeout) os << "KeepaliveTimeout = " << iface.keepalive_timeout->to_string() << "\n";
    if (iface.max_handshake_attempts) os << "MaxHandshakeAttempts = " << iface.max_handshake_attempts->to_string() << "\n";
    if (iface.random_trailers.has_value()) os << "RandomTrailers = " << (*iface.random_trailers ? "on" : "off") << "\n";
    if (iface.disable_cookies.has_value()) os << "DisableCookies = " << (*iface.disable_cookies ? "on" : "off") << "\n";
    if (!profile.cascade_endpoint.empty() && profile.cascade_port > 0U) {
        if (profile.cascade_endpoint.find(':') != std::string::npos && profile.cascade_endpoint.front() != '[') {
            os << "# CascadeEndpoint = [" << profile.cascade_endpoint << "]:" << profile.cascade_port << "\n";
        } else {
            os << "# CascadeEndpoint = " << profile.cascade_endpoint << ":" << profile.cascade_port << "\n";
        }
    }
    if (!profile.send_payload.empty()) {
        os << "# SendPayload = " << serialize_send_payload_json(profile.send_payload) << "\n";
    }
    for (const auto& peer : profile.peers) {
        os << "\n[Peer]\nPublicKey = " << peer.public_key << "\n";
        if (peer.preshared_key) os << "PresharedKey = " << *peer.preshared_key << "\n";
        if (!peer.allowed_ips.empty()) os << "AllowedIPs = " << join_comma(peer.allowed_ips) << "\n";
        if (!peer.endpoint.empty()) os << "Endpoint = " << peer.endpoint << "\n";
        if (peer.persistent_keepalive) os << "PersistentKeepalive = " << peer.persistent_keepalive->to_string() << "\n";
        if (peer.advanced_security.has_value()) os << "AdvancedSecurity = " << (*peer.advanced_security ? "on" : "off") << "\n";
    }
    return os.str();
}

Result<std::string> to_router_normalized_conf(const AwgProfile& profile) {
    const auto errs = validate_profile(profile, ParseOptions{});
    if (!errs.empty()) return Result<std::string>::failure(errs.front().field + ": " + errs.front().message);
    AwgProfile norm = profile;
    norm.interface.table = "off"; norm.interface.dns.clear(); norm.interface.mtu = 1280U;
    return Result<std::string>::success(to_conf(norm));
}

std::string to_string(SplitMode mode) {
    if (mode == SplitMode::BypassLan) return "bypass-lan";
    if (mode == SplitMode::SplitInclude) return "include";
    if (mode == SplitMode::SplitExclude) return "exclude";
    return "all";
}
std::string policyd_mode_from_split_mode(SplitMode mode) {
    if (mode == SplitMode::BypassLan) return "bypass-lan";
    if (mode == SplitMode::SplitInclude) return "direct";
    if (mode == SplitMode::SplitExclude) return "ru-bypass";
    return "full";
}
std::optional<SplitMode> split_mode_from_string(std::string_view text) noexcept {
    text = trim_ascii(text);
    if (ascii_iequals(text, "all") || ascii_iequals(text, "full") || ascii_iequals(text, "all_traffic") || ascii_iequals(text, "all-traffic")) return SplitMode::AllTraffic;
    if (ascii_iequals(text, "bypass-lan") || ascii_iequals(text, "bypass_lan")) return SplitMode::BypassLan;
    if (ascii_iequals(text, "exclude") || ascii_iequals(text, "ru-bypass") || ascii_iequals(text, "ru_bypass") || ascii_iequals(text, "split_exclude") || ascii_iequals(text, "split-exclude")) return SplitMode::SplitExclude;
    if (ascii_iequals(text, "include") || ascii_iequals(text, "direct") || ascii_iequals(text, "split_include") || ascii_iequals(text, "split-include")) return SplitMode::SplitInclude;
    return std::nullopt;
}
std::string to_string(ProtocolVersion version) {
    if (version == ProtocolVersion::Awg15) return "AWG 1.5";
    if (version == ProtocolVersion::Awg20) return "AWG 2.0";
    if (version == ProtocolVersion::Awg31) return "AWG 3.1";
    return "WireGuard 1.0";
}

}  // namespace awgcore::awg
