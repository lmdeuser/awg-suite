#include "awg/profile.hpp"
#include "awg/codec.hpp"
#include <cstdint>
#include <limits>
#include <vector>

namespace awgcore::awg {
namespace {

constexpr bool is_digit(char c) noexcept { return c >= '0' && c <= '9'; }
constexpr bool is_hex(char c) noexcept { return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
constexpr bool is_space(char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; }
constexpr char to_lower(char c) noexcept { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }
bool iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) if (to_lower(a[i]) != to_lower(b[i])) return false;
    return true;
}
std::string_view trim(std::string_view sv) noexcept {
    while (!sv.empty() && is_space(sv.front())) sv.remove_prefix(1);
    while (!sv.empty() && is_space(sv.back())) sv.remove_suffix(1);
    return sv;
}
std::vector<std::string_view> split_comma(std::string_view sv) {
    std::vector<std::string_view> out;
    for (std::size_t pos = 0; pos <= sv.size();) {
        const std::size_t c = sv.find(',', pos);
        const auto item = trim(c == std::string_view::npos ? sv.substr(pos) : sv.substr(pos, c - pos));
        if (!item.empty()) out.push_back(item);
        if (c == std::string_view::npos) break;
        pos = c + 1U;
    }
    return out;
}
std::optional<std::uint32_t> parse_u32(std::string_view text) noexcept {
    if (text.empty()) return std::nullopt;
    std::uint64_t acc = 0;
    for (char c : text) {
        if (!is_digit(c)) return std::nullopt;
        acc = acc * 10ULL + static_cast<std::uint64_t>(c - '0');
        if (acc > std::numeric_limits<std::uint32_t>::max()) return std::nullopt;
    }
    return static_cast<std::uint32_t>(acc);
}
std::optional<std::uint16_t> parse_u16(std::string_view text) noexcept {
    const auto v = parse_u32(text);
    return (v && *v <= 65535U) ? std::optional<std::uint16_t>(static_cast<std::uint16_t>(*v)) : std::nullopt;
}
std::optional<std::uint32_t> parse_fwmark(std::string_view text) noexcept {
    if (iequals(text, "off")) return 0U;
    if (text.size() > 2U && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        std::uint64_t acc = 0;
        for (char c : text.substr(2U)) {
            if (!is_hex(c)) return std::nullopt;
            const std::uint32_t nib = is_digit(c) ? static_cast<std::uint32_t>(c - '0')
                                                  : static_cast<std::uint32_t>(10 + (c >= 'a' ? c - 'a' : c - 'A'));
            acc = (acc << 4U) | nib;
            if (acc > std::numeric_limits<std::uint32_t>::max()) return std::nullopt;
        }
        return static_cast<std::uint32_t>(acc);
    }
    return parse_u32(text);
}
std::optional<bool> parse_bool(std::string_view t) noexcept {
    if (iequals(t, "on") || iequals(t, "true") || iequals(t, "yes") || t == "1") return true;
    if (iequals(t, "off") || iequals(t, "false") || iequals(t, "no") || t == "0") return false;
    return std::nullopt;
}
bool is_hook_key(std::string_view k) noexcept {
    return iequals(k, "PreUp") || iequals(k, "PostUp") || iequals(k, "PreDown") || iequals(k, "PostDown") || iequals(k, "SaveConfig");
}
std::string strip_comment(std::string_view line) {
    const auto t = trim(line);
    if (t.empty() || t.front() == ';' || t.front() == '#') return {};
    const std::size_t h = line.find('#');
    return std::string(trim(h == std::string_view::npos ? line : line.substr(0, h)));
}
bool parse_cascade_comment(std::string_view val, std::string& host_out, std::uint16_t& port_out) {
    val = trim(val);
    if (val.empty()) return false;
    std::string_view host, port_sv;
    if (val.front() == '[') {
        const auto c = val.find(']');
        if (c == std::string_view::npos || c + 2U >= val.size() || val[c + 1U] != ':') return false;
        host = val.substr(1U, c - 1U);
        port_sv = val.substr(c + 2U);
    } else {
        const auto col = val.rfind(':');
        if (col == std::string_view::npos || col == 0U || col + 1U >= val.size()) return false;
        host = val.substr(0U, col);
        port_sv = val.substr(col + 1U);
    }
    const auto p = parse_u16(port_sv);
    if (host.empty() || !p || *p == 0U) return false;
    host_out.assign(host);
    port_out = *p;
    return true;
}

}  // namespace

Result<AwgProfile> parse_conf(std::string_view conf_text, const ParseOptions& opts) {
    if (conf_text.size() > kMaxConfBytes) return Result<AwgProfile>::failure("Configuration exceeds 1 MiB limit");
    if (!is_valid_utf8(conf_text)) return Result<AwgProfile>::failure("Configuration contains invalid UTF-8 or NUL");

    AwgProfile profile;
    enum class Sec { None, Interface, Peer };
    Sec sec = Sec::None;
    bool seen_iface = false;
    std::size_t line_no = 0;

    for (std::size_t pos = 0; pos <= conf_text.size();) {
        const std::size_t nl = conf_text.find('\n', pos);
        const std::string_view raw_line = nl == std::string_view::npos ? conf_text.substr(pos) : conf_text.substr(pos, nl - pos);
        const std::string_view tr_raw = trim(raw_line);
        if (!tr_raw.empty() && tr_raw.front() == '#') {
            const std::string_view body = trim(tr_raw.substr(1U));
            if (const auto eq = body.find('='); eq != std::string_view::npos) {
                const auto ck = trim(body.substr(0U, eq));
                const auto cv = trim(body.substr(eq + 1U));
                if (iequals(ck, "CascadeEndpoint")) {
                    if (!parse_cascade_comment(cv, profile.cascade_endpoint, profile.cascade_port)) {
                        return Result<AwgProfile>::failure("Line " + std::to_string(line_no + 1U) + ": invalid CascadeEndpoint comment");
                    }
                } else if (iequals(ck, "SendPayload")) {
                    auto sp = parse_send_payload_json(cv);
                    if (!sp) return Result<AwgProfile>::failure("Line " + std::to_string(line_no + 1U) + ": " + sp.error);
                    profile.send_payload = std::move(sp.value);
                }
            }
        }
        const std::string line = strip_comment(raw_line);
        ++line_no;
        if (!line.empty()) {
            if (line.front() == '[' && line.back() == ']') {
                const auto name = trim(std::string_view(line).substr(1U, line.size() - 2U));
                if (iequals(name, "Interface")) {
                    if (seen_iface) return Result<AwgProfile>::failure("Line " + std::to_string(line_no) + ": duplicate [Interface]");
                    seen_iface = true; sec = Sec::Interface;
                } else if (iequals(name, "Peer")) {
                    profile.peers.emplace_back(); sec = Sec::Peer;
                } else {
                    return Result<AwgProfile>::failure("Line " + std::to_string(line_no) + ": unknown section");
                }
            } else {
                if (sec == Sec::None) return Result<AwgProfile>::failure("Line " + std::to_string(line_no) + ": key outside section");
                const std::size_t eq = line.find('=');
                if (eq == std::string::npos) return Result<AwgProfile>::failure("Line " + std::to_string(line_no) + ": expected key = value");
                const auto key = trim(std::string_view(line).substr(0, eq));
                const auto val = trim(std::string_view(line).substr(eq + 1U));
                if (is_hook_key(key)) {
                    if (!opts.allow_server_hooks) return Result<AwgProfile>::failure("Forbidden hook key: " + std::string(key));
                } else if (sec == Sec::Interface) {
                    auto& iface = profile.interface;
                    if (iequals(key, "PrivateKey")) iface.private_key = std::string(val);
                    else if (iequals(key, "Address")) for (auto it : split_comma(val)) iface.addresses.emplace_back(it);
                    else if (iequals(key, "ListenPort")) { const auto p = parse_u16(val); if (!p) return Result<AwgProfile>::failure("Invalid ListenPort"); iface.listen_port = *p; }
                    else if (iequals(key, "DNS")) for (auto it : split_comma(val)) iface.dns.emplace_back(it);
                    else if (iequals(key, "MTU")) { const auto m = parse_u16(val); if (!m || *m < 576U || *m > 9000U) return Result<AwgProfile>::failure("Invalid MTU"); iface.mtu = *m; }
                    else if (iequals(key, "Table")) iface.table = std::string(val);
                    else if (iequals(key, "FwMark")) { const auto fw = parse_fwmark(val); if (!fw) return Result<AwgProfile>::failure("Invalid FwMark"); iface.fwmark = *fw; }
                    else if (iequals(key, "Jc")) { const auto v = parse_u16(val); if (!v) return Result<AwgProfile>::failure("Invalid Jc"); iface.jc = *v; }
                    else if (iequals(key, "Jmin")) { const auto v = parse_u16(val); if (!v) return Result<AwgProfile>::failure("Invalid Jmin"); iface.jmin = *v; }
                    else if (iequals(key, "Jmax")) { const auto v = parse_u16(val); if (!v) return Result<AwgProfile>::failure("Invalid Jmax"); iface.jmax = *v; }
                    else if (iequals(key, "S1") || iequals(key, "S2") || iequals(key, "S3") || iequals(key, "S4")) {
                        const auto v = parse_u16(val);
                        if (!v) return Result<AwgProfile>::failure("Invalid " + std::string(key));
                        const std::size_t idx = static_cast<std::size_t>(key[1] - '1');
                        if (*v < 12U) iface.padding_below_min[idx] = true;
                        if (idx == 0U) iface.s1 = *v; else if (idx == 1U) iface.s2 = *v;
                        else if (idx == 2U) iface.s3 = *v; else iface.s4 = *v;
                    } else if (iequals(key, "H1") || iequals(key, "H2") || iequals(key, "H3") || iequals(key, "H4")) {
                        const auto r = Uint32Range::parse(val);
                        if (!r) return Result<AwgProfile>::failure("Invalid " + std::string(key));
                        const char d = key[1];
                        if (d == '1') iface.h1 = *r; else if (d == '2') iface.h2 = *r;
                        else if (d == '3') iface.h3 = *r; else iface.h4 = *r;
                    } else if (iequals(key, "I1")) iface.i1 = std::string(val);
                    else if (iequals(key, "I2")) iface.i2 = std::string(val);
                    else if (iequals(key, "I3")) iface.i3 = std::string(val);
                    else if (iequals(key, "I4")) iface.i4 = std::string(val);
                    else if (iequals(key, "I5")) iface.i5 = std::string(val);
                    else if (iequals(key, "HeaderProtectionKey")) iface.header_protection_key = std::string(val);
                    else if (iequals(key, "ContentPaddingAddition")) { const auto r = Uint16Range::parse(val); if (!r) return Result<AwgProfile>::failure("Invalid ContentPaddingAddition"); iface.content_padding_addition = *r; }
                    else if (iequals(key, "RekeyAfterTime")) { const auto r = Uint16Range::parse(val); if (!r) return Result<AwgProfile>::failure("Invalid RekeyAfterTime"); iface.rekey_after_time = *r; }
                    else if (iequals(key, "RekeyTimeout")) { const auto r = Uint16Range::parse(val); if (!r) return Result<AwgProfile>::failure("Invalid RekeyTimeout"); iface.rekey_timeout = *r; }
                    else if (iequals(key, "RejectAfterTime")) { const auto r = Uint16Range::parse(val); if (!r) return Result<AwgProfile>::failure("Invalid RejectAfterTime"); iface.reject_after_time = *r; }
                    else if (iequals(key, "KeepaliveTimeout")) { const auto r = Uint16Range::parse(val); if (!r) return Result<AwgProfile>::failure("Invalid KeepaliveTimeout"); iface.keepalive_timeout = *r; }
                    else if (iequals(key, "MaxHandshakeAttempts")) { const auto r = Uint16Range::parse(val); if (!r) return Result<AwgProfile>::failure("Invalid MaxHandshakeAttempts"); iface.max_handshake_attempts = *r; }
                    else if (iequals(key, "RandomTrailers")) { const auto b = parse_bool(val); if (!b) return Result<AwgProfile>::failure("Invalid RandomTrailers"); iface.random_trailers = *b; }
                    else if (iequals(key, "DisableCookies")) { const auto b = parse_bool(val); if (!b) return Result<AwgProfile>::failure("Invalid DisableCookies"); iface.disable_cookies = *b; }
                    else return Result<AwgProfile>::failure("Line " + std::to_string(line_no) + ": unknown [Interface] key");
                } else {
                    auto& peer = profile.peers.back();
                    if (iequals(key, "PublicKey")) peer.public_key = std::string(val);
                    else if (iequals(key, "PresharedKey")) peer.preshared_key = std::string(val);
                    else if (iequals(key, "AllowedIPs")) for (auto it : split_comma(val)) peer.allowed_ips.emplace_back(it);
                    else if (iequals(key, "Endpoint")) peer.endpoint = std::string(val);
                    else if (iequals(key, "PersistentKeepalive")) {
                        if (iequals(val, "off")) peer.persistent_keepalive = Uint16Range::single(0U);
                        else { const auto r = Uint16Range::parse(val); if (!r) return Result<AwgProfile>::failure("Invalid PersistentKeepalive"); peer.persistent_keepalive = *r; }
                    } else if (iequals(key, "AdvancedSecurity")) {
                        const auto b = parse_bool(val); if (!b) return Result<AwgProfile>::failure("Invalid AdvancedSecurity"); peer.advanced_security = *b;
                    } else return Result<AwgProfile>::failure("Line " + std::to_string(line_no) + ": unknown [Peer] key");
                }
            }
        }
        if (nl == std::string_view::npos) break;
        pos = nl + 1U;
    }

    if (!seen_iface) return Result<AwgProfile>::failure("Missing [Interface] section");
    std::vector<std::string> warnings;
    if (!opts.awg_go_cps_strict) {
        const auto cps = validate_cps_expressions(profile.interface, false);
        warnings.insert(warnings.end(), cps.warnings.begin(), cps.warnings.end());
    }
    for (const auto& err : validate_profile(profile, opts)) {
        if (!opts.reject_packet_loss_combo && err.field == "RandomTrailers") {
            warnings.push_back(err.message);
            continue;
        }
        return Result<AwgProfile>::failure(err.field + ": " + err.message);
    }
    return Result<AwgProfile>::success(std::move(profile), std::move(warnings));
}

Result<AwgDeviceUapi> to_awg_device_uapi(const AwgProfile& profile) {
    const auto errs = validate_profile(profile, ParseOptions{.awg_go_cps_strict = true});
    if (!errs.empty()) return Result<AwgDeviceUapi>::failure(errs.front().field + ": " + errs.front().message);
    const auto priv = wg_key_base64_to_hex(profile.interface.private_key);
    if (!priv) return Result<AwgDeviceUapi>::failure("Invalid PrivateKey");
    AwgDeviceUapi dev;
    dev.private_key_hex = *priv;
    dev.listen_port = profile.interface.listen_port;
    dev.jc = profile.interface.jc; dev.jmin = profile.interface.jmin; dev.jmax = profile.interface.jmax;
    dev.s1 = profile.interface.s1; dev.s2 = profile.interface.s2; dev.s3 = profile.interface.s3; dev.s4 = profile.interface.s4;
    dev.h1 = profile.interface.h1; dev.h2 = profile.interface.h2; dev.h3 = profile.interface.h3; dev.h4 = profile.interface.h4;
    if (profile.interface.i1) dev.i_packets[0] = *profile.interface.i1;
    if (profile.interface.i2) dev.i_packets[1] = *profile.interface.i2;
    if (profile.interface.i3) dev.i_packets[2] = *profile.interface.i3;
    if (profile.interface.i4) dev.i_packets[3] = *profile.interface.i4;
    if (profile.interface.i5) dev.i_packets[4] = *profile.interface.i5;
    if (profile.interface.header_protection_key) {
        const auto hpk = wg_key_base64_to_hex(*profile.interface.header_protection_key);
        if (!hpk) return Result<AwgDeviceUapi>::failure("Invalid HeaderProtectionKey");
        dev.header_protection_key_hex = *hpk;
    }
    auto to_u32r = [](const std::optional<Uint16Range>& r) -> std::optional<Uint32Range> {
        return r ? std::optional<Uint32Range>(Uint32Range{r->lo, r->hi}) : std::nullopt;
    };
    dev.content_padding_addition = to_u32r(profile.interface.content_padding_addition);
    dev.rekey_after_time = to_u32r(profile.interface.rekey_after_time);
    dev.rekey_timeout = to_u32r(profile.interface.rekey_timeout);
    dev.reject_after_time = to_u32r(profile.interface.reject_after_time);
    dev.keepalive_timeout = to_u32r(profile.interface.keepalive_timeout);
    dev.max_handshake_attempts = to_u32r(profile.interface.max_handshake_attempts);
    dev.random_trailers = profile.interface.random_trailers;
    dev.disable_cookies = profile.interface.disable_cookies;
    for (const auto& p : profile.peers) {
        const auto pub = wg_key_base64_to_hex(p.public_key);
        if (!pub) return Result<AwgDeviceUapi>::failure("Invalid Peer PublicKey");
        AwgPeerUapi up;
        up.public_key_hex = *pub;
        if (p.preshared_key) {
            const auto psk = wg_key_base64_to_hex(*p.preshared_key);
            if (!psk) return Result<AwgDeviceUapi>::failure("Invalid Peer PresharedKey");
            up.preshared_key_hex = *psk;
        }
        up.endpoint = p.endpoint;
        up.cascade_endpoint = profile.cascade_endpoint;
        up.cascade_port = profile.cascade_port;
        up.persistent_keepalive = to_u32r(p.persistent_keepalive);
        up.allowed_ips = p.allowed_ips;
        up.advanced_security = p.advanced_security.value_or(false);
        dev.peers.push_back(std::move(up));
    }
    return Result<AwgDeviceUapi>::success(std::move(dev));
}

}  // namespace awgcore::awg
