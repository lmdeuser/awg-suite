#include "phase2_priv.hpp"
#include <cctype>
#include <charconv>

namespace awgcore::awg {
namespace {

using namespace detail;
constexpr std::size_t kMaxUriLen = 8192U;

bool split_host_port(std::string_view hp, std::string& host, std::uint16_t& port) {
    if (hp.empty() || has_ctrl(hp)) return false;
    std::string_view h, p;
    if (hp.front() == '[') {
        const std::size_t rb = hp.find(']');
        if (rb == std::string_view::npos || rb + 2U > hp.size() || hp[rb + 1U] != ':') return false;
        h = hp.substr(1U, rb - 1U);
        p = hp.substr(rb + 2U);
    } else {
        const std::size_t col = hp.rfind(':');
        if (col == std::string_view::npos || col == 0U) return false;
        h = hp.substr(0U, col);
        p = hp.substr(col + 1U);
        if (h.find(':') != std::string_view::npos) return false;
    }
    if (h.empty() || h.size() > 253U || h.find('/') != std::string_view::npos || h.find('@') != std::string_view::npos) return false;
    if (!parse_port(p, port)) return false;
    host.assign(h);
    return true;
}

bool is_valid_uuid(std::string_view u) noexcept {
    if (u.size() != 36U) return false;
    for (std::size_t i = 0; i < 36U; ++i) {
        if (i == 8U || i == 13U || i == 18U || i == 23U) { if (u[i] != '-') return false; }
        else if (hex_val(u[i]) < 0) return false;
    }
    return true;
}

bool is_allowed_ss_cipher(std::string_view c) noexcept {
    return c == "aes-128-gcm" || c == "aes-256-gcm" || c == "chacha20-ietf-poly1305";
}

bool is_valid_hex_sid(std::string_view sid) noexcept {
    if (sid.size() > 16U || (sid.size() % 2U) != 0U) return false;
    for (char c : sid) if (hex_val(c) < 0) return false;
    return true;
}

bool is_valid_reality_pbk(std::string_view pbk) {
    std::string raw;
    return !pbk.empty() && pbk.size() <= 64U && base64_decode_any(pbk, raw) && raw.size() == 32U;
}

bool parse_query_params(std::string_view q, Phase2TransportSpec& spec) {
    for (std::size_t pos = 0; pos < q.size();) {
        const std::size_t amp = q.find('&', pos);
        const std::string_view kv = (amp == std::string_view::npos) ? q.substr(pos) : q.substr(pos, amp - pos);
        pos = (amp == std::string_view::npos) ? q.size() : amp + 1U;
        if (kv.empty()) continue;
        const std::size_t eq = kv.find('=');
        if (eq == std::string_view::npos || eq == 0U) return false;
        const std::string k = lower_ascii(kv.substr(0U, eq));
        std::string v;
        if (!percent_decode(kv.substr(eq + 1U), v)) return false;
        if (k == "security") spec.security = lower_ascii(v);
        else if (k == "sni" || k == "peer") spec.sni = v;
        else if (k == "fp") spec.fingerprint = lower_ascii(v);
        else if (k == "pbk") spec.public_key = v;
        else if (k == "sid") spec.short_id = lower_ascii(v);
        else if (k == "flow") spec.flow = v;
        else if (k == "type") spec.network = lower_ascii(v);
        else if (k == "path" || k == "servicename") spec.path = v;
        else if (k == "alpn") spec.alpn = v;
    }
    return true;
}

void json_esc(std::string& out, std::string_view s) {
    static constexpr char kHex[] = "0123456789abcdef";
    out.push_back('"');
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { out.push_back('\\'); out.push_back(static_cast<char>(c)); }
        else if (c < 0x20U) { out += "\\u00"; out.push_back(kHex[(c >> 4U) & 0x0FU]); out.push_back(kHex[c & 0x0FU]); }
        else out.push_back(static_cast<char>(c));
    }
    out.push_back('"');
}

}  // namespace

const char* phase2_protocol_name(Phase2Protocol proto) noexcept {
    switch (proto) {
        case Phase2Protocol::Vless: return "vless";
        case Phase2Protocol::Shadowsocks: return "shadowsocks";
        case Phase2Protocol::Trojan: return "trojan";
        default: return "unknown";
    }
}

Phase2ParseResult validate_phase2_spec(Phase2TransportSpec spec) {
    if (spec.host.empty() || spec.port == 0U || has_ctrl(spec.host) || has_ctrl(spec.sni) || has_ctrl(spec.label) ||
        has_ctrl(spec.uuid_or_password) || has_ctrl(spec.cipher) || has_ctrl(spec.security) ||
        has_ctrl(spec.fingerprint) || has_ctrl(spec.public_key) || has_ctrl(spec.short_id) ||
        has_ctrl(spec.flow) || has_ctrl(spec.network) || has_ctrl(spec.path) || has_ctrl(spec.alpn)) {
        return {false, {}, "invalid_endpoint"};
    }
    if (spec.network.empty()) spec.network = "tcp";
    if (spec.network != "tcp" && spec.network != "ws" && spec.network != "grpc") return {false, {}, "unsupported_network"};
    if (spec.protocol == Phase2Protocol::Vless) {
        if (!is_valid_uuid(spec.uuid_or_password)) return {false, {}, "invalid_vless_uuid"};
        if (spec.security.empty()) spec.security = "none";
        if (spec.security != "none" && spec.security != "tls" && spec.security != "reality") return {false, {}, "invalid_vless_security"};
        if (spec.security == "reality") {
            if (!is_valid_reality_pbk(spec.public_key)) return {false, {}, "invalid_reality_pbk"};
            if (!is_valid_hex_sid(spec.short_id)) return {false, {}, "invalid_reality_sid"};
            if (spec.sni.empty()) return {false, {}, "missing_reality_sni"};
        }
        return {true, std::move(spec), ""};
    }
    if (spec.protocol == Phase2Protocol::Shadowsocks) {
        spec.cipher = lower_ascii(spec.cipher);
        if (!is_allowed_ss_cipher(spec.cipher)) return {false, {}, "unsupported_ss_cipher"};
        if (spec.uuid_or_password.empty()) return {false, {}, "invalid_ss_password"};
        spec.security = "aead";
        return {true, std::move(spec), ""};
    }
    if (spec.protocol == Phase2Protocol::Trojan) {
        if (spec.uuid_or_password.empty()) return {false, {}, "invalid_trojan_password"};
        if (spec.security.empty()) spec.security = "tls";
        if (spec.security != "tls") return {false, {}, "invalid_trojan_security"};
        if (spec.sni.empty()) spec.sni = spec.host;
        return {true, std::move(spec), ""};
    }
    return {false, {}, "unsupported_protocol"};
}

Phase2ParseResult parse_phase2_uri(std::string_view raw_uri) {
    const std::string_view uri = trim_ws(raw_uri);
    if (uri.empty() || uri.size() > kMaxUriLen || has_ctrl(uri)) return {false, {}, "invalid_uri_bounds"};
    const std::size_t sep = uri.find("://");
    if (sep == std::string_view::npos) return {false, {}, "missing_scheme"};
    const std::string scheme = lower_ascii(uri.substr(0U, sep));
    std::string_view body = uri.substr(sep + 3U);

    Phase2TransportSpec spec;
    if (const std::size_t hash = body.find('#'); hash != std::string_view::npos) {
        if (!percent_decode(body.substr(hash + 1U), spec.label)) return {false, {}, "invalid_fragment"};
        body = body.substr(0U, hash);
    }
    if (const std::size_t qm = body.find('?'); qm != std::string_view::npos) {
        if (!parse_query_params(body.substr(qm + 1U), spec)) return {false, {}, "invalid_query"};
        body = body.substr(0U, qm);
    }
    if (scheme == "vless" || scheme == "trojan") {
        spec.protocol = (scheme == "vless") ? Phase2Protocol::Vless : Phase2Protocol::Trojan;
        const std::size_t at = body.find('@');
        if (at == std::string_view::npos || at == 0U) return {false, {}, "missing_userinfo"};
        if (!percent_decode(body.substr(0U, at), spec.uuid_or_password)) return {false, {}, "invalid_userinfo"};
        std::string_view hp = body.substr(at + 1U);
        if (const std::size_t sl = hp.find('/'); sl != std::string_view::npos) hp = hp.substr(0U, sl);
        if (!split_host_port(hp, spec.host, spec.port)) return {false, {}, "invalid_host_port"};
        return validate_phase2_spec(std::move(spec));
    }
    if (scheme == "ss") {
        spec.protocol = Phase2Protocol::Shadowsocks;
        std::string decoded_all;
        std::string_view work = body;
        if (work.find('@') == std::string_view::npos) {
            if (!base64_decode_any(work, decoded_all)) return {false, {}, "invalid_ss_base64"};
            work = decoded_all;
        }
        const std::size_t at = work.rfind('@');
        if (at == std::string_view::npos || at == 0U) return {false, {}, "missing_ss_userinfo"};
        std::string_view userinfo = work.substr(0U, at);
        std::string_view hp = work.substr(at + 1U);
        if (const std::size_t sl = hp.find('/'); sl != std::string_view::npos) hp = hp.substr(0U, sl);
        if (!split_host_port(hp, spec.host, spec.port)) return {false, {}, "invalid_ss_host_port"};
        std::string mp;
        if (userinfo.find(':') != std::string_view::npos) { if (!percent_decode(userinfo, mp)) return {false, {}, "invalid_ss_userinfo"}; }
        else if (!base64_decode_any(userinfo, mp)) return {false, {}, "invalid_ss_userinfo_b64"};
        const std::size_t col = mp.find(':');
        if (col == std::string::npos || col == 0U || col + 1U >= mp.size()) return {false, {}, "invalid_ss_method_pass"};
        spec.cipher = mp.substr(0U, col);
        spec.uuid_or_password = mp.substr(col + 1U);
        return validate_phase2_spec(std::move(spec));
    }
    return {false, {}, "unsupported_scheme"};
}

Phase2ParseResult parse_phase2_profile(std::string_view raw) {
    const std::string_view t = trim_ws(raw);
    if (t.empty()) return {false, {}, "empty_profile"};
    return (t.front() == '{') ? parse_xray_json_outbound(t) : parse_phase2_uri(t);
}

std::string phase2_spec_to_json(const Phase2TransportSpec& s) {
    std::string out = "{\"protocol\":"; json_esc(out, phase2_protocol_name(s.protocol));
    out += ",\"label\":"; json_esc(out, s.label);
    out += ",\"host\":"; json_esc(out, s.host);
    out += ",\"port\":" + std::to_string(s.port);
    out += ",\"uuid_or_password\":"; json_esc(out, s.uuid_or_password);
    out += ",\"cipher\":"; json_esc(out, s.cipher);
    out += ",\"security\":"; json_esc(out, s.security);
    out += ",\"sni\":"; json_esc(out, s.sni);
    out += ",\"fingerprint\":"; json_esc(out, s.fingerprint);
    out += ",\"public_key\":"; json_esc(out, s.public_key);
    out += ",\"short_id\":"; json_esc(out, s.short_id);
    out += ",\"flow\":"; json_esc(out, s.flow);
    out += ",\"network\":"; json_esc(out, s.network);
    out += ",\"path\":"; json_esc(out, s.path);
    out += ",\"alpn\":"; json_esc(out, s.alpn);
    out.push_back('}');
    return out;
}

}  // namespace awgcore::awg
