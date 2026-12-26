#include "awg/phase2_codec.hpp"
#include <cctype>
#include <charconv>

namespace awgcore::awg {

Phase2ParseResult validate_phase2_spec(Phase2TransportSpec spec);

namespace {

constexpr std::size_t kMaxXrayJsonBytes = 512U * 1024U;

std::string lower_ascii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (unsigned char c : sv) out.push_back(static_cast<char>(std::tolower(c)));
    return out;
}

struct XrayJsonRd {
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
    static bool is_delim(char c) noexcept {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' || c == '}' || c == ']';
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
                    if (!((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F'))) return false;
                }
                out.push_back('?');
            } else {
                return false;
            }
        }
        return false;
    }
    bool u16(std::uint16_t& out) noexcept {
        ws();
        const std::size_t st = pos;
        while (pos < sv.size() && sv[pos] >= '0' && sv[pos] <= '9') ++pos;
        if (pos == st || (pos < sv.size() && !is_delim(sv[pos]))) return false;
        unsigned v = 0;
        const auto [ptr, ec] = std::from_chars(sv.data() + st, sv.data() + pos, v, 10);
        if (ec != std::errc{} || ptr != sv.data() + pos || v < 1U || v > 65535U) return false;
        out = static_cast<std::uint16_t>(v);
        return true;
    }
    bool skip(int depth) {
        ws();
        if (pos >= sv.size() || depth > 16) return false;
        if (sv[pos] == '"') { std::string t; return str(t); }
        if (sv[pos] == '{' || sv[pos] == '[') {
            const bool is_obj = (sv[pos] == '{');
            const char cl = is_obj ? '}' : ']';
            ++pos;
            if (eat(cl)) return true;
            for (;;) {
                if (is_obj) { std::string k; if (!str(k) || !eat(':')) return false; }
                if (!skip(depth + 1)) return false;
                if (!eat(',')) return eat(cl);
            }
        }
        if (sv.substr(pos).starts_with("true") && (pos + 4U == sv.size() || is_delim(sv[pos + 4U]))) { pos += 4U; return true; }
        if (sv.substr(pos).starts_with("false") && (pos + 5U == sv.size() || is_delim(sv[pos + 5U]))) { pos += 5U; return true; }
        if (sv.substr(pos).starts_with("null") && (pos + 4U == sv.size() || is_delim(sv[pos + 4U]))) { pos += 4U; return true; }
        const std::size_t st = pos;
        if (sv[pos] == '-') ++pos;
        if (pos >= sv.size() || !std::isdigit(static_cast<unsigned char>(sv[pos]))) { pos = st; return false; }
        while (pos < sv.size() && (std::isdigit(static_cast<unsigned char>(sv[pos])) ||
               sv[pos] == '.' || sv[pos] == 'e' || sv[pos] == 'E' || sv[pos] == '+' || sv[pos] == '-')) ++pos;
        return pos == sv.size() || is_delim(sv[pos]);
    }
    bool obj(auto fn) {
        if (!eat('{')) return false;
        if (eat('}')) return true;
        for (std::string k;;) {
            if (!str(k) || !eat(':') || !fn(k)) return false;
            if (!eat(',')) return eat('}');
        }
    }
    bool arr(auto fn) {
        if (!eat('[')) return false;
        if (eat(']')) return true;
        for (;;) {
            if (!fn()) return false;
            if (!eat(',')) return eat(']');
        }
    }
};

bool parse_outbound_obj(XrayJsonRd& rd, Phase2TransportSpec& spec, bool& matched_proxy) {
    Phase2TransportSpec cur;
    std::string proto_s;
    const bool ok = rd.obj([&](const std::string& k) -> bool {
        if (k == "tag") return rd.str(cur.label);
        if (k == "protocol") return rd.str(proto_s);
        if (k == "settings") {
            return rd.obj([&](const std::string& sk) -> bool {
                if (sk == "vnext") {
                    bool first = true;
                    return rd.arr([&]() -> bool {
                        if (!first) return rd.skip(0);
                        first = false;
                        return rd.obj([&](const std::string& vk) -> bool {
                            if (vk == "address") return rd.str(cur.host);
                            if (vk == "port") return rd.u16(cur.port);
                            if (vk == "users") {
                                bool fu = true;
                                return rd.arr([&]() -> bool {
                                    if (!fu) return rd.skip(0);
                                    fu = false;
                                    return rd.obj([&](const std::string& uk) -> bool {
                                        if (uk == "id") return rd.str(cur.uuid_or_password);
                                        if (uk == "flow") return rd.str(cur.flow);
                                        return rd.skip(0);
                                    });
                                });
                            }
                            return rd.skip(0);
                        });
                    });
                }
                if (sk == "servers") {
                    bool first = true;
                    return rd.arr([&]() -> bool {
                        if (!first) return rd.skip(0);
                        first = false;
                        return rd.obj([&](const std::string& vk) -> bool {
                            if (vk == "address") return rd.str(cur.host);
                            if (vk == "port") return rd.u16(cur.port);
                            if (vk == "password") return rd.str(cur.uuid_or_password);
                            if (vk == "method") return rd.str(cur.cipher);
                            return rd.skip(0);
                        });
                    });
                }
                return rd.skip(0);
            });
        }
        if (k == "streamSettings") {
            return rd.obj([&](const std::string& sk) -> bool {
                if (sk == "network") { std::string n; if (!rd.str(n)) return false; cur.network = lower_ascii(n); return true; }
                if (sk == "security") { std::string s; if (!rd.str(s)) return false; cur.security = lower_ascii(s); return true; }
                if (sk == "realitySettings") {
                    return rd.obj([&](const std::string& rk) -> bool {
                        if (rk == "serverName") return rd.str(cur.sni);
                        if (rk == "fingerprint") { std::string f; if (!rd.str(f)) return false; cur.fingerprint = lower_ascii(f); return true; }
                        if (rk == "publicKey") return rd.str(cur.public_key);
                        if (rk == "shortId") { std::string s; if (!rd.str(s)) return false; cur.short_id = lower_ascii(s); return true; }
                        return rd.skip(0);
                    });
                }
                if (sk == "tlsSettings") {
                    return rd.obj([&](const std::string& tk) -> bool {
                        if (tk == "serverName") return rd.str(cur.sni);
                        if (tk == "fingerprint") { std::string f; if (!rd.str(f)) return false; cur.fingerprint = lower_ascii(f); return true; }
                        return rd.skip(0);
                    });
                }
                if (sk == "wsSettings" || sk == "grpcSettings") {
                    return rd.obj([&](const std::string& wk) -> bool {
                        if (wk == "path" || wk == "serviceName") return rd.str(cur.path);
                        return rd.skip(0);
                    });
                }
                return rd.skip(0);
            });
        }
        return rd.skip(0);
    });
    if (!ok) return false;
    const std::string p = lower_ascii(proto_s);
    if (!matched_proxy && (p == "vless" || p == "shadowsocks" || p == "trojan")) {
        cur.protocol = (p == "vless") ? Phase2Protocol::Vless
                     : ((p == "shadowsocks") ? Phase2Protocol::Shadowsocks : Phase2Protocol::Trojan);
        spec = std::move(cur);
        matched_proxy = true;
    }
    return true;
}

}  // namespace

Phase2ParseResult parse_xray_json_outbound(std::string_view json_text) {
    if (json_text.empty() || json_text.size() > kMaxXrayJsonBytes) {
        return {false, {}, "invalid_xray_json_size"};
    }
    XrayJsonRd rd{json_text, 0};
    Phase2TransportSpec spec;
    bool matched_proxy = false;
    bool has_outbounds = false;
    const bool ok = rd.obj([&](const std::string& k) -> bool {
        if (k == "outbounds") {
            has_outbounds = true;
            return rd.arr([&]() -> bool { return parse_outbound_obj(rd, spec, matched_proxy); });
        }
        return rd.skip(0);
    });
    rd.ws();
    if (!ok || rd.pos != json_text.size()) return {false, {}, "malformed_xray_json"};
    if (!has_outbounds || !matched_proxy) return {false, {}, "missing_proxy_outbound"};
    return validate_phase2_spec(std::move(spec));
}

}  // namespace awgcore::awg
