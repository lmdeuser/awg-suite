#include "service/selfhosted_json.hpp"
#include "service/selfhosted.hpp"
#include "gateway/x25519.hpp"

#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace awgcore::service {
namespace {

struct JVal {
    enum Type { Null, Bool, Int, String, Array, Object } type{Null};
    bool b{false}; std::int64_t i{0}; std::string s;
    std::vector<std::string> keys; std::vector<JVal> arr;
    const JVal* get(std::string_view k) const noexcept {
        if (type != Object) return nullptr;
        for (std::size_t idx = 0; idx < keys.size(); ++idx) if (keys[idx] == k) return &arr[idx];
        return nullptr;
    }
};
void wipe_jval(JVal& v) noexcept {
    gateway::secure_clear(v.s);
    for (auto& k : v.keys) gateway::secure_clear(k);
    for (auto& e : v.arr) wipe_jval(e);
}

struct JsonParser {
    std::string_view sv; std::size_t pos{0};
    void ws() noexcept { while (pos < sv.size() && (sv[pos] == ' ' || sv[pos] == '\t' || sv[pos] == '\r' || sv[pos] == '\n')) ++pos; }
    bool hex4(std::uint32_t& out) noexcept {
        if (pos + 4 > sv.size()) return false;
        out = 0;
        for (std::size_t k = 0; k < 4; ++k) {
            const char c = sv[pos++]; out <<= 4U;
            if (c >= '0' && c <= '9') out |= static_cast<std::uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') out |= static_cast<std::uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') out |= static_cast<std::uint32_t>(c - 'A' + 10);
            else return false;
        }
        return true;
    }
    static void push_utf8(std::string& o, std::uint32_t cp) {
        if (cp <= 0x7FU) o.push_back(static_cast<char>(cp));
        else if (cp <= 0x7FFU) { o.push_back(static_cast<char>(0xC0U | (cp >> 6U))); o.push_back(static_cast<char>(0x80U | (cp & 0x3FU))); }
        else if (cp <= 0xFFFFU) { o.push_back(static_cast<char>(0xE0U | (cp >> 12U))); o.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU))); o.push_back(static_cast<char>(0x80U | (cp & 0x3FU))); }
        else { o.push_back(static_cast<char>(0xF0U | (cp >> 18U))); o.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU))); o.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU))); o.push_back(static_cast<char>(0x80U | (cp & 0x3FU))); }
    }
    bool parse_str(std::string& out) {
        if (ws(), pos >= sv.size() || sv[pos] != '"') return false;
        for (++pos, out.clear(); pos < sv.size();) {
            const unsigned char c = static_cast<unsigned char>(sv[pos++]);
            if (c == '"') return true;
            if (c < 0x20U) return false;
            if (c != '\\') { out.push_back(static_cast<char>(c)); continue; }
            if (pos >= sv.size()) return false;
            const char e = sv[pos++];
            if (e == '"' || e == '\\' || e == '/') out.push_back(e);
            else if (e == 'b') out.push_back('\b'); else if (e == 'f') out.push_back('\f');
            else if (e == 'n') out.push_back('\n'); else if (e == 'r') out.push_back('\r'); else if (e == 't') out.push_back('\t');
            else if (e == 'u') {
                std::uint32_t cp = 0, lo = 0;
                if (!hex4(cp)) return false;
                if (cp >= 0xD800U && cp <= 0xDBFFU) {
                    if (pos + 2 > sv.size() || sv[pos] != '\\' || sv[pos + 1] != 'u') return false;
                    pos += 2;
                    if (!hex4(lo) || lo < 0xDC00U || lo > 0xDFFFU) return false;
                    cp = 0x10000U + (((cp - 0xD800U) << 10U) | (lo - 0xDC00U));
                } else if (cp >= 0xDC00U && cp <= 0xDFFFU) return false;
                push_utf8(out, cp);
            } else return false;
        }
        return false;
    }
    bool parse_num(JVal& out) {
        const std::size_t st = pos;
        if (pos < sv.size() && sv[pos] == '-') ++pos;
        if (pos >= sv.size()) return false;
        if (sv[pos] == '0') ++pos; else if (sv[pos] >= '1' && sv[pos] <= '9') while (pos < sv.size() && sv[pos] >= '0' && sv[pos] <= '9') ++pos; else return false;
        bool is_int = true;
        if (pos < sv.size() && sv[pos] == '.') { is_int = false; ++pos; if (pos >= sv.size() || sv[pos] < '0' || sv[pos] > '9') return false; while (pos < sv.size() && sv[pos] >= '0' && sv[pos] <= '9') ++pos; }
        if (pos < sv.size() && (sv[pos] == 'e' || sv[pos] == 'E')) { is_int = false; ++pos; if (pos < sv.size() && (sv[pos] == '+' || sv[pos] == '-')) ++pos; if (pos >= sv.size() || sv[pos] < '0' || sv[pos] > '9') return false; while (pos < sv.size() && sv[pos] >= '0' && sv[pos] <= '9') ++pos; }
        if (!is_int) { out.type = JVal::Null; return true; }
        const auto [ptr, ec] = std::from_chars(sv.data() + st, sv.data() + pos, out.i, 10);
        return ec == std::errc{} && ptr == sv.data() + pos && ((out.type = JVal::Int), true);
    }
    bool parse_val(JVal& out, int d) {
        if (ws(), pos >= sv.size() || d > 16) return false;
        const char ch = sv[pos];
        if (ch == '"') { out.type = JVal::String; return parse_str(out.s); }
        if (ch == '{' || ch == '[') {
            const bool is_obj = (ch == '{'); const char cl = is_obj ? '}' : ']';
            out.type = is_obj ? JVal::Object : JVal::Array; ++pos;
            if (ws(), pos < sv.size() && sv[pos] == cl) return (++pos, true);
            while (pos < sv.size()) {
                std::string k; JVal v;
                if (is_obj && (!parse_str(k) || (ws(), pos >= sv.size() || sv[pos++] != ':'))) return false;
                if (!parse_val(v, d + 1)) return false;
                if (is_obj) out.keys.push_back(std::move(k));
                out.arr.push_back(std::move(v));
                if (ws(), pos < sv.size() && sv[pos] == ',') { ++pos; continue; }
                return pos < sv.size() && sv[pos] == cl && (++pos, true);
            }
            return false;
        }
        if (sv.substr(pos).starts_with("true")) { pos += 4; out.type = JVal::Bool; out.b = true; return true; }
        if (sv.substr(pos).starts_with("false")) { pos += 5; out.type = JVal::Bool; out.b = false; return true; }
        if (sv.substr(pos).starts_with("null")) { pos += 4; out.type = JVal::Null; return true; }
        return parse_num(out);
    }
};

void esc(std::string& o, std::string_view s) {
    static constexpr char kHex[] = "0123456789abcdef";
    o.push_back('"');
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o.push_back('\\'); o.push_back(static_cast<char>(c)); }
        else if (c == '\b') o += "\\b"; else if (c == '\f') o += "\\f"; else if (c == '\n') o += "\\n";
        else if (c == '\r') o += "\\r"; else if (c == '\t') o += "\\t";
        else if (c < 0x20U) { o += "\\u00"; o.push_back(kHex[(c >> 4U) & 0x0FU]); o.push_back(kHex[c & 0x0FU]); }
        else o.push_back(static_cast<char>(c));
    }
    o.push_back('"');
}
void kv_s(std::string& o, std::string_view k, std::string_view v, bool comma = true) { if (comma) o.push_back(','); esc(o, k); o.push_back(':'); esc(o, v); }
void kv_b(std::string& o, std::string_view k, bool v) { o.push_back(','); esc(o, k); o += v ? ":true" : ":false"; }
void kv_u(std::string& o, std::string_view k, std::uint64_t v) { o.push_back(','); esc(o, k); o.push_back(':'); o += std::to_string(v); }
void append_host_key_fields(std::string& o, std::string_view fp, bool changed, bool trust) {
    if (!fp.empty()) kv_s(o, "host_key_sha256", fp);
    kv_b(o, "host_key_changed", changed);
    kv_b(o, "needs_trust_confirm", trust);
}
std::string err_json(std::string_view msg, std::string_view detail = {}, std::string_view fp = {}, bool changed = false, bool trust = false) {
    std::string o = "{\"ok\":false"; kv_s(o, "error", msg); if (!detail.empty()) kv_s(o, "detail", detail);
    append_host_key_fields(o, fp, changed, trust); return o + "}";
}
void append_containers(std::string& o, std::string_view k, const std::vector<ContainerInfo>& cs) {
    o.push_back(','); esc(o, k); o += ":[";
    for (std::size_t i = 0; i < cs.size(); ++i) {
        if (i) o.push_back(',');
        o.push_back('{'); kv_s(o, "name", cs[i].name, false); kv_s(o, "image", cs[i].image); kv_s(o, "state", cs[i].state); kv_s(o, "status", cs[i].status); kv_s(o, "ports", cs[i].ports); o.push_back('}');
    }
    o.push_back(']');
}
void append_peer(std::string& o, const PeerEntry& p) {
    o.push_back('{'); kv_s(o, "public_key", p.public_key, false); kv_s(o, "name", p.name); kv_s(o, "creation_date", p.creation_date);
    kv_s(o, "allowed_ips", p.allowed_ips); kv_s(o, "endpoint", p.endpoint); kv_u(o, "rx_bytes", p.rx_bytes);
    kv_u(o, "tx_bytes", p.tx_bytes); kv_u(o, "last_handshake_epoch", p.last_handshake_epoch); o.push_back('}');
}

bool opt_str(const JVal& o, std::string_view k, std::string& d) { const JVal* v = o.get(k); return !v || v->type == JVal::Null || (v->type == JVal::String && ((d = v->s), true)); }
bool opt_bool(const JVal& o, std::string_view k, bool& d) { const JVal* v = o.get(k); return !v || v->type == JVal::Null || (v->type == JVal::Bool && ((d = v->b), true)); }
bool opt_int(const JVal& o, std::string_view k, std::int64_t lo, std::int64_t hi, std::int64_t& d) {
    const JVal* v = o.get(k); return !v || v->type == JVal::Null || (v->type == JVal::Int && v->i >= lo && v->i <= hi && ((d = v->i), true));
}
bool parse_ssh(const JVal& root, ports::SshSpec& sp, std::string& err) {
    const JVal* sv = root.get("ssh");
    if (!sv || sv->type != JVal::Object) { err = "Missing ssh object"; return false; }
    std::int64_t port = 22, tmo = 15000;
    if (!opt_str(*sv, "host", sp.host) || !opt_str(*sv, "user", sp.user) || !opt_str(*sv, "password", sp.password) ||
        !opt_str(*sv, "private_key", sp.private_key) || !opt_str(*sv, "passphrase", sp.passphrase) ||
        !opt_str(*sv, "pinned_host_key", sp.pinned_host_key) || !opt_int(*sv, "port", 0, 65535, port) ||
        !opt_int(*sv, "timeout_ms", 0, 600000, tmo)) { err = "Invalid ssh field"; return false; }
    sp.port = static_cast<std::uint16_t>(port ? port : 22); sp.timeout_ms = static_cast<std::int32_t>(tmo ? tmo : 15000);
    if (sp.host.empty() || sp.user.empty()) { err = "Missing ssh host or user"; return false; }
    return true;
}
bool parse_deploy(const JVal& root, DeployConfig& cfg, std::string& err) {
    const JVal* dv = root.get("deploy");
    if (dv && dv->type != JVal::Object) { err = "Invalid deploy object"; return false; }
    const JVal& src = dv ? *dv : root;
    std::string ver, preset; std::int64_t lp = cfg.listen_port, mtu = cfg.mtu;
    if (!opt_str(src, "container_name", cfg.container_name) || !opt_str(src, "subnet_cidr", cfg.subnet_cidr) ||
        !opt_str(src, "server_tunnel_ip", cfg.server_tunnel_ip) || !opt_str(src, "dns1", cfg.dns1) ||
        !opt_str(src, "dns2", cfg.dns2) || !opt_str(src, "awg_base_image", cfg.awg_base_image) ||
        !opt_str(src, "dns_base_image", cfg.dns_base_image) || !opt_str(src, "awg_version", ver) ||
        !opt_str(src, "cps_preset", preset) || !opt_int(src, "listen_port", 1, 65535, lp) ||
        !opt_int(src, "mtu", 576, 9000, mtu) || !opt_bool(src, "enable_bbr", cfg.enable_bbr) ||
        !opt_bool(src, "enable_firewall", cfg.enable_firewall) || !opt_bool(src, "prefer_kernel_module", cfg.prefer_kernel_module)) {
        err = "Invalid deploy field"; return false;
    }
    cfg.listen_port = static_cast<std::uint16_t>(lp); cfg.mtu = static_cast<int>(mtu);
    if (!ver.empty()) {
        if (ver == "1.5" || ver == "awg15" || ver == "Awg15") cfg.awg_version = AwgVersion::Awg15;
        else if (ver == "2.0" || ver == "awg20" || ver == "Awg20") cfg.awg_version = AwgVersion::Awg20;
        else if (ver == "3.1" || ver == "awg31" || ver == "Awg31") cfg.awg_version = AwgVersion::Awg31;
        else { err = "Unsupported awg_version"; return false; }
    }
    if (!preset.empty()) {
        if (preset == "none" || preset == "None") cfg.cps_preset = CpsPreset::None;
        else if (preset == "quic" || preset == "quic_initial" || preset == "QuicInitial") cfg.cps_preset = CpsPreset::QuicInitial;
        else if (preset == "dns" || preset == "dns_query" || preset == "DnsQuery") cfg.cps_preset = CpsPreset::DnsQuery;
        else if (preset == "stun" || preset == "stun_binding" || preset == "StunBinding") cfg.cps_preset = CpsPreset::StunBinding;
        else if (preset == "custom" || preset == "Custom") cfg.cps_preset = CpsPreset::Custom;
        else { err = "Unsupported cps_preset"; return false; }
    }
    cfg.cps = make_cps_preset(cfg.awg_version, cfg.cps_preset);
    return true;
}
}  // namespace

std::string execute_selfhosted_json(ports::ISshTransport& ssh, std::string_view req_json) {
    JVal root; JsonParser p{req_json, 0}; ports::SshSpec sp;
    struct Guard { JVal& r; ports::SshSpec& s; ~Guard() { wipe_jval(r); gateway::secure_clear(s.password); gateway::secure_clear(s.private_key); gateway::secure_clear(s.passphrase); } } guard{root, sp};
    if (!p.parse_val(root, 0) || (p.ws(), p.pos != req_json.size()) || root.type != JVal::Object) return err_json("Invalid JSON request");
    std::string op, ct = "amnezia-awg2", err;
    if (!opt_str(root, "op", op) || op.empty()) return err_json("Missing op");
    if (!parse_ssh(root, sp, err) || !opt_str(root, "container_name", ct)) return err_json(err.empty() ? "Invalid container_name" : err);

    if (op == "preflight") {
        std::int64_t up = 51820;
        if (!opt_int(root, "udp_port", 1, 65535, up)) return err_json("Invalid udp_port");
        const auto r = ServerDeployer(ssh).preflight_probe(sp, static_cast<std::uint16_t>(up));
        if (!r.ok) return err_json(r.error, {}, r.host_key_sha256, r.host_key_changed, r.needs_trust_confirm);
        std::string o = "{\"ok\":true";
        append_host_key_fields(o, r.host_key_sha256, r.host_key_changed, r.needs_trust_confirm);
        kv_b(o, "is_root", r.is_root); kv_b(o, "has_sudo", r.has_sudo); kv_s(o, "os_id", r.os_id);
        kv_s(o, "os_version", r.os_version); kv_s(o, "os_pretty_name", r.os_pretty_name); kv_s(o, "kernel_release", r.kernel_release);
        kv_b(o, "has_lib_modules", r.has_lib_modules); kv_b(o, "has_kernel_amneziawg", r.has_kernel_amneziawg);
        kv_b(o, "has_docker", r.has_docker); kv_b(o, "docker_running", r.docker_running); kv_b(o, "udp_port_free", r.udp_port_free);
        kv_u(o, "ram_total_mib", r.ram_total_mib); kv_u(o, "ram_available_mib", r.ram_available_mib); kv_u(o, "disk_free_mib", r.disk_free_mib);
        kv_b(o, "has_opt_amnezia", r.has_opt_amnezia); append_containers(o, "existing_containers", r.existing_containers); return o + "}";
    }
    if (op == "adopt") {
        auto r = ServerDeployer(ssh).adopt_existing(sp);
        if (!r.ok) return err_json(r.error, {}, r.host_key_sha256, r.host_key_changed, r.needs_trust_confirm);
        auto auto_peer = PeerRegistry(ssh).create_one_time_peer(sp, "Phone", sp.host, r.primary_container.empty() ? ct : r.primary_container);
        std::string o = "{\"ok\":true";
        append_host_key_fields(o, r.host_key_sha256, r.host_key_changed, r.needs_trust_confirm);
        kv_s(o, "os_pretty_name", r.os_pretty_name); kv_s(o, "primary_container", r.primary_container);
        kv_s(o, "awg_conf_path", r.awg_conf_path); kv_s(o, "clients_table_path", r.clients_table_path);
        kv_s(o, "clients_table_raw", r.clients_table_raw);
        if (auto_peer.ok && !auto_peer.vpn_uri.empty()) kv_s(o, "client_vpn_uri", auto_peer.vpn_uri);
        gateway::secure_clear(auto_peer.conf_text); gateway::secure_clear(auto_peer.vpn_uri);
        if (auto_peer.peer) gateway::secure_clear(auto_peer.peer->preshared_key);
        kv_u(o, "listen_port", r.listen_port); kv_s(o, "server_address", r.server_address); kv_s(o, "server_public_key", r.server_public_key);
        kv_b(o, "dns_container_running", r.dns_container_running); append_containers(o, "containers", r.containers); o += ",\"peers\":[";
        for (std::size_t i = 0; i < r.peers.size(); ++i) {
            if (i) o.push_back(',');
            o.push_back('{'); kv_s(o, "public_key", r.peers[i].public_key, false); kv_s(o, "name", r.peers[i].name); kv_s(o, "creation_date", r.peers[i].creation_date); o.push_back('}');
        }
        gateway::secure_clear(r.awg_conf_raw); return o + "]}";
    }
    if (op == "deploy") {
        DeployConfig cfg; if (!parse_deploy(root, cfg, err)) return err_json(err);
        const std::string eff_ct = (cfg.awg_version == AwgVersion::Awg15 && cfg.container_name == "amnezia-awg2") ? "amnezia-awg" : cfg.container_name;
        const auto r = ServerDeployer(ssh).deploy_fresh(sp, cfg);
        if (!r.ok) return err_json(r.message, r.detail, r.host_key_sha256, r.host_key_changed, r.needs_trust_confirm);
        auto auto_peer = PeerRegistry(ssh).create_one_time_peer(sp, "Phone", sp.host, eff_ct, cfg.dns1, cfg.dns2);
        std::string o = "{\"ok\":true"; append_host_key_fields(o, r.host_key_sha256, r.host_key_changed, r.needs_trust_confirm);
        kv_s(o, "message", r.message); kv_s(o, "detail", r.detail); kv_s(o, "server_public_key", r.server_public_key);
        if (auto_peer.ok && !auto_peer.vpn_uri.empty()) kv_s(o, "client_vpn_uri", auto_peer.vpn_uri);
        gateway::secure_clear(auto_peer.conf_text); gateway::secure_clear(auto_peer.vpn_uri);
        if (auto_peer.peer) gateway::secure_clear(auto_peer.peer->preshared_key);
        return o + "}";
    }
    if (op == "list_peers") {
        auto r = PeerRegistry(ssh).list_peers(sp, ct);
        if (!r.ok) return err_json(r.error, {}, r.host_key_sha256, r.host_key_changed, r.needs_trust_confirm);
        std::string o = "{\"ok\":true"; append_host_key_fields(o, r.host_key_sha256, r.host_key_changed, r.needs_trust_confirm); o += ",\"peers\":[";
        for (std::size_t i = 0; i < r.peers.size(); ++i) { if (i) o.push_back(','); append_peer(o, r.peers[i]); gateway::secure_clear(r.peers[i].preshared_key); }
        return o + "]}";
    }
    if (op == "create_peer") {
        std::string name, ep = sp.host, d1 = "1.1.1.1", d2 = "9.9.9.9"; bool psk = true;
        if (!opt_str(root, "peer_name", name) || name.empty() || !opt_str(root, "endpoint_host", ep) ||
            !opt_str(root, "dns1", d1) || !opt_str(root, "dns2", d2) || !opt_bool(root, "with_preshared_key", psk)) return err_json("Invalid create_peer field");
        if (ep.empty()) ep = sp.host;
        auto r = PeerRegistry(ssh).create_one_time_peer(sp, name, ep, ct, d1, d2, psk);
        if (!r.ok || !r.peer) return err_json(r.error.empty() ? "create_peer failed" : r.error, r.detail, r.host_key_sha256, r.host_key_changed, r.needs_trust_confirm);
        std::string o = "{\"ok\":true"; append_host_key_fields(o, r.host_key_sha256, r.host_key_changed, r.needs_trust_confirm);
        kv_s(o, "detail", r.detail); o += ",\"peer\":"; append_peer(o, *r.peer);
        kv_s(o, "conf_text", r.conf_text); kv_s(o, "vpn_uri", r.vpn_uri);
        gateway::secure_clear(r.conf_text); gateway::secure_clear(r.vpn_uri); gateway::secure_clear(r.peer->preshared_key);
        return o + "}";
    }
    if (op == "rename_peer") {
        std::string pk, nn;
        if (!opt_str(root, "public_key", pk) || pk.empty() || !opt_str(root, "new_name", nn) || nn.empty()) return err_json("Missing public_key or new_name");
        const auto r = PeerRegistry(ssh).rename_peer(sp, pk, nn, ct);
        if (!r.ok) return err_json(r.error, r.detail, r.host_key_sha256, r.host_key_changed, r.needs_trust_confirm);
        std::string o = "{\"ok\":true"; append_host_key_fields(o, r.host_key_sha256, r.host_key_changed, r.needs_trust_confirm);
        if (!r.detail.empty()) kv_s(o, "detail", r.detail);
        return o + "}";
    }
    if (op == "revoke_peer") {
        std::string pk;
        if (!opt_str(root, "public_key", pk) || pk.empty()) return err_json("Missing public_key");
        const auto r = PeerRegistry(ssh).revoke_peer(sp, pk, ct);
        if (!r.ok) return err_json(r.error, r.detail, r.host_key_sha256, r.host_key_changed, r.needs_trust_confirm);
        std::string o = "{\"ok\":true"; append_host_key_fields(o, r.host_key_sha256, r.host_key_changed, r.needs_trust_confirm);
        if (!r.detail.empty()) kv_s(o, "detail", r.detail);
        return o + "}";
    }
    return err_json("Unsupported op");
}

}  // namespace awgcore::service
