#include "service/selfhosted.hpp"
#include "awg/codec.hpp"
#include "awg/profile.hpp"
#include "gateway/x25519.hpp"

#include <arpa/inet.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <ctime>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace awgcore::service {
namespace {

std::string trim_copy(std::string_view sv) { while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1); while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1); return std::string(sv); }
std::string strip_comment(std::string_view ln) { auto t = trim_copy(ln); if (t.empty() || t.front() == '#' || t.front() == ';') return {}; const auto h = t.find('#'); return h == std::string::npos ? t : trim_copy(std::string_view(t).substr(0, h)); }
bool ieq(std::string_view a, std::string_view b) noexcept { if (a.size() != b.size()) return false; for (std::size_t i = 0; i < a.size(); ++i) if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) return false; return true; }
std::vector<std::string> split_lines(const std::string& text) { std::vector<std::string> out; std::istringstream iss(text); for (std::string ln; std::getline(iss, ln);) { if (!ln.empty() && ln.back() == '\r') ln.pop_back(); out.push_back(std::move(ln)); } return out; }
std::string shell_quote(std::string_view s) { std::string out = "'"; for (char c : s) { if (c == '\'') out += "'\\''"; else out.push_back(c); } out.push_back('\''); return out; }
bool ok_res(const ports::SshResult& r) noexcept { return r.ok && r.exit_code == 0 && r.error.empty(); }
std::string err_of(const ports::SshResult& r, const char* fb) { return !r.error.empty() ? r.error : (!r.stderr_text.empty() ? r.stderr_text : fb); }
std::string b64_enc(std::string_view in) {
    static constexpr char kTab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out; out.reserve(((in.size() + 2U) / 3U) * 4U);
    for (std::size_t i = 0; i < in.size(); i += 3U) {
        const std::uint32_t a = static_cast<unsigned char>(in[i]);
        const std::uint32_t b = (i + 1U < in.size()) ? static_cast<unsigned char>(in[i + 1U]) : 0U;
        const std::uint32_t c = (i + 2U < in.size()) ? static_cast<unsigned char>(in[i + 2U]) : 0U;
        const std::uint32_t v = (a << 16U) | (b << 8U) | c;
        out.push_back(kTab[(v >> 18U) & 63U]); out.push_back(kTab[(v >> 12U) & 63U]);
        out.push_back((i + 1U < in.size()) ? kTab[(v >> 6U) & 63U] : '=');
        out.push_back((i + 2U < in.size()) ? kTab[v & 63U] : '=');
    }
    return out;
}
ports::SshResult exec_priv(ports::ISshTransport& ssh, const ports::SshSpec& spec, std::string_view cmd, std::string_view stdin_data = {}) {
    if (trim_copy(spec.user) == "root") return ssh.exec(spec, cmd, stdin_data);
    if (!spec.password.empty() && stdin_data.empty()) {
        return ssh.exec(spec, "if [ \"$(id -u)\" -eq 0 ]; then sh -c " + shell_quote(cmd) + "; elif sudo -n true 2>/dev/null; then sudo -n sh -c " + shell_quote(cmd) + "; else sudo -S -p '' sh -c " + shell_quote(cmd) + "; fi", spec.password + "\n");
    }
    if (!spec.password.empty()) {
        const std::string wrapped = "printf '%s' " + shell_quote(b64_enc(stdin_data)) + " | base64 -d | sh -c " + shell_quote(cmd);
        return ssh.exec(spec, "if [ \"$(id -u)\" -eq 0 ]; then " + wrapped + "; elif sudo -n true 2>/dev/null; then sudo -n sh -c " + shell_quote(wrapped) + "; else sudo -S -p '' sh -c " + shell_quote(wrapped) + "; fi", spec.password + "\n");
    }
    return ssh.exec(spec, "if [ \"$(id -u)\" -eq 0 ]; then sh -c " + shell_quote(cmd) + "; else sudo -n sh -c " + shell_quote(cmd) + "; fi", stdin_data);
}
void apply_commented_cps_i(std::string_view conf, awg::AwgInterface& iface) {
    for (const auto& raw : split_lines(std::string(conf))) {
        auto t = trim_copy(raw);
        if (t.empty() || t.front() != '#') continue;
        t = trim_copy(std::string_view(t).substr(1));
        const auto eq = t.find('='); if (eq == std::string::npos) continue;
        const auto k = trim_copy(std::string_view(t).substr(0, eq)), v = trim_copy(std::string_view(t).substr(eq + 1));
        if (v.empty()) continue;
        if (ieq(k, "I1") && (!iface.i1 || iface.i1->empty())) iface.i1 = v;
        else if (ieq(k, "I2") && (!iface.i2 || iface.i2->empty())) iface.i2 = v;
        else if (ieq(k, "I3") && (!iface.i3 || iface.i3->empty())) iface.i3 = v;
        else if (ieq(k, "I4") && (!iface.i4 || iface.i4->empty())) iface.i4 = v;
        else if (ieq(k, "I5") && (!iface.i5 || iface.i5->empty())) iface.i5 = v;
    }
}
bool is_valid_ct(std::string_view n) noexcept { if (n.empty() || n.size() > 64 || !n.starts_with("amnezia-")) return false; for (unsigned char ch : n) if (!(std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.')) return false; return true; }
bool parse_v4_cidr(std::string_view tok, std::uint32_t& ip, int& pfx) {
    const auto t = trim_copy(tok); if (t.empty() || t.find(':') != std::string::npos) return false;
    const auto sl = t.find('/'); const std::string ip_s = (sl == std::string::npos) ? t : trim_copy(std::string_view(t).substr(0, sl));
    pfx = 32;
    if (sl != std::string::npos) {
        const auto ps = trim_copy(std::string_view(t).substr(sl + 1));
        const auto [ptr, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), pfx, 10);
        if (ec != std::errc{} || ptr != ps.data() + ps.size() || pfx < 0 || pfx > 32) return false;
    }
    in_addr a4{}; if (::inet_pton(AF_INET, ip_s.c_str(), &a4) != 1) return false;
    ip = ntohl(a4.s_addr); return true;
}
std::string utc_iso_now() {
    std::time_t now = std::time(nullptr); std::tm tm{}; ::gmtime_r(&now, &tm);
    char buf[32]{}; std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm); return buf;
}
struct ClientRow { std::string id, name, date; };
std::vector<ClientRow> parse_clients(std::string_view js) {
    std::vector<ClientRow> rows; std::size_t i = 0;
    auto ws = [&]() { while (i < js.size() && std::isspace(static_cast<unsigned char>(js[i]))) ++i; };
    auto str = [&](std::string& out) -> bool {
        if (ws(), i >= js.size() || js[i] != '"') return false;
        for (++i, out.clear(); i < js.size() && js[i] != '"'; ++i)
            out.push_back((js[i] == '\\' && i + 1 < js.size()) ? (js[++i] == 'n' ? '\n' : (js[i] == 'r' ? '\r' : (js[i] == 't' ? '\t' : js[i]))) : js[i]);
        return i < js.size() && (++i, true);
    };
    auto skip = [&](auto& self, int d) -> bool {
        if (ws(), i >= js.size() || d > 16) return false;
        if (js[i] == '"') { std::string t; return str(t); }
        if (js[i] == '{' || js[i] == '[') {
            const char cl = (js[i++] == '{') ? '}' : ']'; if (ws(), i < js.size() && js[i] == cl) return (++i, true);
            while (i < js.size()) {
                if (cl == '}') { std::string k; if (!str(k) || (ws(), i >= js.size() || js[i++] != ':')) return false; }
                if (!self(self, d + 1)) return false; if (ws(), i < js.size() && js[i] == ',') { ++i; continue; }
                return i < js.size() && js[i] == cl && (++i, true);
            }
            return false;
        }
        while (i < js.size() && js[i] != ',' && js[i] != '}' && js[i] != ']') ++i; return true;
    };
    if (ws(), i >= js.size() || js[i++] != '[') return rows;
    while (ws(), i < js.size() && js[i] != ']') {
        if (js[i] == ',') { ++i; continue; } if (js[i++] != '{') break;
        ClientRow r;
        while (ws(), i < js.size() && js[i] != '}') {
            if (js[i] == ',') { ++i; continue; }
            std::string k; if (!str(k) || (ws(), i >= js.size() || js[i++] != ':')) return rows;
            if (k == "clientId") { if (!str(r.id)) return rows; }
            else if (k == "userData" && (ws(), i < js.size() && js[i++] == '{')) {
                while (ws(), i < js.size() && js[i] != '}') {
                    if (js[i] == ',') { ++i; continue; }
                    std::string uk; if (!str(uk) || (ws(), i >= js.size() || js[i++] != ':')) return rows;
                    if (uk == "clientName") { if (!str(r.name)) return rows; } else if (uk == "creationDate") { if (!str(r.date)) return rows; } else if (!skip(skip, 0)) return rows;
                }
                if (i < js.size()) ++i;
            } else if (!skip(skip, 0)) return rows;
        }
        if (i < js.size()) ++i; if (!r.id.empty()) rows.push_back(std::move(r));
    }
    return rows;
}
std::string update_clients_json(std::string_view cur_js, std::string_view pub, std::string_view name, std::string_view date, bool remove) {
    auto esc = [](std::string_view s) {
        std::string o; for (unsigned char c : s) { if (c == '"' || c == '\\') { o.push_back('\\'); o.push_back(static_cast<char>(c)); } else if (c == '\n') o += "\\n"; else if (c == '\r') o += "\\r"; else if (c == '\t') o += "\\t"; else if (c >= 0x20) o.push_back(static_cast<char>(c)); } return o;
    };
    auto rows = parse_clients(cur_js); bool found = false; std::vector<ClientRow> next;
    for (auto& r : rows) { if (r.id == pub) { if (remove) continue; r.name = std::string(name); if (!date.empty() && r.date.empty()) r.date = std::string(date); found = true; } next.push_back(std::move(r)); }
    if (!remove && !found) next.push_back({std::string(pub), std::string(name), date.empty() ? utc_iso_now() : std::string(date)});
    std::ostringstream o; o << "[\n";
    for (std::size_t idx = 0; idx < next.size(); ++idx)
        o << "  {\"clientId\":\"" << esc(next[idx].id) << "\",\"userData\":{\"clientName\":\"" << esc(next[idx].name) << "\",\"creationDate\":\"" << esc(next[idx].date) << "\"}}" << (idx + 1 < next.size() ? "," : "") << "\n";
    o << "]\n"; return o.str();
}
std::string remove_peer_block(const std::string& conf_raw, std::string_view pub) {
    auto lines = split_lines(conf_raw); std::ostringstream out;
    for (std::size_t i = 0; i < lines.size();) {
        const auto h = strip_comment(lines[i]);
        if (h.size() >= 2 && h.front() == '[' && h.back() == ']' && ieq(trim_copy(std::string_view(h).substr(1, h.size() - 2)), "Peer")) {
            std::vector<std::string> blk{lines[i++]}; bool match = false;
            while (i < lines.size()) {
                const auto c = strip_comment(lines[i]); if (c.size() >= 2 && c.front() == '[' && c.back() == ']') break;
                if (const auto eq = c.find('='); eq != std::string::npos && ieq(trim_copy(std::string_view(c).substr(0, eq)), "PublicKey") && trim_copy(std::string_view(c).substr(eq + 1)) == pub) match = true;
                blk.push_back(lines[i++]);
            }
            if (!match) for (const auto& bl : blk) out << bl << "\n";
        } else out << lines[i++] << "\n";
    }
    return out.str();
}
std::string resolver_sh(std::string_view ct) {
    return "CT=" + shell_quote(ct) + "; case \"$CT\" in amnezia-wireguard) CD=/opt/amnezia/wireguard; HD=/opt/amnezia/wireguard; CS='wg0.conf';; amnezia-awg) CD=/opt/amnezia/awg; HD=/opt/amnezia/awg; CS='wg0.conf awg0.conf';; *) CD=/opt/amnezia/awg; HD='/opt/amnezia/awg2 /opt/amnezia/awg'; CS='awg0.conf wg0.conf';; esac; "
           "M=''; D=''; CF=''; if command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx \"$CT\"; then for _c in $CS; do docker exec \"$CT\" test -f \"$CD/$_c\" 2>/dev/null && M=docker && D=\"$CD\" && CF=\"$_c\" && break; done; fi; "
           "if [ -z \"$M\" ]; then for _h in $HD; do for _c in $CS; do [ -f \"$_h/$_c\" ] && M=host && D=\"$_h\" && CF=\"$_c\" && break 2; done; done; fi; [ -z \"$M\" ] && M=docker && D=\"$CD\" && CF=\"${CS%% *}\"; IFACE=\"${CF%.conf}\"; ";
}
struct Snap { bool ok{false}, dns_up{false}; std::string err, mode{"docker"}, dir{"/opt/amnezia/awg"}, cf{"awg0.conf"}, iface{"awg0"}, conf, clients, srv_pub, srv_psk, host_key_sha256; bool host_key_changed{false}, needs_trust_confirm{false}; };
Snap read_snap(ports::ISshTransport& ssh, const ports::SshSpec& spec, std::string_view ct) {
    Snap s;
    std::string cmd = resolver_sh(ct) + "DU=0; [ \"$M\" = docker ] && command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx amnezia-dns && DU=1; printf '__ST__:%s:%s:%s:%s\\n' \"$M\" \"$D\" \"$CF\" \"$DU\"; echo '__CONF__'; [ \"$M\" = host ] && cat \"$D/$CF\" || docker exec \"$CT\" cat \"$D/$CF\"; echo '__CLIENTS__'; ([ \"$M\" = host ] && cat \"$D/clientsTable\" || docker exec \"$CT\" cat \"$D/clientsTable\") 2>/dev/null || printf '[]\\n'; echo '__PUB__'; ([ \"$M\" = host ] && (cat \"$D/wireguard_server_public_key.key\" || cat \"$D/server.pub\") || docker exec \"$CT\" sh -c \"cat '$D/wireguard_server_public_key.key' || cat '$D/server.pub'\") 2>/dev/null || true; echo '__PSK__'; ([ \"$M\" = host ] && cat \"$D/wireguard_psk.key\" || docker exec \"$CT\" cat \"$D/wireguard_psk.key\") 2>/dev/null || true";
    const auto r = exec_priv(ssh, spec, cmd);
    s.host_key_sha256 = r.host_key_sha256; s.host_key_changed = r.host_key_changed; s.needs_trust_confirm = r.needs_trust_confirm;
    if (!ok_res(r)) { s.err = err_of(r, "Failed to read server VPN config"); return s; }
    std::string sec;
    for (const auto& ln : split_lines(r.stdout_text)) {
        if (ln.starts_with("__ST__:")) {
            std::vector<std::string> p; for (std::size_t pos = 7; pos <= ln.size();) { const auto c = ln.find(':', pos); p.push_back(c == std::string::npos ? ln.substr(pos) : ln.substr(pos, c - pos)); if (c == std::string::npos) break; pos = c + 1; }
            if (p.size() >= 3 && (p[0] == "host" || p[0] == "docker") && p[1].starts_with('/')) { s.mode = p[0]; s.dir = p[1]; s.cf = p[2]; s.iface = (p[2] == "wg0.conf") ? "wg0" : "awg0"; }
            if (p.size() >= 4) s.dns_up = (s.mode == "docker" && p[3] == "1");
        } else if (ln == "__CONF__" || ln == "__CLIENTS__" || ln == "__PUB__" || ln == "__PSK__") sec = ln;
        else if (sec == "__CONF__") s.conf += ln + "\n"; else if (sec == "__CLIENTS__") s.clients += ln + "\n"; else if (sec == "__PUB__" && s.srv_pub.empty()) s.srv_pub = trim_copy(ln); else if (sec == "__PSK__" && s.srv_psk.empty()) s.srv_psk = trim_copy(ln);
    }
    if (s.srv_pub.empty()) if (auto p = awg::parse_conf(s.conf, {.kernel_mode = false, .reject_packet_loss_combo = false, .allow_server_hooks = true}); p.ok) {
        s.srv_pub = gateway::x25519_public_from_private_b64(p.value.interface.private_key); gateway::secure_clear(p.value.interface.private_key);
    }
    s.ok = !trim_copy(s.conf).empty(); if (!s.ok) s.err = "Empty server VPN config"; return s;
}
ports::SshResult commit_tx(ports::ISshTransport& ssh, const ports::SshSpec& spec, std::string_view ct, const Snap& s, const std::string& next_conf, const std::string& next_clients, bool sync) {
    auto write_f = [&](const std::string& path, const std::string& body) {
        std::string sh = "set -e; umask 077; _d=" + shell_quote(path) + "; mkdir -p \"$(dirname \"$_d\")\"; _t=$(dirname \"$_d\")/.awg-tmp.$$; trap 'rm -f \"$_t\"' EXIT; cat > \"$_t\"; chmod 600 \"$_t\"; mv -f \"$_t\" \"$_d\"; trap - EXIT";
        return s.mode == "docker" ? exec_priv(ssh, spec, "docker exec -i " + shell_quote(ct) + " sh -c " + shell_quote(sh), body) : exec_priv(ssh, spec, sh, body);
    };
    const std::string cp = s.dir + "/" + s.cf, tp = s.dir + "/clientsTable";
    if (!next_conf.empty()) if (const auto w1 = write_f(cp, next_conf); !ok_res(w1)) return w1;
    if (const auto w2 = write_f(tp, next_clients); !ok_res(w2)) { if (!next_conf.empty()) write_f(cp, s.conf); return w2; }
    if (!sync) return {true, 0, {}, {}, {}, false, {}};
    std::string sync_sh = "set -e; umask 077; _c=" + shell_quote(cp) + "; _t=$(dirname \"$_c\")/.sync.$$; trap 'rm -f \"$_t\"' EXIT; if command -v awg-quick >/dev/null 2>&1 && command -v awg >/dev/null 2>&1; then awg-quick strip \"$_c\" > \"$_t\" && awg syncconf " + shell_quote(s.iface) + " \"$_t\"; elif command -v wg-quick >/dev/null 2>&1 && command -v wg >/dev/null 2>&1; then wg-quick strip \"$_c\" > \"$_t\" && wg syncconf " + shell_quote(s.iface) + " \"$_t\"; else (awg syncconf " + shell_quote(s.iface) + " \"$_c\" || wg syncconf " + shell_quote(s.iface) + " \"$_c\"); fi";
    const auto sr = exec_priv(ssh, spec, s.mode == "docker" ? ("docker exec " + shell_quote(ct) + " sh -c " + shell_quote(sync_sh)) : sync_sh);
    if (!ok_res(sr)) { if (!next_conf.empty()) write_f(cp, s.conf); write_f(tp, s.clients.empty() ? "[]\n" : s.clients); }
    return sr;
}
}  // namespace

PeerRegistry::PeerRegistry(ports::ISshTransport& ssh) noexcept : ssh_(ssh) {}

std::string PeerRegistry::allocate_next_ipv4_cidr(std::string_view awg_conf_raw) {
    std::uint32_t srv_ip = (10U << 24) | (8U << 16) | (1U << 8) | 1U; int srv_pfx = 24, sec = 0;
    std::vector<std::pair<std::uint32_t, int>> peer_cidrs; std::istringstream iss{std::string(awg_conf_raw)};
    for (std::string raw; std::getline(iss, raw);) {
        const std::string line = strip_comment(raw); if (line.empty()) continue;
        if (line.size() >= 2 && line.front() == '[' && line.back() == ']') { const auto n = trim_copy(std::string_view(line).substr(1, line.size() - 2)); sec = ieq(n, "Interface") ? 1 : (ieq(n, "Peer") ? 2 : 0); continue; }
        const auto eq = line.find('='); if (eq == std::string::npos) continue;
        const auto k = trim_copy(std::string_view(line).substr(0, eq)), v = trim_copy(std::string_view(line).substr(eq + 1));
        if (sec == 1 && ieq(k, "Address")) {
            for (std::istringstream vs(v); std::getline(vs, raw, ',');) { std::uint32_t ip = 0; int pfx = 24; if (raw.find('/') == std::string::npos ? parse_v4_cidr(trim_copy(raw) + "/24", ip, pfx) : (parse_v4_cidr(raw, ip, pfx) && pfx >= 8 && pfx <= 30)) { srv_ip = ip; srv_pfx = pfx; break; } }
        } else if (sec == 2 && ieq(k, "AllowedIPs")) {
            for (std::istringstream vs(v); std::getline(vs, raw, ',');) { std::uint32_t ip = 0; int pfx = 32; if (parse_v4_cidr(raw, ip, pfx)) peer_cidrs.emplace_back(ip, pfx); }
        }
    }
    const std::uint32_t mask = (~std::uint32_t{0}) << (32 - srv_pfx), base = srv_ip & mask, bcast = base | (~mask);
    std::set<std::uint32_t> used{base, bcast, srv_ip};
    for (const auto& [ip, pfx] : peer_cidrs) {
        if (pfx == 32) { if (ip > base && ip < bcast) used.insert(ip); }
        else if (pfx >= srv_pfx) {
            const std::uint32_t pm = pfx ? ((~std::uint32_t{0}) << (32 - pfx)) : 0U, ps = std::max(base + 1U, ip & pm), pe = std::min(bcast - 1U, (ip & pm) | (~pm));
            if (pe >= ps && (pe - ps) <= 65536U) for (std::uint32_t h = ps; h <= pe; ++h) used.insert(h);
        }
    }
    for (std::uint32_t c = base + 1U; c < bcast; ++c) if (!used.contains(c)) { in_addr a{}; a.s_addr = htonl(c); char buf[INET_ADDRSTRLEN]{}; return ::inet_ntop(AF_INET, &a, buf, sizeof(buf)) ? std::string(buf) + "/32" : std::string{}; }
    return {};
}

PeerListResult PeerRegistry::list_peers(const ports::SshSpec& spec, std::string_view container_name) {
    if (!is_valid_ct(container_name)) return {false, "Invalid container name", {}};
    std::string cmd = resolver_sh(container_name) + "echo '__CONF__'; [ \"$M\" = host ] && cat \"$D/$CF\" || docker exec \"$CT\" cat \"$D/$CF\"; echo '__CLIENTS__'; ([ \"$M\" = host ] && cat \"$D/clientsTable\" || docker exec \"$CT\" cat \"$D/clientsTable\") 2>/dev/null || true; echo '__SHOW__'; ([ \"$M\" = host ] && (awg show \"$IFACE\" dump || wg show \"$IFACE\" dump) || docker exec \"$CT\" sh -c \"awg show '$IFACE' dump || wg show '$IFACE' dump\") 2>/dev/null || true";
    const auto res = exec_priv(ssh_, spec, cmd);
    if (!ok_res(res)) return {false, err_of(res, "Container missing or stopped"), {}, res.host_key_sha256, res.host_key_changed, res.needs_trust_confirm};
    std::string sec, conf_raw, clients_raw, show_raw;
    for (const auto& ln : split_lines(res.stdout_text)) {
        if (ln == "__CONF__" || ln == "__CLIENTS__" || ln == "__SHOW__") { sec = ln; continue; }
        if (sec == "__CONF__") conf_raw += ln + "\n"; else if (sec == "__CLIENTS__") clients_raw += ln + "\n"; else if (sec == "__SHOW__") show_raw += ln + "\n";
    }
    std::map<std::string, PeerEntry> by_key;
    for (const auto& r : parse_clients(clients_raw)) by_key[r.id] = PeerEntry{r.id, r.name, r.date, {}, {}, 0, 0, 0, {}};
    PeerEntry cur; bool in_peer = false;
    auto flush = [&]() { if (!cur.public_key.empty()) { auto& d = by_key[cur.public_key]; d.public_key = cur.public_key; if (d.allowed_ips.empty()) d.allowed_ips = cur.allowed_ips; if (d.preshared_key.empty()) d.preshared_key = cur.preshared_key; } cur = {}; };
    for (const auto& raw : split_lines(conf_raw)) {
        const auto ln = strip_comment(raw); if (ln.empty()) continue;
        if (ln.size() >= 2 && ln.front() == '[' && ln.back() == ']') { if (in_peer) flush(); in_peer = ieq(trim_copy(std::string_view(ln).substr(1, ln.size() - 2)), "Peer"); continue; }
        if (in_peer) if (const auto eq = ln.find('='); eq != std::string::npos) {
            const auto k = trim_copy(std::string_view(ln).substr(0, eq)), v = trim_copy(std::string_view(ln).substr(eq + 1));
            if (ieq(k, "PublicKey")) cur.public_key = v; else if (ieq(k, "AllowedIPs")) cur.allowed_ips = v; else if (ieq(k, "PresharedKey")) cur.preshared_key = v;
        }
    }
    if (in_peer) flush();
    bool first = true;
    for (const auto& raw : split_lines(show_raw)) {
        if (raw.empty() || (first && !(first = false))) continue;
        std::vector<std::string> cols; for (std::size_t p = 0; p <= raw.size();) { const auto t = raw.find('\t', p); cols.push_back(t == std::string::npos ? raw.substr(p) : raw.substr(p, t - p)); if (t == std::string::npos) break; p = t + 1; }
        if (cols.size() >= 8 && !trim_copy(cols[0]).empty()) {
            auto& e = by_key[trim_copy(cols[0])]; e.public_key = trim_copy(cols[0]);
            if (cols[1] != "(none)") e.preshared_key = cols[1]; if (cols[2] != "(none)") e.endpoint = cols[2]; if (cols[3] != "(none)") e.allowed_ips = cols[3];
            auto pu64 = [](const std::string& s, std::uint64_t& dst) { const auto t = trim_copy(s); std::from_chars(t.data(), t.data() + t.size(), dst, 10); };
            pu64(cols[4], e.last_handshake_epoch); pu64(cols[5], e.rx_bytes); pu64(cols[6], e.tx_bytes);
        }
    }
    std::vector<PeerEntry> out;
    for (auto& [k, v] : by_key) { if (v.name.empty()) v.name = "Peer " + k.substr(0, std::min<std::size_t>(8, k.size())); out.push_back(std::move(v)); }
    return {true, {}, std::move(out), res.host_key_sha256, false, false};
}
CreatedPeerResult PeerRegistry::create_one_time_peer(const ports::SshSpec& spec, std::string_view peer_name, std::string_view endpoint_host,
                                                      std::string_view container_name, std::string_view dns1, std::string_view dns2, bool with_preshared_key) {
    if (!is_valid_ct(container_name)) return {false, "Invalid container name", {}, std::nullopt, {}, {}};
    auto snap = read_snap(ssh_, spec, container_name);
    if (!snap.ok) return {false, snap.err, {}, std::nullopt, {}, {}, snap.host_key_sha256, snap.host_key_changed, snap.needs_trust_confirm};
    if (snap.srv_pub.empty()) return {false, "Unable to determine server public key", {}, std::nullopt, {}, {}};
    const std::string client_ip = allocate_next_ipv4_cidr(snap.conf);
    if (client_ip.empty()) return {false, "No free client IPv4 addresses in server subnet", {}, std::nullopt, {}, {}};
    auto kp = gateway::generate_x25519_keypair();
    if (kp.private_b64.empty() || kp.public_b64.empty()) return {false, "Failed to generate client X25519 keypair", {}, std::nullopt, {}, {}};
    std::string psk = with_preshared_key ? (!snap.srv_psk.empty() ? snap.srv_psk : gateway::generate_psk_b64()) : std::string{}, now_iso = utc_iso_now();
    gateway::secure_clear(snap.srv_psk);
    std::string next_conf = snap.conf + (!snap.conf.empty() && snap.conf.back() != '\n' ? "\n" : "") + "\n[Peer]\nPublicKey = " + kp.public_b64 + "\n" +
                            (!psk.empty() ? "PresharedKey = " + psk + "\n" : "") + "AllowedIPs = " + client_ip + "\n";
    if (const auto tx = commit_tx(ssh_, spec, container_name, snap, next_conf, update_clients_json(snap.clients, kp.public_b64, peer_name, now_iso, false), true); !ok_res(tx)) {
        gateway::secure_clear(kp.private_b64); gateway::secure_clear(psk);
        return {false, "Failed to commit peer and sync live tunnel", err_of(tx, "tx failed"), std::nullopt, {}, {}, tx.host_key_sha256.empty() ? snap.host_key_sha256 : tx.host_key_sha256, tx.host_key_changed, tx.needs_trust_confirm};
    }
    auto srv_parsed = awg::parse_conf(snap.conf, {.kernel_mode = false, .reject_packet_loss_combo = false, .allow_server_hooks = true});
    if (!srv_parsed.ok) { gateway::secure_clear(kp.private_b64); return {false, "Failed to parse server config: " + srv_parsed.error, {}, std::nullopt, {}, {}}; }
    gateway::secure_clear(srv_parsed.value.interface.private_key);
    apply_commented_cps_i(snap.conf, srv_parsed.value.interface);
    const auto& si = srv_parsed.value.interface;
    awg::AwgProfile cp; cp.name = std::string(peer_name); cp.interface = si; cp.interface.private_key = kp.private_b64; cp.interface.listen_port = 0;
    if (!cp.interface.mtu) cp.interface.mtu = 1280; cp.interface.addresses = {client_ip}; cp.interface.dns.clear();
    if (snap.dns_up) cp.interface.dns.emplace_back("172.29.172.254");
    else { if (!dns1.empty()) cp.interface.dns.emplace_back(dns1); if (!dns2.empty() && dns2 != dns1) cp.interface.dns.emplace_back(dns2); }
    awg::AwgPeer peer; peer.public_key = snap.srv_pub; if (!psk.empty()) peer.preshared_key = psk; peer.allowed_ips.emplace_back("0.0.0.0/0");
    const std::uint16_t port = si.listen_port ? si.listen_port : 51820;
    const bool bare_v6 = endpoint_host.find(':') != std::string_view::npos && !endpoint_host.starts_with('[');
    peer.endpoint = (bare_v6 ? ("[" + std::string(endpoint_host) + "]") : std::string(endpoint_host)) + ":" + std::to_string(port);
    peer.persistent_keepalive = awg::Uint16Range::single(25); cp.peers.push_back(std::move(peer));

    std::string conf_text = awg::to_conf(cp), vpn_uri;
    if (auto p_cli = awg::parse_conf(conf_text); p_cli.ok) {
        if (auto rec = awg::server_record_from_profile(p_cli.value, peer_name, container_name); rec.ok) {
            rec.value.user_name.clear(); rec.value.password.clear(); rec.value.auth_method.clear(); rec.value.key_path.clear(); rec.value.proxy_jump.clear(); rec.value.pinned_host_key.clear(); rec.value.port = 0;
            if (auto uri = awg::export_vpn_uri(rec.value); uri.ok) vpn_uri = std::move(uri.value);
            for (auto& ct : rec.value.containers) if (ct.awg_profile) gateway::secure_clear(ct.awg_profile->interface.private_key);
        }
        gateway::secure_clear(p_cli.value.interface.private_key);
    }
    gateway::secure_clear(cp.interface.private_key); gateway::secure_clear(kp.private_b64);
    return {true, {}, {}, PeerEntry{kp.public_b64, std::string(peer_name), now_iso, client_ip, {}, 0, 0, 0, std::move(psk)}, std::move(conf_text), std::move(vpn_uri), snap.host_key_sha256, false, false};
}
PeerOpResult PeerRegistry::rename_peer(const ports::SshSpec& spec, std::string_view public_key, std::string_view new_name, std::string_view container_name) {
    if (!is_valid_ct(container_name) || public_key.empty()) return {false, "Invalid container or peer key", {}};
    const auto snap = read_snap(ssh_, spec, container_name);
    if (!snap.ok) return {false, snap.err, {}, snap.host_key_sha256, snap.host_key_changed, snap.needs_trust_confirm};
    const auto tx = commit_tx(ssh_, spec, container_name, snap, {}, update_clients_json(snap.clients.empty() ? "[]" : snap.clients, public_key, new_name, {}, false), false);
    const std::string& fp = tx.host_key_sha256.empty() ? snap.host_key_sha256 : tx.host_key_sha256;
    return ok_res(tx) ? PeerOpResult{true, {}, {}, fp, false, false} : PeerOpResult{false, "Failed to update clientsTable", err_of(tx, "rename failed"), fp, tx.host_key_changed, tx.needs_trust_confirm};
}
PeerOpResult PeerRegistry::revoke_peer(const ports::SshSpec& spec, std::string_view public_key, std::string_view container_name) {
    if (!is_valid_ct(container_name) || public_key.empty()) return {false, "Invalid container or peer key", {}};
    const auto snap = read_snap(ssh_, spec, container_name);
    if (!snap.ok) return {false, snap.err, {}, snap.host_key_sha256, snap.host_key_changed, snap.needs_trust_confirm};
    const auto tx = commit_tx(ssh_, spec, container_name, snap, remove_peer_block(snap.conf, public_key), update_clients_json(snap.clients.empty() ? "[]" : snap.clients, public_key, {}, {}, true), true);
    const std::string& fp = tx.host_key_sha256.empty() ? snap.host_key_sha256 : tx.host_key_sha256;
    return ok_res(tx) ? PeerOpResult{true, {}, {}, fp, false, false} : PeerOpResult{false, "Failed to revoke peer and sync tunnel", err_of(tx, "revoke failed"), fp, tx.host_key_changed, tx.needs_trust_confirm};
}
}  // namespace awgcore::service
