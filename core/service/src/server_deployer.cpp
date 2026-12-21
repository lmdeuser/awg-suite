#include "service/selfhosted.hpp"
#include "awg/profile.hpp"
#include "gateway/x25519.hpp"

#include <arpa/inet.h>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace awgcore::service {
namespace {

std::string trim_copy(std::string_view sv) {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1);
    return std::string(sv);
}
std::vector<std::string> split_lines(const std::string& text) {
    std::vector<std::string> out; std::istringstream iss(text);
    for (std::string ln; std::getline(iss, ln);) { if (!ln.empty() && ln.back() == '\r') ln.pop_back(); out.push_back(std::move(ln)); }
    return out;
}
std::string shell_quote(std::string_view s) {
    std::string out = "'"; for (char c : s) { if (c == '\'') out += "'\\''"; else out.push_back(c); }
    out.push_back('\''); return out;
}
bool ok_res(const ports::SshResult& r) noexcept { return r.ok && r.exit_code == 0 && r.error.empty(); }
std::string err_of(const ports::SshResult& r, const char* fb) { return !r.error.empty() ? r.error : (!r.stderr_text.empty() ? r.stderr_text : fb); }
std::string base64_encode_bytes(std::string_view in) {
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
        const std::string b64 = base64_encode_bytes(stdin_data);
        const std::string wrapped = "printf '%s' " + shell_quote(b64) + " | base64 -d | sh -c " + shell_quote(cmd);
        return ssh.exec(spec, "if [ \"$(id -u)\" -eq 0 ]; then " + wrapped + "; elif sudo -n true 2>/dev/null; then sudo -n sh -c " + shell_quote(wrapped) + "; else sudo -S -p '' sh -c " + shell_quote(wrapped) + "; fi", spec.password + "\n");
    }
    return ssh.exec(spec, "if [ \"$(id -u)\" -eq 0 ]; then sh -c " + shell_quote(cmd) + "; else sudo -n sh -c " + shell_quote(cmd) + "; fi", stdin_data);
}
bool is_valid_container_name(std::string_view n) noexcept {
    if (n.empty() || n.size() > 64 || !n.starts_with("amnezia-")) return false;
    for (unsigned char ch : n) if (!(std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.')) return false;
    return true;
}
bool is_safe_image_token(std::string_view s) noexcept {
    if (s.empty() || s.front() == '-') return false;
    for (unsigned char c : s) if (c <= 0x20 || c == 0x7F || c == '\'' || c == '"' || c == '`' || c == '$' || c == ';' || c == '&' || c == '|' || c == '\\') return false;
    return true;
}
bool parse_subnet_cidr(std::string_view cidr, std::string& subnet, std::string& gw_ip) {
    const auto slash = cidr.find('/');
    if (slash == std::string_view::npos || slash == 0 || slash + 1 >= cidr.size()) return false;
    const std::string ip_s = trim_copy(cidr.substr(0, slash)), pfx_s = trim_copy(cidr.substr(slash + 1));
    int pfx = -1;
    const auto [ptr, ec] = std::from_chars(pfx_s.data(), pfx_s.data() + pfx_s.size(), pfx, 10);
    if (ec != std::errc{} || ptr != pfx_s.data() + pfx_s.size() || pfx < 8 || pfx > 30) return false;
    in_addr a4{}; if (::inet_pton(AF_INET, ip_s.c_str(), &a4) != 1) return false;
    const std::uint32_t host = ntohl(a4.s_addr), mask = (~std::uint32_t{0}) << (32 - pfx), base = host & mask, bcast = base | (~mask);
    auto fmt = [&](std::uint32_t addr) {
        in_addr o{}; o.s_addr = htonl(addr); char buf[INET_ADDRSTRLEN]{};
        return ::inet_ntop(AF_INET, &o, buf, sizeof(buf)) ? std::string(buf) + "/" + std::to_string(pfx) : std::string{};
    };
    subnet = fmt(base); gw_ip = fmt((host > base && host < bcast) ? host : (base + 1U));
    return !subnet.empty() && !gw_ip.empty();
}
std::vector<ContainerInfo> parse_docker_ps(const std::string& raw) {
    std::vector<ContainerInfo> out;
    for (const auto& ln : split_lines(raw)) {
        if (ln.empty()) continue;
        std::vector<std::string> c;
        for (std::size_t p = 0; p <= ln.size();) {
            const auto t = ln.find('\t', p);
            c.push_back(t == std::string::npos ? ln.substr(p) : ln.substr(p, t - p));
            if (t == std::string::npos) break; else p = t + 1;
        }
        if (c.size() >= 4 && !trim_copy(c[0]).empty())
            out.push_back({trim_copy(c[0]), trim_copy(c[1]), trim_copy(c[2]), trim_copy(c[3]), c.size() >= 5 ? trim_copy(c[4]) : std::string{}});
    }
    return out;
}
void parse_clients_summary(std::string_view js, AdoptedServerInfo& info) {
    std::size_t i = 0;
    auto ws = [&]() { while (i < js.size() && std::isspace(static_cast<unsigned char>(js[i]))) ++i; };
    auto str = [&](std::string& out) -> bool {
        if (ws(), i >= js.size() || js[i] != '"') return false;
        for (++i, out.clear(); i < js.size() && js[i] != '"'; ++i) out.push_back((js[i] == '\\' && i + 1 < js.size()) ? js[++i] : js[i]);
        return i < js.size() && (++i, true);
    };
    auto skip = [&](auto& self, int d) -> bool {
        if (ws(), i >= js.size() || d > 16) return false;
        if (js[i] == '"') { std::string t; return str(t); }
        if (js[i] == '{' || js[i] == '[') {
            const char cl = (js[i++] == '{') ? '}' : ']';
            if (ws(), i < js.size() && js[i] == cl) return (++i, true);
            while (i < js.size()) {
                if (cl == '}') { std::string k; if (!str(k) || (ws(), i >= js.size() || js[i++] != ':')) return false; }
                if (!self(self, d + 1)) return false;
                if (ws(), i < js.size() && js[i] == ',') { ++i; continue; }
                return i < js.size() && js[i] == cl && (++i, true);
            }
            return false;
        }
        while (i < js.size() && js[i] != ',' && js[i] != '}' && js[i] != ']') ++i;
        return true;
    };
    if (ws(), i >= js.size() || js[i++] != '[') return;
    while (ws(), i < js.size() && js[i] != ']') {
        if (js[i] == ',') { ++i; continue; }
        if (js[i++] != '{') break;
        AdoptedPeerSummary p;
        while (ws(), i < js.size() && js[i] != '}') {
            if (js[i] == ',') { ++i; continue; }
            std::string k; if (!str(k) || (ws(), i >= js.size() || js[i++] != ':')) return;
            if (k == "clientId") { if (!str(p.public_key)) return; }
            else if (k == "userData" && (ws(), i < js.size() && js[i++] == '{')) {
                while (ws(), i < js.size() && js[i] != '}') {
                    if (js[i] == ',') { ++i; continue; }
                    std::string uk; if (!str(uk) || (ws(), i >= js.size() || js[i++] != ':')) return;
                    if (uk == "clientName") { if (!str(p.name)) return; }
                    else if (uk == "creationDate") { if (!str(p.creation_date)) return; }
                    else if (!skip(skip, 0)) return;
                }
                if (i < js.size()) ++i;
            } else if (!skip(skip, 0)) return;
        }
        if (i < js.size()) ++i;
        if (!p.public_key.empty()) info.peers.push_back(std::move(p));
    }
}
std::string build_server_conf(const DeployConfig& cfg, std::string_view priv_key) {
    std::ostringstream o;
    o << "[Interface]\nPrivateKey = " << priv_key << "\nAddress = " << cfg.server_tunnel_ip << "\nListenPort = " << cfg.listen_port << "\nMTU = " << cfg.mtu
      << "\nJc = " << cfg.cps.jc << "\nJmin = " << cfg.cps.jmin << "\nJmax = " << cfg.cps.jmax << "\nS1 = " << cfg.cps.s1 << "\nS2 = " << cfg.cps.s2 << "\n";
    if (cfg.awg_version != AwgVersion::Awg15) o << "S3 = " << cfg.cps.s3 << "\nS4 = " << cfg.cps.s4 << "\n";
    o << "H1 = " << cfg.cps.h1 << "\nH2 = " << cfg.cps.h2 << "\nH3 = " << cfg.cps.h3 << "\nH4 = " << cfg.cps.h4 << "\n";
    if (cfg.awg_version != AwgVersion::Awg15) {
        for (const auto& [k, v] : std::array<std::pair<const char*, std::string_view>, 5>{
                 {{"I1", cfg.cps.i1}, {"I2", cfg.cps.i2}, {"I3", cfg.cps.i3}, {"I4", cfg.cps.i4}, {"I5", cfg.cps.i5}}})
            if (!v.empty()) o << "# " << k << " = " << v << "\n";
    }
    if (cfg.awg_version == AwgVersion::Awg31) {
        if (cfg.cps.random_trailers) o << "RandomTrailers = on\n"; if (cfg.cps.disable_cookies) o << "DisableCookies = on\n";
    }
    return o.str();
}
std::string build_start_sh(std::string_view subnet, std::string_view conf, std::string_view iface) {
    return std::string("#!/bin/bash\nset -e\nCONF=\"/opt/amnezia/awg/") + std::string(conf) + "\"\nIFACE=\"" + std::string(iface) + "\"\nSUBNET=\"" + std::string(subnet) +
           "\"\nQB=\"awg-quick\"; command -v \"$QB\" >/dev/null 2>&1 || QB=\"wg-quick\"\n\"$QB\" down \"$CONF\" >/dev/null 2>&1 || true\n[ -f \"$CONF\" ] && \"$QB\" up \"$CONF\"\niptables -C INPUT -i \"$IFACE\" -j ACCEPT 2>/dev/null || iptables -A INPUT -i \"$IFACE\" -j ACCEPT\niptables -C FORWARD -i \"$IFACE\" -j ACCEPT 2>/dev/null || iptables -A FORWARD -i \"$IFACE\" -j ACCEPT\niptables -C OUTPUT -o \"$IFACE\" -j ACCEPT 2>/dev/null || iptables -A OUTPUT -o \"$IFACE\" -j ACCEPT\nfor e in eth0 eth1; do iptables -C FORWARD -i \"$IFACE\" -o \"$e\" -s \"$SUBNET\" -j ACCEPT 2>/dev/null || iptables -A FORWARD -i \"$IFACE\" -o \"$e\" -s \"$SUBNET\" -j ACCEPT; iptables -t nat -C POSTROUTING -s \"$SUBNET\" -o \"$e\" -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s \"$SUBNET\" -o \"$e\" -j MASQUERADE; done\niptables -C FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true\ntail -f /dev/null &\nwait $!\n";
}
}  // namespace

std::string build_cve_2026_98432_rule_sh() {
    return "_kv=$(uname -r | cut -d- -f1); _fix=''; case \"$_kv\" in 5.10.*) _fix='5.10.272' ;; 6.1.*) _fix='6.1.190' ;; 6.6.*) _fix='6.6.159' ;; 6.12.*) _fix='6.12.113' ;; 6.18.*) _fix='6.18.56' ;; 7.2.*) _fix='7.2.10' ;; esac; "
           "_apply=0; if [ -n \"$_fix\" ]; then [ \"${_kv##*.}\" -lt \"${_fix##*.}\" ] 2>/dev/null && _apply=1; else _maj=${_kv%%.*}; _r=${_kv#*.}; _min=${_r%%.*}; [ \"${_maj:-0}\" -lt 7 ] 2>/dev/null && _apply=1; [ \"${_maj:-0}\" -eq 7 ] && [ \"${_min:-0}\" -lt 2 ] 2>/dev/null && _apply=1; fi; "
           "if [ \"$_apply\" -eq 1 ] && command -v iptables >/dev/null 2>&1; then iptables -t raw -C PREROUTING -p tcp -m u32 --u32 \"0>>24&0xF=6:15\" -j DROP -m comment --comment cve-2026-98432 2>/dev/null || iptables -t raw -I PREROUTING -p tcp -m u32 --u32 \"0>>24&0xF=6:15\" -j DROP -m comment --comment cve-2026-98432 2>/dev/null || true; fi";
}
CpsParameters make_cps_preset(AwgVersion version, CpsPreset preset) {
    CpsParameters p;
    std::uint32_t s1 = gateway::random_u32_in_range(15U, 150U);
    std::uint32_t s2 = gateway::random_u32_in_range(15U, 150U);
    while (s2 == s1) s2 = gateway::random_u32_in_range(15U, 150U);
    p.s1 = static_cast<int>(s1); p.s2 = static_cast<int>(s2);
    p.h1 = std::to_string(gateway::random_u32_in_range(100000000U, 500000000U));
    p.h2 = std::to_string(gateway::random_u32_in_range(500000001U, 1000000000U));
    p.h3 = std::to_string(gateway::random_u32_in_range(1000000001U, 1500000000U));
    p.h4 = std::to_string(gateway::random_u32_in_range(1500000001U, 2000000000U));
    if (version == AwgVersion::Awg15) { p.s3 = 0; p.s4 = 0; return p; }
    std::uint32_t s3 = gateway::random_u32_in_range(15U, 150U);
    while (s3 == s1 || s3 == s2) s3 = gateway::random_u32_in_range(15U, 150U);
    std::uint32_t s4 = gateway::random_u32_in_range(15U, 150U);
    while (s4 == s1 || s4 == s2 || s4 == s3) s4 = gateway::random_u32_in_range(15U, 150U);
    p.s3 = static_cast<int>(s3); p.s4 = static_cast<int>(s4);
    if (preset == CpsPreset::QuicInitial) { p.i1 = "<b 0xc30000000108><r 16><t><rc 32>"; p.i2 = "<b 0x4000><r 12><t>"; }
    else if (preset == CpsPreset::DnsQuery) { p.i1 = "<b 0x123401000001000000000000076578616d706c6503636f6d0000010001><r 8>"; }
    else if (preset == CpsPreset::StunBinding) { p.i1 = "<b 0x000100082112a442><r 12><t>"; }
    if (version == AwgVersion::Awg31) p.random_trailers = true;
    return p;
}
ServerDeployer::ServerDeployer(ports::ISshTransport& ssh) noexcept : ssh_(ssh) {}

PreflightReport ServerDeployer::preflight_probe(const ports::SshSpec& spec, std::uint16_t check_udp_port) {
    PreflightReport rep;
    std::string sc = "echo '__PRIV__'; id -u; command -v sudo >/dev/null 2>&1 && echo 'SUDO=1' || echo 'SUDO=0'; echo '__OS__'; . /etc/os-release 2>/dev/null || true; printf 'ID=%s\\nVERSION_ID=%s\\nPRETTY_NAME=%s\\n' \"${ID:-unknown}\" \"${VERSION_ID:-}\" \"${PRETTY_NAME:-unknown}\"; echo '__KERNEL__'; uname -r; [ -d \"/lib/modules/$(uname -r)\" ] && echo 'LIBMOD=1' || echo 'LIBMOD=0'; (modinfo amneziawg >/dev/null 2>&1 || lsmod 2>/dev/null | grep -q '^amneziawg ') && echo 'KMOD_AWG=1' || echo 'KMOD_AWG=0'; echo '__MEM__'; awk '/^MemTotal:/{t=int($2/1024)} /^MemAvailable:/{a=int($2/1024);ha=1} /^MemFree:/{f=int($2/1024)} END{printf \"%d %d\\n\",t,(ha?a:f)}' /proc/meminfo 2>/dev/null || true; echo '__DISK__'; df -Pm / | awk 'NR==2{print $4}'; echo '__OPT__'; [ -d /opt/amnezia ] && echo 'OPT=1' || echo 'OPT=0'; echo '__DOCKER__'; if command -v docker >/dev/null 2>&1; then echo 'DBIN=1'; if docker info >/dev/null 2>&1; then echo 'DUP=1'; docker ps -a --format '{{.Names}}\\t{{.Image}}\\t{{.State}}\\t{{.Status}}\\t{{.Ports}}' 2>/dev/null || true; else echo 'DUP=0'; fi; else echo 'DBIN=0'; fi; echo '__UDP__'; (ss -uln 2>/dev/null || netstat -uln 2>/dev/null) | grep -qE '[:.]" + std::to_string(check_udp_port) + "[[:space:]]' && echo 'UDP_FREE=0' || echo 'UDP_FREE=1'";
    const auto id_res = ssh_.exec(spec, "id -u; command -v sudo >/dev/null 2>&1 && echo 'SUDO=1' || echo 'SUDO=0'");
    if (!ok_res(id_res)) {
        rep.host_key_sha256 = id_res.host_key_sha256; rep.host_key_changed = id_res.host_key_changed;
        rep.needs_trust_confirm = id_res.needs_trust_confirm; rep.error = err_of(id_res, "Preflight SSH probe failed"); return rep;
    }
    const bool is_root_unpriv = id_res.stdout_text.find("0\n") == 0;
    const auto res = is_root_unpriv ? ssh_.exec(spec, sc) : exec_priv(ssh_, spec, sc);
    rep.host_key_sha256 = res.host_key_sha256;
    rep.host_key_changed = res.host_key_changed;
    rep.needs_trust_confirm = res.needs_trust_confirm;
    if (!ok_res(res)) { rep.error = err_of(res, "Preflight SSH probe failed"); return rep; }
    std::string sec, dlines;
    for (const auto& ln : split_lines(res.stdout_text)) {
        if (ln.starts_with("__") && ln.size() > 4) { sec = ln; continue; }
        if (sec == "__PRIV__") { if (ln == "0") rep.is_root = true; else if (ln == "SUDO=1") rep.has_sudo = true; }
        else if (sec == "__OS__") { if (ln.starts_with("ID=")) rep.os_id = ln.substr(3); else if (ln.starts_with("VERSION_ID=")) rep.os_version = ln.substr(11); else if (ln.starts_with("PRETTY_NAME=")) rep.os_pretty_name = ln.substr(12); }
        else if (sec == "__KERNEL__") { if (ln.starts_with("LIBMOD=")) rep.has_lib_modules = (ln == "LIBMOD=1"); else if (ln.starts_with("KMOD_AWG=")) rep.has_kernel_amneziawg = (ln == "KMOD_AWG=1"); else if (!ln.empty() && rep.kernel_release.empty()) rep.kernel_release = ln; }
        else if (sec == "__MEM__") { std::istringstream ms(ln); ms >> rep.ram_total_mib >> rep.ram_available_mib; }
        else if (sec == "__DISK__") { const auto d = trim_copy(ln); std::from_chars(d.data(), d.data() + d.size(), rep.disk_free_mib, 10); }
        else if (sec == "__OPT__") rep.has_opt_amnezia = (ln == "OPT=1");
        else if (sec == "__DOCKER__") { if (ln == "DBIN=1") rep.has_docker = true; else if (ln == "DUP=1") rep.docker_running = true; else if (!ln.starts_with("D") && !ln.empty()) dlines += ln + "\n"; }
        else if (sec == "__UDP__") rep.udp_port_free = (ln == "UDP_FREE=1");
    }
    rep.existing_containers = parse_docker_ps(dlines); rep.ok = true;
    return rep;
}

AdoptedServerInfo ServerDeployer::adopt_existing(const ports::SshSpec& spec) {
    AdoptedServerInfo info;
    const char* sc = "read_ct(){ _c=\"$1\"; _p=\"$2\"; if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx \"$_c\"; then docker exec \"$_c\" cat \"$_p\" 2>/dev/null && return 0; elif docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx \"$_c\"; then docker cp \"$_c:$_p\" - 2>/dev/null | tar -xO 2>/dev/null && return 0; fi; return 1; }; probe_ct(){ _c=\"$1\"; case \"$_c\" in amnezia-awg2) _d='/opt/amnezia/awg /opt/amnezia/awg2'; _cs='awg0.conf wg0.conf';; amnezia-awg) _d='/opt/amnezia/awg'; _cs='wg0.conf awg0.conf';; amnezia-wireguard) _d='/opt/amnezia/wireguard'; _cs='wg0.conf';; *) return 1;; esac; for _cf in $_cs; do if _dat=$(read_ct \"$_c\" \"${_d%% *}/$_cf\") && [ -n \"$_dat\" ]; then CT=\"$_c\"; CP=\"$_c:${_d%% *}/$_cf\"; CD=\"$_dat\"; TP=\"$_c:${_d%% *}/clientsTable\"; TD=$(read_ct \"$_c\" \"${_d%% *}/clientsTable\" || true); return 0; fi; done; for _hd in $_d; do for _cf in $_cs; do if [ -f \"$_hd/$_cf\" ]; then CT=\"$_c\"; CP=\"$_hd/$_cf\"; CD=$(cat \"$_hd/$_cf\"); [ -f \"$_hd/clientsTable\" ] && TP=\"$_hd/clientsTable\" && TD=$(cat \"$_hd/clientsTable\"); return 0; fi; done; done; return 1; }; echo '__OS__'; . /etc/os-release 2>/dev/null || true; echo \"${PRETTY_NAME:-unknown}\"; echo '__CONTAINERS__'; command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && docker ps -a --format '{{.Names}}\\t{{.Image}}\\t{{.State}}\\t{{.Status}}\\t{{.Ports}}' 2>/dev/null || true; CT=''; CP=''; CD=''; TP=''; TD=''; for _c in amnezia-awg2 amnezia-awg amnezia-wireguard; do docker ps --format '{{.Names}}' 2>/dev/null | grep -qx \"$_c\" && probe_ct \"$_c\" && break; done; [ -z \"$CD\" ] && for _c in amnezia-awg2 amnezia-awg amnezia-wireguard; do probe_ct \"$_c\" && break; done; echo '__PRIMARY__'; echo \"$CT\"; echo '__CPATH__'; echo \"$CP\"; echo '__CDATA__'; printf '%s\\n' \"$CD\"; echo '__TPATH__'; echo \"$TP\"; echo '__TDATA__'; printf '%s\\n' \"$TD\"";
    const auto res = exec_priv(ssh_, spec, sc);
    info.host_key_sha256 = res.host_key_sha256;
    info.host_key_changed = res.host_key_changed;
    info.needs_trust_confirm = res.needs_trust_confirm;
    if (!ok_res(res)) { info.error = err_of(res, "Failed to probe existing server"); return info; }
    std::string sec, c_raw;
    for (const auto& ln : split_lines(res.stdout_text)) {
        if (ln == "__OS__" || ln == "__CONTAINERS__" || ln == "__PRIMARY__" || ln == "__CPATH__" || ln == "__CDATA__" || ln == "__TPATH__" || ln == "__TDATA__") { sec = ln; continue; }
        if (sec == "__OS__" && !ln.empty()) info.os_pretty_name = ln;
        else if (sec == "__CONTAINERS__" && !ln.empty()) c_raw += ln + "\n";
        else if (sec == "__PRIMARY__" && !trim_copy(ln).empty()) info.primary_container = trim_copy(ln);
        else if (sec == "__CPATH__" && !trim_copy(ln).empty()) info.awg_conf_path = trim_copy(ln);
        else if (sec == "__CDATA__") { if (!ln.empty() || !info.awg_conf_raw.empty()) info.awg_conf_raw += ln + "\n"; }
        else if (sec == "__TPATH__" && !trim_copy(ln).empty()) info.clients_table_path = trim_copy(ln);
        else if (sec == "__TDATA__") { if (!ln.empty() || !info.clients_table_raw.empty()) info.clients_table_raw += ln + "\n"; }
    }
    info.awg_conf_raw = trim_copy(info.awg_conf_raw); if (!info.awg_conf_raw.empty()) info.awg_conf_raw += "\n";
    info.clients_table_raw = trim_copy(info.clients_table_raw);
    for (const auto& c : parse_docker_ps(c_raw)) if (c.name.starts_with("amnezia-")) {
        if (c.name == "amnezia-dns" && c.state == "running") info.dns_container_running = true;
        info.containers.push_back(c);
    }
    if (auto p = awg::parse_conf(info.awg_conf_raw, {.kernel_mode = false, .reject_packet_loss_combo = false, .allow_server_hooks = true}); p.ok) {
        info.listen_port = p.value.interface.listen_port;
        if (!p.value.interface.addresses.empty()) info.server_address = p.value.interface.addresses.front();
        info.server_public_key = gateway::x25519_public_from_private_b64(p.value.interface.private_key);
        gateway::secure_clear(p.value.interface.private_key);
    }
    parse_clients_summary(info.clients_table_raw, info);
    if (info.awg_conf_raw.empty()) { info.error = "No existing AmneziaWG/WireGuard config found"; return info; }
    info.ok = true;
    return info;
}

DeployResult ServerDeployer::deploy_fresh(const ports::SshSpec& spec, const DeployConfig& cfg) {
    DeployConfig eff = cfg;
    if (eff.awg_version == AwgVersion::Awg15 && eff.container_name == "amnezia-awg2") eff.container_name = "amnezia-awg";
    if (!is_valid_container_name(eff.container_name)) return {false, "Invalid container name", eff.container_name, {}};
    if (eff.listen_port == 0) return {false, "Invalid UDP listen port", "listen_port must be 1..65535", {}};
    if (eff.mtu < 576 || eff.mtu > 9000) return {false, "Invalid MTU", "MTU must be within 576..9000", {}};
    if (!is_safe_image_token(eff.awg_base_image) || !is_safe_image_token(eff.dns_base_image)) return {false, "Invalid Docker base image", {}, {}};
    if ((!eff.dns1.empty() && !awg::is_valid_ip_literal(eff.dns1)) || (!eff.dns2.empty() && !awg::is_valid_ip_literal(eff.dns2))) return {false, "Invalid DNS address", {}, {}};
    std::string canon_sub, gw_ip;
    if (!parse_subnet_cidr(eff.subnet_cidr.empty() ? "10.8.1.0/24" : eff.subnet_cidr, canon_sub, gw_ip)) return {false, "Invalid subnet CIDR", eff.subnet_cidr, {}};
    eff.subnet_cidr = canon_sub;
    if (eff.server_tunnel_ip.empty() || (eff.server_tunnel_ip == "10.8.1.1/24" && eff.subnet_cidr != "10.8.1.0/24")) eff.server_tunnel_ip = gw_ip;
    std::array<std::uint8_t, 32> dummy{}; dummy[0] = 1;
    if (auto p = awg::parse_conf(build_server_conf(eff, awg::encode_wg_key_base64(dummy)), {.kernel_mode = false, .reject_packet_loss_combo = true, .allow_server_hooks = true}); !p.ok)
        return {false, "Invalid AWG config: " + p.error, {}, {}};

    auto kp = gateway::generate_x25519_keypair();
    if (kp.private_b64.empty() || kp.public_b64.empty()) return {false, "Failed to generate server X25519 keypair", {}, {}};
    const bool legacy = (eff.container_name == "amnezia-awg");
    const std::string cf = legacy ? "wg0.conf" : "awg0.conf", iface = legacy ? "wg0" : "awg0", bdir = "/opt/amnezia/" + eff.container_name;
    const std::string raw_dns1 = eff.dns1.empty() ? "1.1.1.1" : eff.dns1;
    const std::string raw_dns2 = eff.dns2.empty() ? "1.0.0.1" : eff.dns2;
    auto to_dot = [](const std::string& d) -> std::string {
        if (d == "1.1.1.1") return "1.1.1.1@853#cloudflare-dns.com";
        if (d == "1.0.0.1") return "1.0.0.1@853#cloudflare-dns.com";
        if (d == "8.8.8.8") return "8.8.8.8@853#dns.google";
        if (d == "8.8.4.4") return "8.8.4.4@853#dns.google";
        if (d == "9.9.9.9") return "9.9.9.9@853#dns.quad9.net";
        return d;
    };
    const std::string dot1 = to_dot(raw_dns1), dot2 = to_dot(raw_dns2);
    const bool use_dot = (dot1.find('@') != std::string::npos && dot2.find('@') != std::string::npos);
    const std::string& dns1 = use_dot ? dot1 : raw_dns1;
    const std::string& dns2 = use_dot ? dot2 : raw_dns2;

    std::ostringstream prep;
    prep << "set -e; if ! command -v docker >/dev/null 2>&1; then if command -v apt-get >/dev/null 2>&1; then apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io conntrack curl ca-certificates iptables; elif command -v dnf >/dev/null 2>&1; then dnf install -y docker conntrack-tools curl ca-certificates iptables; elif command -v apk >/dev/null 2>&1; then apk add --no-cache docker conntrack-tools curl ca-certificates iptables; fi; fi; "
         << (eff.enable_firewall ? "_FW_REL=0; if command -v ufw >/dev/null 2>&1 && LC_ALL=C ufw status 2>/dev/null | grep -q '^Status: active'; then ufw allow " + std::to_string(eff.listen_port) + "/udp >/dev/null; elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then firewall-cmd --permanent --add-port=" + std::to_string(eff.listen_port) + "/udp >/dev/null && firewall-cmd --reload >/dev/null && _FW_REL=1; fi; " : "_FW_REL=0; ")
         << "if command -v systemctl >/dev/null 2>&1; then if [ \"$_FW_REL\" -eq 1 ] && systemctl is-active --quiet docker; then systemctl restart docker; else systemctl enable --now docker; fi; elif command -v rc-service >/dev/null 2>&1; then if [ \"$_FW_REL\" -eq 1 ] && rc-service docker status >/dev/null 2>&1; then rc-service docker restart; else rc-service docker start; fi; fi; docker info >/dev/null; "
         << "printf 'net.ipv4.ip_forward = 1\\nnet.ipv6.conf.all.forwarding = 1\\n" << (eff.enable_bbr ? "net.core.default_qdisc = fq\\nnet.ipv4.tcp_congestion_control = bbr\\n" : "") << "' > /etc/sysctl.d/99-amneziawg.conf; sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-amneziawg.conf || true; "
         << build_cve_2026_98432_rule_sh() << "; mkdir -p /opt/amnezia/amnezia-dns " << shell_quote(bdir) << " && chmod 700 /opt/amnezia /opt/amnezia/amnezia-dns " << shell_quote(bdir) << "; "
         << "printf 'forward-zone:\\n   name: \".\"\\n   forward-tls-upstream: " << (use_dot ? "yes" : "no") << "\\n   forward-addr: %s\\n   forward-addr: %s\\n' " << shell_quote(dns1) << " " << shell_quote(dns2) << " > /opt/amnezia/amnezia-dns/forward-records.conf; "
         << "printf 'FROM %s\\nCOPY forward-records.conf /opt/unbound/etc/unbound/forward-records.conf\\n' " << shell_quote(eff.dns_base_image) << " > /opt/amnezia/amnezia-dns/Dockerfile; "
         << "docker network inspect amnezia-dns-net >/dev/null 2>&1 || docker network create --driver bridge --subnet 172.29.172.0/24 amnezia-dns-net; docker build -t amnezia-dns /opt/amnezia/amnezia-dns; docker rm -f amnezia-dns >/dev/null 2>&1 || true; "
         << "docker run -d --log-driver none --restart always --network amnezia-dns-net --ip 172.29.172.254 --name amnezia-dns amnezia-dns";
    const auto r1 = exec_priv(ssh_, spec, prep.str());
    if (!ok_res(r1)) {
        gateway::secure_clear(kp.private_b64);
        return {false, "Failed host/DNS setup", err_of(r1, "prep failed"), {}, r1.host_key_sha256, r1.host_key_changed, r1.needs_trust_confirm};
    }
    std::string psk = gateway::generate_psk_b64();
    std::string srv_conf = build_server_conf(eff, kp.private_b64), inner = "umask 077; cd /opt/amnezia/awg; cat > " + cf + "; awk -F' = ' '/^PrivateKey = /{print $2; exit}' " + cf + " > wireguard_server_private_key.key; printf '%s\\n' " + shell_quote(kp.public_b64) + " > wireguard_server_public_key.key; printf '%s\\n' " + shell_quote(psk) + " > wireguard_psk.key; cp wireguard_server_public_key.key server.pub; printf '[]\\n' > clientsTable; chmod 600 wireguard_server_private_key.key wireguard_psk.key clientsTable " + cf + "; chmod 644 server.pub wireguard_server_public_key.key";
    gateway::secure_clear(psk);
    std::ostringstream dep;
    dep << "set -e; printf 'FROM %s\\nRUN apk add --no-cache bash dumb-init iptables iproute2\\nRUN mkdir -p /opt/amnezia/awg && chmod 700 /opt/amnezia /opt/amnezia/awg\\nCOPY start.sh /opt/amnezia/start.sh\\nRUN chmod 0755 /opt/amnezia/start.sh\\nENTRYPOINT [\"dumb-init\", \"/opt/amnezia/start.sh\"]\\n' " << shell_quote(eff.awg_base_image) << " > " << shell_quote(bdir + "/Dockerfile") << "; cat > " << shell_quote(bdir + "/start.sh") << " <<'__AWG_START__'\n" << build_start_sh(eff.subnet_cidr, cf, iface) << "__AWG_START__\nchmod 0755 " << shell_quote(bdir + "/start.sh") << "; "
        << (eff.prefer_kernel_module ? "modprobe amneziawg >/dev/null 2>&1 || true; " : "") << "docker build -t " << shell_quote(eff.container_name) << " " << shell_quote(bdir) << "; docker rm -f " << shell_quote(eff.container_name) << " >/dev/null 2>&1 || true; "
        << "_FWD_OPT='--sysctl net.ipv4.ip_forward=1'; [ \"$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0)\" = \"1\" ] && _FWD_OPT=''; "
        << "docker run -d --log-driver none --restart always --cap-add=NET_ADMIN --cap-add=SYS_MODULE --device=/dev/net/tun --sysctl net.ipv4.conf.all.src_valid_mark=1 $_FWD_OPT -p " << eff.listen_port << ":" << eff.listen_port << "/udp -v /lib/modules:/lib/modules:ro --name " << shell_quote(eff.container_name) << " " << shell_quote(eff.container_name) << "; "
        << "docker network connect amnezia-dns-net " << shell_quote(eff.container_name) << "; docker exec -i " << shell_quote(eff.container_name) << " sh -c " << shell_quote(inner) << "; docker restart " << shell_quote(eff.container_name) << " >/dev/null; "
        << "docker exec " << shell_quote(eff.container_name) << " sh -c 'T=awg; command -v awg >/dev/null 2>&1 || T=wg; for n in 1 2 3 4 5; do \"$T\" show " << iface << " listen-port >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1'";
    const auto r2 = exec_priv(ssh_, spec, dep.str(), srv_conf);
    gateway::secure_clear(srv_conf); gateway::secure_clear(kp.private_b64);
    if (!ok_res(r2)) return {false, "Failed to deploy " + eff.container_name, err_of(r2, "deploy failed"), {}, r2.host_key_sha256, r2.host_key_changed, r2.needs_trust_confirm};
    return {true, eff.container_name + " deployed and verified running", r2.stdout_text, kp.public_b64, r2.host_key_sha256.empty() ? r1.host_key_sha256 : r2.host_key_sha256, false, false};
}
}  // namespace awgcore::service
