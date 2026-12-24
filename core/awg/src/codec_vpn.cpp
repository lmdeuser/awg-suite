#include "codec_priv.hpp"
#include <charconv>
#include <cstdint>
#include <limits>
#include <sstream>

namespace awgcore::awg::detail {
namespace {

constexpr bool is_ws(char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; }
constexpr char to_lower(char c) noexcept { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }
bool iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) if (to_lower(a[i]) != to_lower(b[i])) return false;
    return true;
}
std::string_view trim_sv(std::string_view sv) noexcept {
    while (!sv.empty() && is_ws(sv.front())) sv.remove_prefix(1);
    while (!sv.empty() && is_ws(sv.back())) sv.remove_suffix(1);
    return sv;
}
std::string lower_str(std::string_view sv) { std::string o(sv); for (char& c : o) c = to_lower(c); return o; }
bool parse_int_lossy(const JsonValue& v, std::int64_t& out) noexcept {
    if (v.is_int()) { out = std::get<std::int64_t>(v.data); return true; }
    if (v.is_string()) {
        const auto sv = trim_sv(std::get<std::string>(v.data));
        if (sv.empty()) return false;
        std::int64_t iv = 0;
        const auto [p, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), iv, 10);
        if (ec == std::errc{} && p == sv.data() + sv.size()) { out = iv; return true; }
    }
    return false;
}
bool parse_bool_lossy(const JsonValue& v, bool& out) noexcept {
    if (v.is_bool()) { out = std::get<bool>(v.data); return true; }
    if (v.is_int()) { out = std::get<std::int64_t>(v.data) != 0; return true; }
    if (v.is_string()) {
        const auto sv = trim_sv(std::get<std::string>(v.data));
        if (iequals(sv, "true") || sv == "1") { out = true; return true; }
        if (iequals(sv, "false") || sv == "0") { out = false; return true; }
    }
    return false;
}
Result<AwgProfile> parse_with_dns(std::string_view conf, std::string_view primary,
                                  std::string_view secondary, const ParseOptions& opts) {
    if ((!primary.empty() && !is_valid_ip_literal(primary)) ||
        (!secondary.empty() && !is_valid_ip_literal(secondary))) {
        return Result<AwgProfile>::failure("Invalid DNS placeholder value");
    }
    if (conf.size() > kMaxConfBytes) return Result<AwgProfile>::failure("Config exceeds 1 MiB");
    std::string out;
    out.reserve(conf.size());
    while (!conf.empty()) {
        auto n = conf.find('$');
        if (n == std::string_view::npos) n = conf.size();
        auto part = conf.substr(0, n);
        if (n == 0) {
            n = 1;
            part = conf.substr(0, n);
            for (std::string_view token : {"${PRIMARY_DNS}", "$PRIMARY_DNS", "${SECONDARY_DNS}", "$SECONDARY_DNS"}) {
                if (!conf.starts_with(token)) continue;
                part = token.find("PRIMARY") != std::string_view::npos ? primary : secondary;
                n = token.size();
                break;
            }
        }
        if (part.size() > kMaxConfBytes - out.size()) {
            return Result<AwgProfile>::failure("DNS expansion exceeds 1 MiB");
        }
        out.append(part);
        conf.remove_prefix(n);
    }
    return parse_conf(out, opts);
}
bool conf_has_mtu(std::string_view text) noexcept {
    bool in_iface = false;
    for (std::size_t pos = 0; pos <= text.size();) {
        const std::size_t nl = text.find('\n', pos);
        auto line = (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
        const auto tr = trim_sv(line);
        if (!tr.empty() && tr.front() != '#' && tr.front() != ';') {
            if (const auto h = line.find('#'); h != std::string_view::npos) line = line.substr(0, h);
            const auto cl = trim_sv(line);
            if (cl.size() >= 2U && cl.front() == '[' && cl.back() == ']') in_iface = iequals(trim_sv(cl.substr(1U, cl.size() - 2U)), "Interface");
            else if (in_iface) if (const auto eq = cl.find('='); eq != std::string_view::npos && iequals(trim_sv(cl.substr(0, eq)), "MTU")) return true;
        }
        if (nl == std::string_view::npos) break;
        pos = nl + 1U;
    }
    return false;
}
std::optional<std::uint16_t> parse_mtu(std::string_view sv) noexcept {
    sv = trim_sv(sv);
    if (sv.empty()) return std::nullopt;
    std::uint32_t acc = 0;
    for (char c : sv) { if (c < '0' || c > '9') return std::nullopt; acc = acc * 10U + static_cast<std::uint32_t>(c - '0'); if (acc > 9000U) return std::nullopt; }
    return (acc >= 576U) ? std::optional<std::uint16_t>(static_cast<std::uint16_t>(acc)) : std::nullopt;
}
std::string default_section(std::string_view c) {
    if (c == "amnezia-awg" || c == "amnezia-awg2") return "awg";
    if (c == "amnezia-wireguard") return "wireguard";
    if (c == "amnezia-dns") return "dns";
    return c.starts_with("amnezia-") ? std::string(c.substr(8U)) : std::string("awg");
}
Result<AmneziaApiConfig> api_from_json(const JsonValue& val) {
    if (!val.is_object()) return Result<AmneziaApiConfig>::failure("'api_config' must be object");
    AmneziaApiConfig cfg;
    if (const auto* v = val.get("service_type")) cfg.service_type = v->as_string_lossy();
    if (const auto* v = val.get("service_protocol")) cfg.service_protocol = v->as_string_lossy();
    if (const auto* v = val.get("user_country_code")) cfg.user_country_code = v->as_string_lossy();
    if (const auto* v = val.get("server_country_code")) cfg.server_country_code = v->as_string_lossy();
    if (const auto* v = val.get("server_country_code_l10n")) cfg.server_country_code_l10n = v->as_string_lossy();
    if (const auto* v = val.get("server_country_name")) cfg.server_country_name = v->as_string_lossy();
    if (const auto* v = val.get("vpn_key")) cfg.vpn_key = v->as_string_lossy();
    if (const auto* sub = val.get("subscription"); sub && sub->is_object()) {
        if (const auto* ed = sub->get("end_date")) cfg.subscription_end_date = ed->as_string_lossy();
    } else if (const auto* ed = val.get("subscription_end_date")) cfg.subscription_end_date = ed->as_string_lossy();
    if (const auto* pk = val.get("public_key"); pk && pk->is_object()) {
        if (const auto* ea = pk->get("expires_at")) cfg.public_key_expires_at = ea->as_string_lossy();
    } else if (const auto* ea = val.get("public_key_expires_at")) cfg.public_key_expires_at = ea->as_string_lossy();
    std::int64_t iv = 0;
    if (const auto* v = val.get("active_device_count"); v && parse_int_lossy(*v, iv) && iv >= 0) cfg.active_device_count = static_cast<int>(iv);
    if (const auto* v = val.get("max_device_count"); v && parse_int_lossy(*v, iv) && iv >= 0) cfg.max_device_count = static_cast<int>(iv);
    if (const auto* v = val.get("subscription_expired_by_server")) (void)parse_bool_lossy(*v, cfg.subscription_expired_by_server);
    if (const auto* cs = val.get("available_countries")) {
        if (!cs->is_array()) return Result<AmneziaApiConfig>::failure("'available_countries' must be array");
        for (const auto& cv : std::get<JsonArray>(cs->data)) {
            if (!cv.is_object()) return Result<AmneziaApiConfig>::failure("country item must be object");
            AmneziaAvailableCountry c;
            if (const auto* v = cv.get("server_country_code")) c.server_country_code = v->as_string_lossy();
            if (const auto* v = cv.get("server_country_code_l10n")) c.server_country_code_l10n = v->as_string_lossy();
            if (const auto* v = cv.get("server_country_name")) c.server_country_name = v->as_string_lossy();
            if (const auto* ps = cv.get("available_protocols")) {
                if (!ps->is_array()) return Result<AmneziaApiConfig>::failure("'available_protocols' must be array");
                for (const auto& pv : std::get<JsonArray>(ps->data)) if (!pv.is_null()) c.available_protocols.push_back(pv.as_string_lossy());
            }
            cfg.available_countries.push_back(std::move(c));
        }
    }
    return Result<AmneziaApiConfig>::success(std::move(cfg));
}

}  // namespace

bool is_awg_or_wg_section(std::string_view sec) noexcept { return sec == "awg" || sec == "wireguard"; }

Result<SendPayloadSpec> send_payload_spec_from_json(const JsonValue& val) {
    if (!val.is_object()) return Result<SendPayloadSpec>::failure("send_payload entry must be object");
    const auto* ep = val.get("endpoint");
    if (!ep || !ep->is_string() || std::get<std::string>(ep->data).empty()) return Result<SendPayloadSpec>::failure("send_payload missing endpoint");
    SendPayloadSpec sp;
    sp.endpoint = std::get<std::string>(ep->data);
    if (const auto* pr = val.get("protocol")) {
        if (!pr->is_string()) return Result<SendPayloadSpec>::failure("send_payload protocol must be string");
        sp.protocol = lower_str(std::get<std::string>(pr->data));
    }
    if (const auto* tm = val.get("timeout_ms")) {
        if (!tm->is_int()) return Result<SendPayloadSpec>::failure("send_payload timeout_ms must be int");
        const auto iv = std::get<std::int64_t>(tm->data);
        if (iv < 0 || iv > static_cast<std::int64_t>(std::numeric_limits<std::uint32_t>::max())) return Result<SendPayloadSpec>::failure("timeout_ms out of range");
        sp.timeout_ms = static_cast<std::uint32_t>(iv);
    }
    if (const auto* pl = val.get("payload")) { if (!pl->is_string()) return Result<SendPayloadSpec>::failure("payload must be string"); sp.payload = std::get<std::string>(pl->data); }
    if (const auto* ex = val.get("expected_response")) { if (!ex->is_string()) return Result<SendPayloadSpec>::failure("expected_response must be string"); sp.expected_response = std::get<std::string>(ex->data); }
    return Result<SendPayloadSpec>::success(std::move(sp));
}

JsonValue send_payload_spec_to_json(const SendPayloadSpec& sp) {
    JsonObject o;
    JsonValue::set_key(o, "endpoint", JsonValue{sp.endpoint});
    JsonValue::set_key(o, "protocol", JsonValue{sp.protocol.empty() ? std::string("udp") : lower_str(sp.protocol)});
    JsonValue::set_key(o, "timeout_ms", JsonValue{static_cast<std::int64_t>(sp.timeout_ms)});
    JsonValue::set_key(o, "payload", JsonValue{sp.payload});
    JsonValue::set_key(o, "expected_response", JsonValue{sp.expected_response});
    return JsonValue{std::move(o)};
}

static std::string read_transport(const JsonValue& root, auto& rec) {
    std::int64_t iv = 0;
    if (const auto* sp = root.get("send_payload")) {
        if (!sp->is_array()) return std::string("'send_payload' must be array");
        rec.send_payload.clear();
        for (const auto& it : std::get<JsonArray>(sp->data)) {
            auto p = send_payload_spec_from_json(it); if (!p) return std::string(p.error);
            rec.send_payload.push_back(std::move(p.value));
        }
    }
    if (const auto* v = root.get("cascade_endpoint")) {
        if (!v->is_string()) return "invalid cascade_endpoint";
        rec.cascade_endpoint = std::get<std::string>(v->data);
    }
    if (const auto* v = root.get("cascade_port")) {
        if (!parse_int_lossy(*v, iv) || iv < 0 || iv > 65535) return std::string("invalid cascade_port");
        rec.cascade_port = static_cast<std::uint16_t>(iv);
    }
    return {};
}

Result<AwgProfile> parse_container_last_config(
    std::string_view last_config, std::string_view rec_dns1, std::string_view rec_dns2,
    const std::map<std::string, std::string>& extra_fields, const ParseOptions& opts) {
    auto extra = [&](const char* k) -> std::string {
        const auto it = extra_fields.find(k);
        return (it != extra_fields.end()) ? std::string(trim_sv(it->second)) : std::string{};
    };
    if (auto lc = parse_json_strict(last_config); lc && lc.value.is_object()) {
        const auto* cv = lc.value.get("config");
        if (!cv || !cv->is_string()) return Result<AwgProfile>::failure("last_config JSON missing string 'config'");
        std::string d1(trim_sv(rec_dns1)), d2(trim_sv(rec_dns2));
        if (d1.empty()) { if (const auto* v = lc.value.get("dns1")) d1 = std::string(trim_sv(v->as_string_lossy())); if (d1.empty()) d1 = extra("dns1"); }
        if (d2.empty()) { if (const auto* v = lc.value.get("dns2")) d2 = std::string(trim_sv(v->as_string_lossy())); if (d2.empty()) d2 = extra("dns2"); }
        const auto& raw_conf = std::get<std::string>(cv->data);
        const bool has_mtu = conf_has_mtu(raw_conf);
        auto parsed = parse_with_dns(raw_conf, d1, d2, opts);
        if (!parsed) return Result<AwgProfile>::failure("last_config.config: " + parsed.error);
        if (!has_mtu) {
            const std::string mr = lc.value.get("mtu") ? lc.value.get("mtu")->as_string_lossy() : extra("mtu");
            if (const auto m = parse_mtu(mr)) parsed.value.interface.mtu = *m;
        }
        auto json_or_extra = [&](const char* k) -> std::string {
            if (const auto* v = lc.value.get(k); v && !v->is_null()) {
                auto s = std::string(trim_sv(v->as_string_lossy()));
                if (!s.empty()) return s;
            }
            return extra(k);
        };
        auto parse_u16_str = [](std::string_view sv) -> std::optional<std::uint16_t> {
            sv = trim_sv(sv);
            if (sv.empty()) return std::nullopt;
            std::uint32_t acc = 0;
            for (char c : sv) { if (c < '0' || c > '9') return std::nullopt; acc = acc * 10U + static_cast<std::uint32_t>(c - '0'); if (acc > 65535U) return std::nullopt; }
            return static_cast<std::uint16_t>(acc);
        };
        bool merged_json = false;
        auto& iface = parsed.value.interface;
        auto fill_u16 = [&](const char* k, std::optional<std::uint16_t>& dst, int pad_idx = -1) {
            if (dst) return;
            if (const auto v = parse_u16_str(json_or_extra(k))) {
                dst = *v;
                if (pad_idx >= 0 && *v < 12U) iface.padding_below_min[static_cast<std::size_t>(pad_idx)] = true;
                merged_json = true;
            }
        };
        auto fill_hr = [&](const char* k, std::optional<Uint32Range>& dst) {
            if (dst) return;
            const auto s = json_or_extra(k);
            if (const auto r = s.empty() ? std::nullopt : Uint32Range::parse(s)) { dst = *r; merged_json = true; }
        };
        auto fill_str = [&](const char* k, std::optional<std::string>& dst) {
            if (dst) return;
            const auto s = json_or_extra(k);
            if (!s.empty()) { dst = s; merged_json = true; }
        };
        fill_u16("Jc", iface.jc); fill_u16("Jmin", iface.jmin); fill_u16("Jmax", iface.jmax);
        fill_u16("S1", iface.s1, 0); fill_u16("S2", iface.s2, 1); fill_u16("S3", iface.s3, 2); fill_u16("S4", iface.s4, 3);
        fill_hr("H1", iface.h1); fill_hr("H2", iface.h2); fill_hr("H3", iface.h3); fill_hr("H4", iface.h4);
        fill_str("I1", iface.i1); fill_str("I2", iface.i2); fill_str("I3", iface.i3); fill_str("I4", iface.i4); fill_str("I5", iface.i5);
        if (iface.addresses.empty()) {
            const auto cip = json_or_extra("client_ip");
            if (!cip.empty()) { iface.addresses.push_back(cip); merged_json = true; }
        }
        if (iface.dns.empty()) {
            if (!d1.empty()) { iface.dns.push_back(d1); merged_json = true; }
            if (!d2.empty()) { iface.dns.push_back(d2); merged_json = true; }
        }
        const auto spk = json_or_extra("server_pub_key");
        const auto psk = json_or_extra("psk_key");
        const auto hn = json_or_extra("hostName");
        const auto pt = json_or_extra("port");
        if (parsed.value.peers.empty() && !spk.empty()) {
            parsed.value.peers.emplace_back();
            parsed.value.peers.back().public_key = spk;
            merged_json = true;
        }
        if (!parsed.value.peers.empty()) {
            auto& peer = parsed.value.peers.front();
            if (peer.public_key.empty() && !spk.empty()) { peer.public_key = spk; merged_json = true; }
            if (!peer.preshared_key && !psk.empty()) { peer.preshared_key = psk; merged_json = true; }
            if (peer.endpoint.empty() && !hn.empty() && !pt.empty()) {
                peer.endpoint = (hn.find(':') != std::string::npos && hn.front() != '[') ? ("[" + hn + "]:" + pt) : (hn + ":" + pt);
                merged_json = true;
            }
        }
        if (auto error = read_transport(lc.value, parsed.value); !error.empty()) {
            return Result<AwgProfile>::failure(std::move(error));
        }
        if (merged_json) {
            for (const auto& e : validate_profile(parsed.value, opts)) {
                if (!opts.reject_packet_loss_combo && e.field == "RandomTrailers") continue;
                return Result<AwgProfile>::failure(e.field + ": " + e.message);
            }
        }
        return parsed;
    }
    const auto d1 = trim_sv(rec_dns1), d2 = trim_sv(rec_dns2);
    const bool has_mtu = conf_has_mtu(last_config);
    auto parsed = parse_with_dns(last_config, d1, d2, opts);
    if (parsed && !has_mtu) if (const auto m = parse_mtu(extra("mtu"))) parsed.value.interface.mtu = *m;
    return parsed;
}

Result<AmneziaServerRecord> server_record_from_json(const JsonValue& root) {
    if (!root.is_object()) return Result<AmneziaServerRecord>::failure("Server record must be object");
    AmneziaServerRecord rec;
    auto str_field = [&](const char* k, std::string& dst) { if (const auto* v = root.get(k)) dst = v->as_string_lossy(); };
    str_field("description", rec.description); str_field("name", rec.name);
    str_field("hostName", rec.host_name); str_field("userName", rec.user_name);
    str_field("password", rec.password); str_field("authMethod", rec.auth_method);
    str_field("keyPath", rec.key_path); str_field("proxyJump", rec.proxy_jump);
    str_field("pinnedHostKey", rec.pinned_host_key); str_field("defaultContainer", rec.default_container);
    str_field("dns1", rec.dns1); str_field("dns2", rec.dns2);
    if (const auto* v = root.get("crc"); v && !v->is_null()) rec.crc = v->as_string_lossy();
    std::int64_t iv = 0;
    if (const auto* v = root.get("format_version"); v && parse_int_lossy(*v, iv) && iv >= 0) rec.format_version = static_cast<int>(iv);
    if (const auto* v = root.get("config_version"); v && parse_int_lossy(*v, iv) && iv >= 0) rec.config_version = static_cast<int>(iv);
    if (const auto* v = root.get("nameOverriddenByUser")) (void)parse_bool_lossy(*v, rec.name_overridden_by_user);
    if (const auto* v = root.get("port"); v && parse_int_lossy(*v, iv) && iv >= 1 && iv <= 65535) rec.port = static_cast<std::uint16_t>(iv);
    if (const auto* cs = root.get("containers")) {
        if (!cs->is_array()) return Result<AmneziaServerRecord>::failure("'containers' must be array");
        for (const auto& cv : std::get<JsonArray>(cs->data)) {
            if (!cv.is_object()) continue;
            AmneziaContainerConfig cfg;
            if (const auto* cn = cv.get("container")) cfg.container = cn->as_string_lossy();
            std::string sec = default_section(cfg.container);
            const JsonValue* sobj = cv.get(sec);
            if (!sobj) for (const auto& [k, v] : std::get<JsonObject>(cv.data)) if (k != "container" && v.is_object()) { sec = k; sobj = &v; break; }
            cfg.config_section_name = sec;
            if (sobj && sobj->is_object()) {
                for (const auto& [k, v] : std::get<JsonObject>(sobj->data)) {
                    if (k == "port") cfg.port = v.as_string_lossy();
                    else if (k == "transport_proto") cfg.transport_proto = v.as_string_lossy();
                    else if (k == "last_config") {
                        if (v.is_string()) cfg.last_config = std::get<std::string>(v.data);
                        else if (v.is_object()) { std::ostringstream oss; serialize_json(oss, v, false, 0); cfg.last_config = oss.str(); }
                    } else if (!v.is_object() && !v.is_array() && !v.is_null()) cfg.extra_fields[k] = v.as_string_lossy();
                }
                if (is_awg_or_wg_section(sec) && !cfg.last_config.empty()) {
                    if (auto prof = parse_container_last_config(cfg.last_config, rec.dns1, rec.dns2, cfg.extra_fields, ParseOptions{}); prof) {
                        cfg.awg_profile = std::move(prof.value);
                    }
                }
            }
            rec.containers.push_back(std::move(cfg));
        }
    }
    if (auto error = read_transport(root, rec); !error.empty()) {
        return Result<AmneziaServerRecord>::failure(std::move(error));
    }
    if (const auto* ac = root.get("api_config")) {
        auto pac = api_from_json(*ac); if (!pac) return Result<AmneziaServerRecord>::failure(pac.error);
        rec.api_config = std::move(pac.value);
    }
    if (const auto* ad = root.get("auth_data")) {
        if (!ad->is_object()) return Result<AmneziaServerRecord>::failure("'auth_data' must be object");
        AmneziaAuthData auth;
        if (const auto* ak = ad->get("api_key")) auth.api_key = ak->as_string_lossy();
        rec.auth_data = std::move(auth);
    }
    return Result<AmneziaServerRecord>::success(std::move(rec));
}

}  // namespace awgcore::awg::detail
