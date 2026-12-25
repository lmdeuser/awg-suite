#include "codec_priv.hpp"
#include <sstream>

namespace awgcore::awg {
namespace {

using namespace detail;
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
bool ends_with_icase(std::string_view s, std::string_view suf) noexcept {
    return s.size() >= suf.size() && iequals(s.substr(s.size() - suf.size()), suf);
}
std::string strip_host(std::string_view ep) {
    if (ep.empty()) return {};
    if (ep.front() == '[') { const auto c = ep.find(']'); if (c != std::string_view::npos && c > 1U) return std::string(ep.substr(1U, c - 1U)); }
    const auto col = ep.rfind(':');
    return (col != std::string_view::npos) ? std::string(ep.substr(0, col)) : std::string(ep);
}
std::string strip_port(std::string_view ep) {
    if (ep.empty()) return {};
    if (ep.front() == '[') { const auto c = ep.find(']'); return (c != std::string_view::npos && c + 2U < ep.size() && ep[c + 1U] == ':') ? std::string(ep.substr(c + 2U)) : std::string{}; }
    const auto col = ep.rfind(':');
    return (col != std::string_view::npos && col + 1U < ep.size()) ? std::string(ep.substr(col + 1U)) : std::string{};
}
std::string def_sec(std::string_view c) {
    if (c == "amnezia-awg" || c == "amnezia-awg2") return "awg";
    if (c == "amnezia-wireguard") return "wireguard";
    if (c == "amnezia-dns") return "dns";
    return c.starts_with("amnezia-") ? std::string(c.substr(8U)) : std::string("awg");
}
JsonValue api_to_json(const AmneziaApiConfig& c) {
    JsonObject o;
    auto put = [&](const char* k, const std::string& v) { if (!v.empty()) JsonValue::set_key(o, k, JsonValue{v}); };
    put("service_type", c.service_type); put("service_protocol", c.service_protocol);
    put("user_country_code", c.user_country_code); put("server_country_code", c.server_country_code);
    put("server_country_code_l10n", c.server_country_code_l10n); put("server_country_name", c.server_country_name);
    put("vpn_key", c.vpn_key);
    if (!c.subscription_end_date.empty()) { JsonObject s; JsonValue::set_key(s, "end_date", JsonValue{c.subscription_end_date}); JsonValue::set_key(o, "subscription", JsonValue{std::move(s)}); }
    if (!c.public_key_expires_at.empty()) { JsonObject p; JsonValue::set_key(p, "expires_at", JsonValue{c.public_key_expires_at}); JsonValue::set_key(o, "public_key", JsonValue{std::move(p)}); }
    JsonValue::set_key(o, "active_device_count", JsonValue{static_cast<std::int64_t>(c.active_device_count)});
    JsonValue::set_key(o, "max_device_count", JsonValue{static_cast<std::int64_t>(c.max_device_count)});
    JsonValue::set_key(o, "subscription_expired_by_server", JsonValue{c.subscription_expired_by_server});
    if (!c.available_countries.empty()) {
        JsonArray carr;
        for (const auto& ac : c.available_countries) {
            JsonObject co;
            if (!ac.server_country_code.empty()) JsonValue::set_key(co, "server_country_code", JsonValue{ac.server_country_code});
            if (!ac.server_country_code_l10n.empty()) JsonValue::set_key(co, "server_country_code_l10n", JsonValue{ac.server_country_code_l10n});
            if (!ac.server_country_name.empty()) JsonValue::set_key(co, "server_country_name", JsonValue{ac.server_country_name});
            if (!ac.available_protocols.empty()) { JsonArray pa; for (const auto& pr : ac.available_protocols) pa.push_back(JsonValue{pr}); JsonValue::set_key(co, "available_protocols", JsonValue{std::move(pa)}); }
            carr.push_back(JsonValue{std::move(co)});
        }
        JsonValue::set_key(o, "available_countries", JsonValue{std::move(carr)});
    }
    return JsonValue{std::move(o)};
}

Result<std::string> substitute_priv_key(std::string_view text, std::string_view priv) {
    if (text.size() > kMaxJsonInputBytes) return Result<std::string>::failure("Config exceeds 4 MiB limit");
    std::string out;
    out.reserve(text.size());
    while (!text.empty()) {
        const auto pos = text.find('$');
        if (pos == std::string_view::npos) { out.append(text); break; }
        out.append(text.substr(0, pos));
        text.remove_prefix(pos);
        const std::size_t tok = text.starts_with("${WIREGUARD_CLIENT_PRIVATE_KEY}") ? 31U
                                : (text.starts_with("$WIREGUARD_CLIENT_PRIVATE_KEY") ? 29U : 0U);
        if (tok > 0U) {
            if (priv.empty()) return Result<std::string>::failure("Missing client private key for placeholder");
            if (priv.size() > kMaxJsonInputBytes - out.size()) return Result<std::string>::failure("Key expansion exceeds 4 MiB");
            out.append(priv);
            text.remove_prefix(tok);
        } else {
            out.push_back('$');
            text.remove_prefix(1U);
        }
    }
    return Result<std::string>::success(std::move(out));
}

}  // namespace

namespace detail {
static void put_transport(JsonObject& object, const auto& record) {
    if (!record.send_payload.empty()) {
        JsonArray sa; for (const auto& sp : record.send_payload) sa.push_back(send_payload_spec_to_json(sp));
        JsonValue::set_key(object, "send_payload", JsonValue{std::move(sa)});
    }
    if (!record.cascade_endpoint.empty()) JsonValue::set_key(object, "cascade_endpoint", JsonValue{record.cascade_endpoint});
    if (record.cascade_port > 0U) JsonValue::set_key(object, "cascade_port", JsonValue{static_cast<std::int64_t>(record.cascade_port)});
}

JsonValue server_record_to_json(const AmneziaServerRecord& rec) {
    JsonObject root;
    if (!rec.containers.empty()) {
        JsonArray carr;
        for (const auto& cfg : rec.containers) {
            JsonObject co, so;
            JsonValue::set_key(co, "container", JsonValue{cfg.container});
            const std::string sec = cfg.config_section_name.empty() ? def_sec(cfg.container) : cfg.config_section_name;
            for (const auto& [ek, ev] : cfg.extra_fields) JsonValue::set_key(so, ek, JsonValue{ev});
            if (!cfg.port.empty()) JsonValue::set_key(so, "port", JsonValue{cfg.port});
            if (!cfg.transport_proto.empty()) JsonValue::set_key(so, "transport_proto", JsonValue{cfg.transport_proto});
            std::string lc = cfg.last_config;
            if (cfg.awg_profile) {
                const auto& pr = *cfg.awg_profile; const auto& inf = pr.interface;
                auto u16 = [&](const char* k, const std::optional<std::uint16_t>& v) { if (v) JsonValue::set_key(so, k, JsonValue{std::to_string(*v)}); };
                auto hr = [&](const char* k, const std::optional<Uint32Range>& v) { if (v) JsonValue::set_key(so, k, JsonValue{v->to_string()}); };
                auto ss = [&](const char* k, const std::optional<std::string>& v) { if (v) JsonValue::set_key(so, k, JsonValue{*v}); };
                u16("Jc", inf.jc); u16("Jmin", inf.jmin); u16("Jmax", inf.jmax);
                u16("S1", inf.s1); u16("S2", inf.s2); u16("S3", inf.s3); u16("S4", inf.s4);
                hr("H1", inf.h1); hr("H2", inf.h2); hr("H3", inf.h3); hr("H4", inf.h4);
                ss("I1", inf.i1); ss("I2", inf.i2); ss("I3", inf.i3); ss("I4", inf.i4); ss("I5", inf.i5);
                if (inf.random_trailers.has_value()) JsonValue::set_key(so, "RandomTrailers", JsonValue{*inf.random_trailers ? "on" : "off"});
                if (inf.disable_cookies.has_value()) JsonValue::set_key(so, "DisableCookies", JsonValue{*inf.disable_cookies ? "on" : "off"});
                JsonObject lo;
                if (!cfg.last_config.empty()) put_transport(lo, pr);
                JsonValue::set_key(lo, "config", JsonValue{to_conf(pr)});
                if (!inf.private_key.empty()) JsonValue::set_key(lo, "client_priv_key", JsonValue{inf.private_key});
                if (!inf.addresses.empty()) JsonValue::set_key(lo, "client_ip", JsonValue{inf.addresses.front()});
                if (!pr.peers.empty()) {
                    const auto& peer = pr.peers.front();
                    JsonValue::set_key(lo, "server_pub_key", JsonValue{peer.public_key});
                    if (peer.preshared_key) JsonValue::set_key(lo, "psk_key", JsonValue{*peer.preshared_key});
                    if (!peer.endpoint.empty()) {
                        const auto h = strip_host(peer.endpoint), p = strip_port(peer.endpoint);
                        if (!h.empty() && !p.empty()) { JsonValue::set_key(lo, "hostName", JsonValue{h}); JsonValue::set_key(lo, "port", JsonValue{p}); }
                    }
                }
                JsonValue::set_key(lo, "mtu", JsonValue{std::to_string(inf.mtu)});
                std::ostringstream lss; serialize_json(lss, JsonValue{std::move(lo)}, false, 0); lc = lss.str();
            }
            if (!lc.empty()) JsonValue::set_key(so, "last_config", JsonValue{lc});
            JsonValue::set_key(co, sec, JsonValue{std::move(so)});
            carr.push_back(JsonValue{std::move(co)});
        }
        JsonValue::set_key(root, "containers", JsonValue{std::move(carr)});
    }
    auto put = [&](const char* k, const std::string& v) { if (!v.empty()) JsonValue::set_key(root, k, JsonValue{v}); };
    put("defaultContainer", rec.default_container); put("description", rec.description); put("name", rec.name);
    if (rec.format_version != 1 || rec.is_gateway_subscription()) JsonValue::set_key(root, "format_version", JsonValue{static_cast<std::int64_t>(rec.format_version)});
    if (rec.name_overridden_by_user || rec.is_gateway_subscription()) JsonValue::set_key(root, "nameOverriddenByUser", JsonValue{rec.name_overridden_by_user});
    if (rec.config_version != 0) JsonValue::set_key(root, "config_version", JsonValue{static_cast<std::int64_t>(rec.config_version)});
    put("crc", rec.crc); put("dns1", rec.dns1); put("dns2", rec.dns2); put("hostName", rec.host_name);
    if (rec.port > 0U) JsonValue::set_key(root, "port", JsonValue{static_cast<std::int64_t>(rec.port)});
    put("userName", rec.user_name); put("password", rec.password); put("authMethod", rec.auth_method);
    put("keyPath", rec.key_path); put("proxyJump", rec.proxy_jump); put("pinnedHostKey", rec.pinned_host_key);
    put_transport(root, rec);
    if (rec.api_config) JsonValue::set_key(root, "api_config", api_to_json(*rec.api_config));
    if (rec.auth_data) { JsonObject ao; JsonValue::set_key(ao, "api_key", JsonValue{rec.auth_data->api_key}); JsonValue::set_key(root, "auth_data", JsonValue{std::move(ao)}); }
    return JsonValue{std::move(root)};
}
}  // namespace detail

Result<std::vector<SendPayloadSpec>> parse_send_payload_json(std::string_view json_text) {
    auto root = parse_json_strict(json_text);
    if (!root) return Result<std::vector<SendPayloadSpec>>::failure(root.error);
    if (!root.value.is_array()) return Result<std::vector<SendPayloadSpec>>::failure("send_payload must be array");
    std::vector<SendPayloadSpec> out;
    for (const auto& it : std::get<JsonArray>(root.value.data)) {
        auto sp = send_payload_spec_from_json(it); if (!sp) return Result<std::vector<SendPayloadSpec>>::failure(sp.error);
        out.push_back(std::move(sp.value));
    }
    return Result<std::vector<SendPayloadSpec>>::success(std::move(out));
}
std::string serialize_send_payload_json(std::span<const SendPayloadSpec> specs) {
    JsonArray arr; for (const auto& sp : specs) arr.push_back(send_payload_spec_to_json(sp));
    std::ostringstream oss; serialize_json(oss, JsonValue{std::move(arr)}, false, 0); return oss.str();
}
Result<AmneziaServerRecord> parse_vpn_json(std::string_view json_text) {
    auto root = parse_json_strict(json_text);
    return root ? server_record_from_json(root.value) : Result<AmneziaServerRecord>::failure(root.error);
}
Result<std::string> export_vpn_json(const AmneziaServerRecord& record, bool pretty) {
    std::ostringstream oss; serialize_json(oss, server_record_to_json(record), pretty, 0);
    if (pretty) oss << '\n';
    return Result<std::string>::success(oss.str());
}
Result<AmneziaServerRecord> import_vpn_uri_or_json(std::string_view input) {
    const auto t = trim_sv(input);
    if (t.starts_with("vpn://")) { auto j = decode_vpn_uri(t); return j ? parse_vpn_json(j.value) : Result<AmneziaServerRecord>::failure(j.error); }
    if (!t.starts_with("{")) { if (auto j = decode_vpn_uri(t); j) return parse_vpn_json(j.value); }
    return parse_vpn_json(t);
}
Result<std::string> export_vpn_uri(const AmneziaServerRecord& record, bool v2_header) {
    auto j = export_vpn_json(record, false);
    return j ? encode_vpn_uri(j.value, v2_header) : j;
}
std::string recommended_amnezia_container(const AwgProfile& profile) {
    if (profile.detected_version() == ProtocolVersion::WireGuard10) return "amnezia-wireguard";
    return profile.requires_awg2_container() ? "amnezia-awg2" : "amnezia-awg";
}
Result<AwgProfile> extract_awg_profile(const AmneziaServerRecord& record, const ParseOptions& opts) {
    const AmneziaContainerConfig* chosen = nullptr; bool any_awg = false;
    for (const auto& c : record.containers) if (is_awg_or_wg_section(c.config_section_name)) {
        any_awg = true;
        if (!record.default_container.empty() && c.container == record.default_container && (!c.last_config.empty() || c.awg_profile)) { chosen = &c; break; }
    }
    if (!chosen) for (const auto& c : record.containers) if (is_awg_or_wg_section(c.config_section_name) && (c.awg_profile || !c.last_config.empty())) { chosen = &c; break; }
    if (!chosen) {
        if (record.is_gateway_subscription()) return Result<AwgProfile>::failure("Gateway API v2 record requires Gateway fetch");
        return Result<AwgProfile>::failure(any_awg ? "Container contains empty last_config" : "No AWG or WG client configuration found");
    }
    AwgProfile prof; std::vector<std::string> warns;
    if (!chosen->last_config.empty()) {
        auto parsed = parse_container_last_config(chosen->last_config, record.dns1, record.dns2, chosen->extra_fields, opts);
        if (!parsed) return parsed;
        prof = std::move(parsed.value); warns = std::move(parsed.warnings);
    } else prof = *chosen->awg_profile;
    if (prof.name.empty()) prof.name = !record.description.empty() ? record.description : record.name;
    if (!record.send_payload.empty()) prof.send_payload = record.send_payload;
    if (!record.cascade_endpoint.empty() || record.cascade_port > 0U) { prof.cascade_endpoint = record.cascade_endpoint; prof.cascade_port = record.cascade_port; }
    if (prof.interface.dns.empty()) {
        if (!trim_sv(record.dns1).empty()) prof.interface.dns.emplace_back(trim_sv(record.dns1));
        if (!trim_sv(record.dns2).empty()) prof.interface.dns.emplace_back(trim_sv(record.dns2));
    }
    for (const auto& e : validate_profile(prof, opts)) {
        if (!opts.reject_packet_loss_combo && e.field == "RandomTrailers") { if (warns.empty()) warns.push_back(e.message); continue; }
        return Result<AwgProfile>::failure(e.field + ": " + e.message);
    }
    return Result<AwgProfile>::success(std::move(prof), std::move(warns));
}
Result<AmneziaServerRecord> server_record_from_profile(const AwgProfile& profile, std::string_view description, std::string_view container_name) {
    const auto errs = validate_profile(profile, ParseOptions{});
    if (!errs.empty()) return Result<AmneziaServerRecord>::failure(errs.front().field + ": " + errs.front().message);
    AmneziaServerRecord rec;
    rec.description = description.empty() ? profile.name : std::string(description);
    rec.default_container = std::string(container_name);
    rec.send_payload = profile.send_payload; rec.cascade_endpoint = profile.cascade_endpoint; rec.cascade_port = profile.cascade_port;
    if (!profile.interface.dns.empty()) rec.dns1 = profile.interface.dns[0];
    if (profile.interface.dns.size() > 1U) rec.dns2 = profile.interface.dns[1];
    AmneziaContainerConfig cfg; cfg.container = std::string(container_name); cfg.config_section_name = def_sec(container_name);
    if (!profile.peers.empty() && !profile.peers.front().endpoint.empty()) {
        rec.host_name = strip_host(profile.peers.front().endpoint); cfg.port = strip_port(profile.peers.front().endpoint);
    }
    cfg.awg_profile = profile; rec.containers.push_back(std::move(cfg));
    return Result<AmneziaServerRecord>::success(std::move(rec));
}
Result<std::string> export_profile_vpn_uri(const AwgProfile& profile, std::string_view description) {
    auto rec = server_record_from_profile(profile, description, recommended_amnezia_container(profile));
    return rec ? export_vpn_uri(rec.value) : Result<std::string>::failure(rec.error);
}
Result<AwgProfile> import_profile_vpn_uri(std::string_view vpn_uri, const ParseOptions& opts) {
    auto rec = import_vpn_uri_or_json(vpn_uri);
    return rec ? extract_awg_profile(rec.value, opts) : Result<AwgProfile>::failure(rec.error);
}
Result<AmneziaBackup> parse_backup_json(std::string_view json_text) {
    auto root = parse_json_strict(json_text);
    if (!root) return Result<AmneziaBackup>::failure(root.error);
    if (!root.value.is_object()) return Result<AmneziaBackup>::failure("Backup JSON must be object");
    AmneziaBackup b;
    const JsonValue* lv = nullptr;
    if (const auto* so = root.value.get("Servers"); so && so->is_object()) {
        lv = so->get("serversList");
        if (const auto* dsi = so->get("defaultServerIndex"); dsi && dsi->is_int()) b.default_server_index = static_cast<int>(std::get<std::int64_t>(dsi->data));
    }
    if (!lv) lv = root.value.get("Servers/serversList");
    if (!lv) lv = root.value.get("serversList");
    if (!lv || !lv->is_array()) return Result<AmneziaBackup>::failure("Backup JSON missing Servers/serversList");
    if (const auto* dsi = root.value.get("Servers/defaultServerIndex"); dsi && dsi->is_int()) b.default_server_index = static_cast<int>(std::get<std::int64_t>(dsi->data));
    for (const auto& el : std::get<JsonArray>(lv->data)) {
        auto rec = server_record_from_json(el); if (!rec) return Result<AmneziaBackup>::failure("Invalid backup server: " + rec.error);
        b.servers.push_back(std::move(rec.value));
    }
    return Result<AmneziaBackup>::success(std::move(b));
}
Result<std::string> export_backup_json(const AmneziaBackup& backup, bool pretty) {
    JsonObject root, so; JsonArray arr;
    for (const auto& r : backup.servers) arr.push_back(server_record_to_json(r));
    JsonValue::set_key(so, "defaultServerIndex", JsonValue{static_cast<std::int64_t>(backup.default_server_index)});
    JsonValue::set_key(so, "serversList", JsonValue{std::move(arr)});
    JsonValue::set_key(root, "Servers", JsonValue{std::move(so)});
    std::ostringstream oss; serialize_json(oss, JsonValue{std::move(root)}, pretty, 0);
    if (pretty) oss << '\n';
    return Result<std::string>::success(oss.str());
}
Result<AwgProfile> import_profile_auto(std::string_view raw_content, std::string_view filename_hint, const ParseOptions& opts) {
    if (raw_content.starts_with("\xEF\xBB\xBF")) raw_content.remove_prefix(3U);
    if (raw_content.size() > kMaxJsonInputBytes) return Result<AwgProfile>::failure("Profile input exceeds 4 MiB limit");
    if (!is_valid_utf8(raw_content)) return Result<AwgProfile>::failure("Profile contains invalid UTF-8 or NUL");
    const auto trimmed = trim_sv(raw_content);
    if (trimmed.empty()) return Result<AwgProfile>::failure("Profile content is empty");
    const auto hint = trim_sv(filename_hint);
    if (trimmed.starts_with("vpn://")) return import_profile_vpn_uri(trimmed, opts);
    if (!trimmed.starts_with("{") && !trimmed.starts_with("[")) {
        if (auto dec = decode_vpn_uri(trimmed); dec) return import_profile_auto(dec.value, filename_hint, opts);
    }
    if (trimmed.starts_with("{") || (!trimmed.starts_with("[") && (ends_with_icase(hint, ".vpn") || ends_with_icase(hint, ".backup")))) {
        if (auto root = parse_json_strict(trimmed); root && root.value.is_object() &&
            (ends_with_icase(hint, ".backup") || root.value.get("Servers") || root.value.get("Servers/serversList") || root.value.get("serversList"))) {
            auto bk = parse_backup_json(trimmed);
            if (!bk) return Result<AwgProfile>::failure(bk.error);
            if (bk.value.servers.empty()) return Result<AwgProfile>::failure("Backup contains no servers");
            const std::size_t idx = (bk.value.default_server_index >= 0 && static_cast<std::size_t>(bk.value.default_server_index) < bk.value.servers.size())
                                        ? static_cast<std::size_t>(bk.value.default_server_index) : 0U;
            return extract_awg_profile(bk.value.servers[idx], opts);
        }
        if (auto root = parse_json_strict(trimmed); root && root.value.is_object() && !root.value.get("containers") && root.value.get("config")) {
            auto prof = parse_container_last_config(trimmed, "", "", {}, opts);
            if (prof && prof.value.name.empty()) {
                if (const auto* d = root.value.get("description")) prof.value.name = d->as_string_lossy();
                else if (const auto* n = root.value.get("name")) prof.value.name = n->as_string_lossy();
            }
            return prof;
        }
        auto rec = import_vpn_uri_or_json(trimmed);
        return rec ? extract_awg_profile(rec.value, opts) : Result<AwgProfile>::failure(rec.error);
    }
    return parse_conf(raw_content, opts);
}
Result<AwgProfile> import_qr_payload(std::string_view qr_text, const ParseOptions& opts) {
    return import_profile_auto(qr_text, "", opts);
}

Result<GatewayExtractedConfig> extract_gateway_response_config(
    std::string_view response_json, std::string_view client_private_key_b64,
    std::string_view primary_dns, std::string_view secondary_dns, const ParseOptions& opts) {
    auto has_ctl = [](std::string_view sv) noexcept {
        for (char c : sv) if (c == '\r' || c == '\n' || c == '\0') return true;
        return false;
    };
    if (has_ctl(client_private_key_b64) || has_ctl(primary_dns) || has_ctl(secondary_dns)) {
        return Result<GatewayExtractedConfig>::failure("Control character rejected in key or DNS");
    }
    const auto priv = trim_sv(client_private_key_b64), d1_arg = trim_sv(primary_dns), d2_arg = trim_sv(secondary_dns);
    if (!priv.empty() && !is_valid_wg_key_base64(priv)) return Result<GatewayExtractedConfig>::failure("Invalid client private key");
    if ((!d1_arg.empty() && !is_valid_ip_literal(d1_arg)) || (!d2_arg.empty() && !is_valid_ip_literal(d2_arg))) {
        return Result<GatewayExtractedConfig>::failure("Invalid DNS placeholder value");
    }
    auto resp = parse_json_strict(response_json);
    if (!resp || !resp.value.is_object()) return Result<GatewayExtractedConfig>::failure(resp ? "Response must be JSON object" : resp.error);
    GatewayExtractedConfig out;
    auto read_expires_at = [](const JsonValue& obj) -> std::string {
        if (!obj.is_object()) return {};
        if (const auto* pk = obj.get("public_key"); pk && pk->is_object()) {
            if (const auto* ea = pk->get("expires_at"); ea && !ea->is_null()) {
                auto s = std::string(trim_sv(ea->as_string_lossy()));
                if (!s.empty()) return s;
            }
        }
        if (const auto* ac = obj.get("api_config"); ac && ac->is_object()) {
            if (const auto* pk = ac->get("public_key"); pk && pk->is_object()) {
                if (const auto* ea = pk->get("expires_at"); ea && !ea->is_null()) {
                    auto s = std::string(trim_sv(ea->as_string_lossy()));
                    if (!s.empty()) return s;
                }
            }
        }
        if (const auto* ea = obj.get("public_key_expires_at"); ea && !ea->is_null()) {
            return std::string(trim_sv(ea->as_string_lossy()));
        }
        return {};
    };
    out.expires_at = read_expires_at(resp.value);
    if (const auto* si = resp.value.get("service_info"); si && !si->is_null()) {
        std::ostringstream oss; serialize_json(oss, *si, false, 0); out.service_info_json = oss.str();
    }
    const auto* cfg_val = resp.value.get("config");
    if (!cfg_val || !cfg_val->is_string()) return Result<GatewayExtractedConfig>::failure("Gateway response missing string 'config'");
    const auto cfg_sv = trim_sv(std::get<std::string>(cfg_val->data));
    if (cfg_sv.empty()) return Result<GatewayExtractedConfig>::failure("Gateway response 'config' is empty");
    std::string payload;
    if (cfg_sv.starts_with("vpn://")) {
        auto dec = decode_vpn_uri(cfg_sv); if (!dec) return Result<GatewayExtractedConfig>::failure(dec.error);
        payload = std::move(dec.value);
    } else if (cfg_sv.starts_with("{") || cfg_sv.starts_with("[")) {
        payload.assign(cfg_sv);
    } else if (auto dec = decode_vpn_uri(cfg_sv); dec) {
        payload = std::move(dec.value);
    } else if (cfg_sv.find("[Interface]") != std::string_view::npos) {
        payload.assign(cfg_sv);
    } else {
        return Result<GatewayExtractedConfig>::failure(dec.error);
    }
    AwgProfile prof;
    std::string eff_d1(d1_arg), eff_d2(d2_arg);
    if (auto pj = parse_json_strict(trim_sv(payload)); pj && pj.value.is_object() && pj.value.get("containers")) {
        if (out.expires_at.empty()) out.expires_at = read_expires_at(pj.value);
        auto rec = server_record_from_json(pj.value);
        if (!rec) return Result<GatewayExtractedConfig>::failure(rec.error);
        if (!eff_d1.empty()) rec.value.dns1 = eff_d1; else eff_d1 = rec.value.dns1;
        if (!eff_d2.empty()) rec.value.dns2 = eff_d2; else eff_d2 = rec.value.dns2;
        for (auto& c : rec.value.containers) if (is_awg_or_wg_section(c.config_section_name) && !c.last_config.empty()) {
            auto sub = substitute_priv_key(c.last_config, priv);
            if (!sub) return Result<GatewayExtractedConfig>::failure(sub.error);
            c.last_config = std::move(sub.value); c.awg_profile.reset();
        }
        auto ex = extract_awg_profile(rec.value, opts);
        if (!ex) return Result<GatewayExtractedConfig>::failure(ex.error);
        prof = std::move(ex.value);
        out.host_name = rec.value.host_name; out.description = rec.value.description;
        out.server_name = !rec.value.name.empty() ? rec.value.name : rec.value.description;
    } else {
        if (pj && pj.value.is_object() && pj.value.get("config")) {
            if (out.expires_at.empty()) out.expires_at = read_expires_at(pj.value);
            if (eff_d1.empty()) if (const auto* v = pj.value.get("dns1")) eff_d1 = std::string(trim_sv(v->as_string_lossy()));
            if (eff_d2.empty()) if (const auto* v = pj.value.get("dns2")) eff_d2 = std::string(trim_sv(v->as_string_lossy()));
            if (const auto* v = pj.value.get("hostName")) out.host_name = v->as_string_lossy();
            if (const auto* v = pj.value.get("description")) out.description = v->as_string_lossy();
            if (const auto* v = pj.value.get("name")) out.server_name = v->as_string_lossy();
        }
        auto sub = substitute_priv_key(payload, priv);
        if (!sub) return Result<GatewayExtractedConfig>::failure(sub.error);
        auto parsed = parse_container_last_config(sub.value, eff_d1, eff_d2, {}, opts);
        if (!parsed) return Result<GatewayExtractedConfig>::failure(parsed.error);
        prof = std::move(parsed.value);
    }
    if (prof.interface.dns.empty()) {
        if (!eff_d1.empty()) prof.interface.dns.push_back(eff_d1);
        if (!eff_d2.empty()) prof.interface.dns.push_back(eff_d2);
    }
    bool merged_transport = false;
    if (prof.send_payload.empty()) {
        if (const auto* sp = resp.value.get("send_payload"); sp && sp->is_array()) {
            for (const auto& it : std::get<JsonArray>(sp->data)) {
                auto p = send_payload_spec_from_json(it);
                if (!p) return Result<GatewayExtractedConfig>::failure(p.error);
                prof.send_payload.push_back(std::move(p.value));
            }
            merged_transport = !prof.send_payload.empty();
        }
    }
    if (prof.cascade_endpoint.empty() && prof.cascade_port == 0U) {
        if (const auto* ce = resp.value.get("cascade_endpoint"); ce && ce->is_string()) {
            prof.cascade_endpoint = std::string(trim_sv(std::get<std::string>(ce->data)));
            merged_transport = true;
        }
        if (const auto* cp = resp.value.get("cascade_port"); cp && !cp->is_null()) {
            std::string cps = cp->as_string_lossy();
            const auto sv = trim_sv(cps);
            if (!sv.empty()) {
                std::uint32_t acc = 0; bool ok_p = true;
                for (char ch : sv) { if (ch < '0' || ch > '9') { ok_p = false; break; } acc = acc * 10U + static_cast<std::uint32_t>(ch - '0'); if (acc > 65535U) { ok_p = false; break; } }
                if (!ok_p) return Result<GatewayExtractedConfig>::failure("invalid cascade_port");
                prof.cascade_port = static_cast<std::uint16_t>(acc);
                merged_transport = true;
            }
        }
    }
    if (merged_transport) {
        for (const auto& e : validate_profile(prof, opts)) {
            if (!opts.reject_packet_loss_combo && e.field == "RandomTrailers") continue;
            return Result<GatewayExtractedConfig>::failure(e.field + ": " + e.message);
        }
    }
    auto uapi = to_awg_device_uapi(prof);
    if (!uapi) return Result<GatewayExtractedConfig>::failure(uapi.error);
    out.raw_conf = to_conf(prof); out.uapi_config = serialize_uapi(uapi.value);
    out.dns1 = prof.interface.dns.size() >= 1U ? prof.interface.dns[0] : eff_d1;
    out.dns2 = prof.interface.dns.size() >= 2U ? prof.interface.dns[1] : eff_d2;
    if (out.host_name.empty() && !prof.peers.empty()) out.host_name = strip_host(prof.peers.front().endpoint);
    if (out.server_name.empty()) out.server_name = !out.description.empty() ? out.description : prof.name;
    return Result<GatewayExtractedConfig>::success(std::move(out));
}

Result<std::string> build_premium_v2_vpn_key(
    std::string_view name,
    std::string_view description,
    std::string_view service_type,
    std::string_view service_protocol,
    std::string_view user_country_code,
    std::string_view api_key) {
    for (std::string_view sv : {name, description, service_type, service_protocol, user_country_code, api_key}) {
        if (!is_valid_utf8(sv)) return Result<std::string>::failure("Invalid UTF-8 in premium v2 key field");
    }
    if (trim_sv(api_key).empty()) return Result<std::string>::failure("api_key must not be empty");
    JsonObject api_obj, auth_obj, root_obj;
    JsonValue::set_key(api_obj, "service_type", JsonValue{std::string(service_type)});
    JsonValue::set_key(api_obj, "service_protocol", JsonValue{std::string(service_protocol)});
    JsonValue::set_key(api_obj, "user_country_code", JsonValue{std::string(user_country_code)});
    JsonValue::set_key(auth_obj, "api_key", JsonValue{std::string(api_key)});
    JsonValue::set_key(root_obj, "name", JsonValue{std::string(name)});
    JsonValue::set_key(root_obj, "description", JsonValue{std::string(description)});
    JsonValue::set_key(root_obj, "config_version", JsonValue{static_cast<std::int64_t>(2)});
    JsonValue::set_key(root_obj, "api_config", JsonValue{std::move(api_obj)});
    JsonValue::set_key(root_obj, "auth_data", JsonValue{std::move(auth_obj)});
    std::ostringstream oss;
    serialize_json(oss, JsonValue{std::move(root_obj)}, false, 0);
    return encode_vpn_uri_v2(oss.str());
}

}  // namespace awgcore::awg
