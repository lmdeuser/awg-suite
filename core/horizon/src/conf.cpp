#include "horizon/probe.hpp"
#include <arpa/inet.h>
#include <cctype>
#include <charconv>
#include "util.hpp"

namespace awgcore::horizon {
namespace {

std::optional<std::string> normalize_domain(std::string_view raw, bool require_multi_label) {
    raw = detail::trim_ws(raw);
    while (!raw.empty() && raw.back() == '.') {
        raw.remove_suffix(1);
    }
    if (raw.empty() || raw.size() > 253 || detail::normalize_ip(raw).has_value()) {
        return std::nullopt;
    }
    std::string out;
    std::size_t labels = 0;
    std::size_t pos = 0;
    std::size_t last_start = 0;
    while (pos <= raw.size()) {
        const std::size_t dot = raw.find('.', pos);
        const std::size_t end = (dot == std::string_view::npos) ? raw.size() : dot;
        const std::size_t len = end - pos;
        if (len == 0 || len > 63 || raw[pos] == '-' || raw[end - 1] == '-') {
            return std::nullopt;
        }
        if (!out.empty()) {
            out.push_back('.');
        }
        last_start = out.size();
        for (std::size_t i = pos; i < end; ++i) {
            const unsigned char c = static_cast<unsigned char>(
                std::tolower(static_cast<unsigned char>(raw[i])));
            const bool valid = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
            if (!valid) {
                return std::nullopt;
            }
            out.push_back(static_cast<char>(c));
        }
        ++labels;
        if (dot == std::string_view::npos) {
            break;
        }
        pos = dot + 1;
    }
    if ((require_multi_label && labels < 2) ||
        !(out[last_start] >= 'a' && out[last_start] <= 'z')) {
        return std::nullopt;
    }
    return out;
}

}  // namespace

HorizonConfResult parse_horizon_conf(std::string_view text, std::string_view default_name) {
    HorizonConfResult res;
    res.profile.name = default_name.empty() ? "home" : std::string(default_name);

    std::string raw_subnets;
    std::string raw_gw;
    std::string raw_host;
    std::string raw_port = "443";
    std::string raw_pins;
    std::string raw_zone = "home.arpa";
    std::string raw_dns;
    std::string raw_standby = "true";
    std::string raw_sni;

    auto fail = [&](std::string msg) {
        res.ok = false;
        res.error = std::move(msg);
        return res;
    };

    std::size_t pos = 0;
    std::size_t line_no = 0;
    while (pos < text.size()) {
        const std::size_t nl = text.find('\n', pos);
        const std::string_view raw_line = (nl == std::string_view::npos)
            ? text.substr(pos)
            : text.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? text.size() : nl + 1;
        ++line_no;

        const std::string_view line = detail::trim_ws(raw_line);
        if (line.empty() || line.front() == '#' || line.front() == '[') {
            continue;
        }
        const std::size_t eq = line.find('=');
        if (eq == std::string_view::npos) {
            return fail("horizon conf line " + std::to_string(line_no) + ": expected key = value");
        }
        const std::string key = detail::lower_str(detail::trim_ws(line.substr(0, eq)));
        std::string_view val = detail::trim_ws(line.substr(eq + 1));
        if (val.size() >= 2 &&
            ((val.front() == '"' && val.back() == '"') ||
             (val.front() == '\'' && val.back() == '\''))) {
            val = val.substr(1, val.size() - 2);
        }

        if (key == "name" && !val.empty()) {
            res.profile.name = std::string(val);
        } else if (key == "subnets" || key == "subnet") {
            raw_subnets = std::string(val);
        } else if (key == "gateway") {
            raw_gw = std::string(val);
        } else if (key == "tls_host") {
            raw_host = std::string(val);
        } else if (key == "tls_port") {
            raw_port = std::string(val);
        } else if (key == "spki_sha256") {
            raw_pins = std::string(val);
        } else if (key == "local_zone") {
            raw_zone = std::string(val);
        } else if (key == "local_dns_servers" || key == "local_dns") {
            raw_dns = std::string(val);
        } else if (key == "standby_vpn") {
            raw_standby = std::string(val);
        } else if (key == "tls_server_name") {
            raw_sni = std::string(val);
        } else {
            return fail("horizon conf line " + std::to_string(line_no) + ": unknown key '" + key + "'");
        }
    }

    for (std::string_view tok : detail::split_list(raw_subnets)) {
        auto cidr = detail::normalize_cidr(tok);
        if (!cidr) {
            return fail("invalid subnet");
        }
        res.profile.subnets.push_back(std::move(*cidr));
    }

    const std::string gw_low = detail::lower_str(detail::trim_ws(raw_gw));
    if (gw_low.empty() || gw_low == "auto") {
        res.profile.gateway.clear();
    } else if (auto gw = detail::normalize_ip(raw_gw)) {
        res.profile.gateway = std::move(*gw);
    } else {
        return fail("invalid gateway");
    }

    const std::string host_low = detail::lower_str(detail::trim_ws(raw_host));
    if (host_low.empty() || host_low == "auto") {
        res.profile.tls_host.clear();
    } else if (auto h = detail::normalize_ip(raw_host)) {
        res.profile.tls_host = std::move(*h);
    } else if (auto d = normalize_domain(raw_host, false)) {
        res.profile.tls_host = std::move(*d);
    } else {
        return fail("invalid tls_host");
    }

    int port_val = 0;
    const auto [ptr, ec] = std::from_chars(
        raw_port.data(), raw_port.data() + raw_port.size(), port_val, 10);
    if (raw_port.empty() || ec != std::errc{} || ptr != raw_port.data() + raw_port.size() ||
        port_val < 1 || port_val > 65535) {
        return fail("invalid tls_port");
    }
    res.profile.tls_port = static_cast<std::uint16_t>(port_val);

    for (std::string_view tok : detail::split_list(raw_pins)) {
        auto pin = normalize_spki_pin(tok);
        if (!pin) {
            return fail("invalid spki_sha256 pin");
        }
        res.profile.spki_sha256.push_back(std::move(*pin));
    }
    if (res.profile.spki_sha256.empty()) {
        return fail("spki_sha256 pin is required");
    }

    auto zone = normalize_domain(raw_zone, false);
    if (!zone || *zone == "localhost" || zone->ends_with(".localhost")) {
        return fail("invalid local_zone");
    }
    res.profile.local_zone = std::move(*zone);

    for (std::string_view tok : detail::split_list(raw_dns)) {
        const std::size_t cut = tok.find_first_of("@#");
        auto ip = detail::normalize_ip(cut == std::string_view::npos ? tok : tok.substr(0, cut));
        if (!ip || *ip == "0.0.0.0" || ip->starts_with("127.") || *ip == "::" || *ip == "::1") {
            return fail("invalid local_dns_servers");
        }
        res.profile.local_dns_servers.emplace_back(tok);
    }

    const std::string sb = detail::lower_str(detail::trim_ws(raw_standby));
    if (sb == "1" || sb == "true" || sb == "yes" || sb == "on") {
        res.profile.standby_vpn = true;
    } else if (sb == "0" || sb == "false" || sb == "no" || sb == "off") {
        res.profile.standby_vpn = false;
    } else {
        return fail("invalid standby_vpn boolean");
    }

    if (!raw_sni.empty()) {
        auto sni = normalize_domain(raw_sni, true);
        if (!sni) {
            return fail("invalid tls_server_name");
        }
        res.profile.tls_server_name = std::move(*sni);
    }

    res.ok = true;
    return res;
}

}  // namespace awgcore::horizon
