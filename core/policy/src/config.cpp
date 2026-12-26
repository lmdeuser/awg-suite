#include "policy/config.hpp"
#include "parse_util.hpp"

namespace awgcore::policy {
namespace {

bool is_valid_ru_feed_url(std::string_view url) {
    if (!url.starts_with("https://") || detail::has_ws_or_ctrl(url)) {
        return false;
    }
    const std::string_view rest = url.substr(8);
    const std::size_t slash = rest.find('/');
    const std::string_view authority = (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
    if (authority.empty() || authority.find('@') != std::string_view::npos) {
        return false;
    }
    const std::size_t colon = authority.find(':');
    const std::string_view host_sv = (colon == std::string_view::npos) ? authority : authority.substr(0, colon);
    if (colon != std::string_view::npos && authority.substr(colon + 1) != "443") {
        return false;
    }
    const std::string host = detail::lower_ascii(host_sv);
    return host == "www.ipdeny.com" || host == "ipdeny.com";
}

bool is_valid_ifname(std::string_view v) noexcept {
    if (v.empty() || v.size() > 15 || v == "." || v == "..") {
        return false;
    }
    if (!std::isalnum(static_cast<unsigned char>(v.front()))) {
        return false;
    }
    return std::all_of(v.begin(), v.end(), [](unsigned char c) {
        return std::isalnum(c) || c == '_' || c == '.' || c == '-';
    });
}

bool* lookup_bool_field(PolicyConfig& cfg, std::string_view key) noexcept {
    if (key == "kill_switch") return &cfg.kill_switch;
    if (key == "auto_home_horizon") return &cfg.auto_home_horizon;
    if (key == "ru_bypass_enabled") return &cfg.ru_bypass_enabled;
    if (key == "ru_tld_bypass") return &cfg.ru_tld_bypass;
    if (key == "dot_enabled") return &cfg.dot_enabled;
    if (key == "block_wan_plaintext_dns") return &cfg.block_wan_plaintext_dns;
    if (key == "disable_ipv6") return &cfg.disable_ipv6;
    if (key == "enforce_local_dns") return &cfg.enforce_local_dns;
    if (key == "block_client_doh") return &cfg.block_client_doh;
    if (key == "adblock_enabled") return &cfg.adblock_enabled;
    if (key == "always_on_required") return &cfg.always_on_required;
    if (key == "fake_gps") return &cfg.fake_gps;
    return nullptr;
}

bool parse_adblock_lists(std::string_view value, std::vector<std::string>& out, std::string& err) {
    const auto toks = detail::split_tokens(value);
    if (toks.size() > 16) {
        err = "adblock_lists allows at most 16 sources";
        return false;
    }
    out.clear();
    for (std::string_view t : toks) {
        if (detail::has_ws_or_ctrl(t)) {
            err = "invalid adblock list source";
            return false;
        }
        if (t.starts_with("https://")) {
            const std::size_t slash = t.find('/', 8);
            const std::string_view auth = (slash == std::string_view::npos)
                ? t.substr(8)
                : t.substr(8, slash - 8);
            if (auth.empty() || auth.find('@') != std::string_view::npos) {
                err = "invalid adblock list URL";
                return false;
            }
        } else if (!t.starts_with("/") || t.find("..") != std::string_view::npos) {
            err = "adblock list source must be https:// or absolute path";
            return false;
        }
        out.emplace_back(t);
    }
    return true;
}

}  // namespace

PolicyConfigResult parse_policy_conf(std::string_view text) {
    PolicyConfigResult res;
    static constexpr std::string_view kDefaultUpstreams[] = {
        "1.1.1.1@853#cloudflare-dns.com",
        "1.0.0.1@853#cloudflare-dns.com",
        "9.9.9.9@853#dns.quad9.net",
        "149.112.112.112@853#dns.quad9.net",
    };
    for (std::string_view u : kDefaultUpstreams) {
        if (auto parsed = parse_upstream_spec(u)) {
            res.config.root_dot_upstreams.push_back(std::move(*parsed));
        }
    }

    auto fail = [&](std::size_t line_no, std::string msg) {
        res.ok = false;
        res.error = "policy.conf line " + std::to_string(line_no) + ": " + msg;
        return res;
    };

    std::size_t pos = 0;
    std::size_t line_no = 0;
    while (pos < text.size()) {
        const std::size_t nl = text.find('\n', pos);
        const std::string_view raw = (nl == std::string_view::npos)
            ? text.substr(pos)
            : text.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? text.size() : nl + 1;
        ++line_no;

        const std::string_view line = detail::trim_ws(raw);
        if (line.empty() || line.front() == '#' || line.front() == '[') {
            continue;
        }
        const std::size_t eq = line.find('=');
        if (eq == std::string_view::npos) {
            return fail(line_no, "expected key = value");
        }
        const std::string k = detail::lower_ascii(detail::trim_ws(line.substr(0, eq)));
        std::string_view v = detail::trim_ws(line.substr(eq + 1));
        if (v.size() >= 2 &&
            ((v.front() == '"' && v.back() == '"') || (v.front() == '\'' && v.back() == '\''))) {
            v = v.substr(1, v.size() - 2);
        }

        if (bool* field = lookup_bool_field(res.config, k)) {
            if (!detail::parse_bool_token(v, *field)) {
                return fail(line_no, "invalid boolean value");
            }
        } else if (k == "default_mode") {
            const std::string low = detail::lower_ascii(v);
            if (low != "vpn" && low != "direct") {
                return fail(line_no, "default_mode must be vpn or direct");
            }
            res.config.default_mode = low;
        } else if (k == "unbound_user") {
            auto u = validate_unbound_user(v);
            if (!u) {
                return fail(line_no, "invalid unbound_user");
            }
            res.config.unbound_user = std::move(*u);
        } else if (k == "mss_clamp") {
            if (!detail::parse_int_range(v, 576, 1460, res.config.mss_clamp)) {
                return fail(line_no, "mss_clamp must be 576..1460");
            }
        } else if (k == "mtu") {
            if (!detail::parse_int_range(v, 576, 9000, res.config.mtu)) {
                return fail(line_no, "mtu must be 576..9000");
            }
        } else if (k == "tether_mode") {
            const std::string low = detail::lower_ascii(v);
            if (low != "off" && low != "dns" && low != "full") {
                return fail(line_no, "invalid tether_mode");
            }
            res.config.tether_mode = low;
        } else if (k == "vpn_interface") {
            if (!is_valid_ifname(v)) {
                return fail(line_no, "invalid vpn_interface");
            }
            res.config.vpn_interface = std::string(v);
        } else if (k == "ru_feed_url") {
            if (!is_valid_ru_feed_url(v)) {
                return fail(line_no, "ru_feed_url host is not allowlisted");
            }
            res.config.ru_feed_url = std::string(v);
        } else if (k == "adblock_allowlist") {
            if (!v.empty() && (v.front() != '/' || detail::has_ws_or_ctrl(v))) {
                return fail(line_no, "invalid adblock_allowlist");
            }
            res.config.adblock_allowlist = std::string(v);
        } else if (k == "trusted_ssids") {
            res.config.trusted_ssids.clear();
            for (std::string_view tok : detail::split_tokens(v)) {
                res.config.trusted_ssids.emplace_back(tok);
            }
        } else if (k == "adblock_lists") {
            std::string err;
            if (!parse_adblock_lists(v, res.config.adblock_lists, err)) {
                return fail(line_no, err);
            }
        } else if (k == "root_dot_upstreams") {
            const auto toks = detail::split_tokens(v);
            if (toks.empty() || toks.size() > 8) {
                return fail(line_no, "root_dot_upstreams requires 1-8 items");
            }
            res.config.root_dot_upstreams.clear();
            for (std::string_view tok : toks) {
                auto parsed = parse_upstream_spec(tok);
                if (!parsed) {
                    return fail(line_no, "invalid root_dot_upstreams entry");
                }
                res.config.root_dot_upstreams.push_back(std::move(*parsed));
            }
        }
    }

    res.ok = true;
    return res;
}

}  // namespace awgcore::policy
