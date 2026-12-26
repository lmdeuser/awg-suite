#include "filter/https_proxy.hpp"
#include <algorithm>
#include <cctype>
#include <unordered_set>

namespace awgcore::filter {
namespace {

std::string lower_ascii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (unsigned char c : sv) out.push_back(static_cast<char>(std::tolower(c)));
    return out;
}

std::string_view trim_ws(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) sv.remove_prefix(1);
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) sv.remove_suffix(1);
    return sv;
}

std::string normalize_host(std::string_view sv) {
    sv = trim_ws(sv);
    if (const std::size_t col = sv.find(':'); col != std::string_view::npos) sv = sv.substr(0U, col);
    while (!sv.empty() && sv.back() == '.') sv.remove_suffix(1);
    return lower_ascii(sv);
}

bool suffix_match(std::string_view host, std::string_view dom) noexcept {
    return !dom.empty() && host.ends_with(dom) &&
           (host.size() == dom.size() || host[host.size() - dom.size() - 1U] == '.');
}

bool match_url_rule(const UrlRule& r, std::string_view host, std::string_view path) noexcept {
    if (!r.domain.empty() && !suffix_match(host, r.domain)) return false;
    if (r.path_prefix.empty()) return true;
    if (!path.starts_with(r.path_prefix)) return false;
    return path.size() == r.path_prefix.size() ||
           r.path_prefix.back() == '/' ||
           path[r.path_prefix.size()] == '/' ||
           path[r.path_prefix.size()] == '?' ||
           path[r.path_prefix.size()] == '&';
}

bool cosmetic_applies_to_host(const CosmeticRule& r, std::string_view host) noexcept {
    for (const auto& ex : r.exclude_domains) {
        if (suffix_match(host, ex)) return false;
    }
    if (r.include_domains.empty()) return true;
    for (const auto& inc : r.include_domains) {
        if (suffix_match(host, inc)) return true;
    }
    return false;
}

bool is_tag_delim(char c) noexcept {
    return c == '>' || c == '/' || c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool match_tag_ci(std::string_view low, std::size_t pos, std::string_view tag) noexcept {
    if (pos + tag.size() > low.size()) return false;
    if (low.substr(pos, tag.size()) != tag) return false;
    return (pos + tag.size() == low.size()) || is_tag_delim(low[pos + tag.size()]);
}

std::size_t skip_tag_close(std::string_view html, std::size_t pos) noexcept {
    char quote = '\0';
    while (pos < html.size()) {
        const char c = html[pos++];
        if (quote != '\0') {
            if (c == quote) quote = '\0';
        } else if (c == '\'' || c == '"') {
            quote = c;
        } else if (c == '>') {
            return pos;
        }
    }
    return html.size();
}

std::size_t find_safe_style_insertion_point(std::string_view html) {
    const std::string low = lower_ascii(html);
    std::size_t body_pos = std::string_view::npos;
    for (std::size_t i = 0; i < low.size();) {
        if (low[i] != '<') { ++i; continue; }
        if (low.substr(i, 4U) == "<!--") {
            const std::size_t end = low.find("-->", i + 4U);
            i = (end == std::string::npos) ? low.size() : (end + 3U);
            continue;
        }
        if (match_tag_ci(low, i, "</head")) {
            return i;
        }
        if (body_pos == std::string_view::npos && match_tag_ci(low, i, "</body")) {
            body_pos = i;
        }
        const char* raw_end = nullptr;
        if (match_tag_ci(low, i, "<script")) raw_end = "</script";
        else if (match_tag_ci(low, i, "<style")) raw_end = "</style";
        else if (match_tag_ci(low, i, "<textarea")) raw_end = "</textarea";
        else if (match_tag_ci(low, i, "<title")) raw_end = "</title";
        i = skip_tag_close(html, i + 1U);
        if (raw_end) {
            const std::string_view close_tok(raw_end);
            std::size_t search = i;
            bool found = false;
            while (search < low.size()) {
                const std::size_t p = low.find(close_tok, search);
                if (p == std::string::npos) break;
                if (p + close_tok.size() == low.size() || is_tag_delim(low[p + close_tok.size()])) {
                    i = skip_tag_close(html, p + close_tok.size());
                    found = true;
                    break;
                }
                search = p + 1U;
            }
            if (!found) return std::string_view::npos;
        }
    }
    return body_pos;
}

}  // namespace

bool CosmeticUrlFilter::is_safe_css_selector(std::string_view sel) noexcept {
    if (sel.empty() || sel.size() > 256U) return false;
    char quote = '\0';
    int paren_depth = 0, bracket_depth = 0;
    for (unsigned char c : sel) {
        if (c < 0x20U || c == 0x7FU || c == '<' || c == '>' || c == '{' || c == '}' ||
            c == ';' || c == '@' || c == '\\') {
            return false;
        }
        if (quote != '\0') {
            if (static_cast<char>(c) == quote) quote = '\0';
        } else if (c == '\'' || c == '"') {
            quote = static_cast<char>(c);
        } else if (c == '(') {
            ++paren_depth;
        } else if (c == ')') {
            if (--paren_depth < 0) return false;
        } else if (c == '[') {
            ++bracket_depth;
        } else if (c == ']') {
            if (--bracket_depth < 0) return false;
        }
    }
    if (quote != '\0' || paren_depth != 0 || bracket_depth != 0) return false;
    const std::string low = lower_ascii(sel);
    if (low.find("expression(") != std::string::npos ||
        low.find("javascript:") != std::string::npos ||
        low.find("url(") != std::string::npos ||
        low.find("/*") != std::string::npos ||
        low.find("*/") != std::string::npos ||
        low.find("//") != std::string::npos ||
        low.find("-moz-binding") != std::string::npos) {
        return false;
    }
    return true;
}

std::size_t CosmeticUrlFilter::load_rules(std::string_view abp_text) {
    url_rules_.clear();
    cosmetic_rules_.clear();
    std::size_t loaded = 0;
    for (std::size_t pos = 0; pos < abp_text.size() && loaded < kMaxRules;) {
        const std::size_t nl = abp_text.find('\n', pos);
        const std::string_view line = trim_ws((nl == std::string_view::npos) ? abp_text.substr(pos) : abp_text.substr(pos, nl - pos));
        pos = (nl == std::string_view::npos) ? abp_text.size() : nl + 1U;
        if (line.empty() || line.front() == '!' || line.front() == '[') continue;

        const std::size_t exc_pos = line.find("#@#");
        const std::size_t hide_pos = (exc_pos == std::string_view::npos) ? line.find("##") : std::string_view::npos;
        if (exc_pos != std::string_view::npos || hide_pos != std::string_view::npos) {
            const bool is_exc = (exc_pos != std::string_view::npos);
            const std::size_t split = is_exc ? exc_pos : hide_pos;
            const std::string_view dom_list = trim_ws(line.substr(0U, split));
            const std::string_view sel = trim_ws(line.substr(split + (is_exc ? 3U : 2U)));
            if (!is_safe_css_selector(sel)) continue;
            CosmeticRule cr;
            cr.is_exception = is_exc;
            cr.selector = std::string(sel);
            for (std::size_t dp = 0; dp < dom_list.size();) {
                const std::size_t comma = dom_list.find(',', dp);
                std::string_view tok = trim_ws((comma == std::string_view::npos) ? dom_list.substr(dp) : dom_list.substr(dp, comma - dp));
                dp = (comma == std::string_view::npos) ? dom_list.size() : comma + 1U;
                if (tok.empty()) continue;
                if (tok.front() == '~') {
                    tok.remove_prefix(1);
                    if (!tok.empty()) cr.exclude_domains.push_back(lower_ascii(tok));
                } else {
                    cr.include_domains.push_back(lower_ascii(tok));
                }
            }
            cosmetic_rules_.push_back(std::move(cr));
            ++loaded;
            continue;
        }

        std::string_view body = line;
        bool is_exc = false;
        if (body.starts_with("@@")) { is_exc = true; body.remove_prefix(2); }
        if (const std::size_t opt = body.find('$'); opt != std::string_view::npos) {
            // Skip scoped/typed $options rules instead of broadening them globally.
            if (opt + 1U < body.size()) continue;
            body = body.substr(0U, opt);
        }
        if (body.starts_with("||")) {
            body.remove_prefix(2);
            if (!body.empty() && body.back() == '^') body.remove_suffix(1);
            const std::size_t sep = body.find_first_of("/^");
            UrlRule ur;
            ur.is_exception = is_exc;
            if (sep == std::string_view::npos) {
                ur.domain = lower_ascii(body);
            } else {
                ur.domain = lower_ascii(body.substr(0U, sep));
                std::string_view rest = body.substr(sep);
                if (!rest.empty() && rest.front() == '^') rest.remove_prefix(1);
                if (!rest.empty() && rest.back() == '^') rest.remove_suffix(1);
                ur.path_prefix = std::string(rest);
            }
            if (!ur.domain.empty() && ur.domain.find('^') == std::string::npos) {
                url_rules_.push_back(std::move(ur));
                ++loaded;
            }
        }
    }
    return loaded;
}

bool CosmeticUrlFilter::is_url_blocked(std::string_view host_in, std::string_view path) const {
    const std::string host = normalize_host(host_in);
    if (host.empty()) return false;
    bool blocked = false;
    for (const auto& r : url_rules_) {
        if (!match_url_rule(r, host, path)) continue;
        if (r.is_exception) return false;
        blocked = true;
    }
    return blocked;
}

std::string CosmeticUrlFilter::cosmetic_css_for(std::string_view host_in) const {
    const std::string host = normalize_host(host_in);
    if (host.empty()) return {};
    std::unordered_set<std::string> suppressed;
    for (const auto& r : cosmetic_rules_) {
        if (r.is_exception && cosmetic_applies_to_host(r, host)) suppressed.insert(r.selector);
    }
    std::vector<std::string_view> active;
    std::unordered_set<std::string_view> seen;
    for (const auto& r : cosmetic_rules_) {
        if (!r.is_exception && cosmetic_applies_to_host(r, host) &&
            suppressed.find(r.selector) == suppressed.end() &&
            seen.insert(r.selector).second) {
            active.push_back(r.selector);
        }
    }
    if (active.empty()) return {};
    std::string css;
    for (std::size_t i = 0; i < active.size(); ++i) {
        if (css.size() + active[i].size() + 64U > kMaxStyleBytes) break;
        if (i > 0U) css.push_back(',');
        css.append(active[i]);
    }
    if (css.empty()) return {};
    css += "{display:none!important;}";
    return css;
}

std::string CosmeticUrlFilter::inject_cosmetic_css(std::string_view html, std::string_view host) const {
    if (html.empty() || html.size() > 2U * 1024U * 1024U) return std::string(html);
    const std::string css = cosmetic_css_for(host);
    if (css.empty()) return std::string(html);
    const std::size_t pos = find_safe_style_insertion_point(html);
    if (pos == std::string_view::npos) return std::string(html);
    const std::string tag = "<style data-awg-cosmetic=\"1\">" + css + "</style>";
    std::string out;
    out.reserve(html.size() + tag.size());
    out.append(html.substr(0U, pos));
    out.append(tag);
    out.append(html.substr(pos));
    return out;
}

}  // namespace awgcore::filter
