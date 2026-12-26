#include "https_ca_priv.hpp"
#include "filter/https_proxy.hpp"
#include <algorithm>
#include <cctype>
#include <limits>

#ifdef AWG_FILTER_HAS_OPENSSL
namespace awgcore::filter::detail {
namespace {

bool ssl_write_all(SSL* ssl, std::string_view data) {
    std::size_t off = 0;
    while (off < data.size()) {
        const int n = SSL_write(ssl, data.data() + off, static_cast<int>(std::min<std::size_t>(data.size() - off, 16384U)));
        if (n <= 0) return false;
        off += static_cast<std::size_t>(n);
    }
    return true;
}

std::string_view trim_ows(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) sv.remove_prefix(1);
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) sv.remove_suffix(1);
    return sv;
}

bool has_bare_ctl(std::string_view sv) noexcept {
    for (unsigned char c : sv) {
        if (c == '\0' || c == '\r' || c == '\n' || (c < 0x20U && c != '\t') || c == 0x7FU) return true;
    }
    return false;
}

bool is_rfc9110_token(std::string_view sv) noexcept {
    if (sv.empty()) return false;
    for (unsigned char c : sv) {
        const bool ok = std::isalnum(c) || c == '!' || c == '#' || c == '$' || c == '%' || c == '&' ||
                        c == '\'' || c == '*' || c == '+' || c == '-' || c == '.' || c == '^' ||
                        c == '_' || c == '`' || c == '|' || c == '~';
        if (!ok) return false;
    }
    return true;
}

std::string normalize_authority_host(std::string_view sv) {
    sv = trim_ows(sv);
    if (const std::size_t col = sv.find(':'); col != std::string_view::npos) sv = sv.substr(0U, col);
    while (!sv.empty() && sv.back() == '.') sv.remove_suffix(1);
    return lower_ascii(sv);
}

bool ssl_read_http_head_buf(SSL* ssl, std::string& carry, std::string& head, std::size_t max_head = 65536U) {
    head.clear();
    char tmp[4096];
    while (true) {
        if (const std::size_t pos = carry.find("\r\n\r\n"); pos != std::string::npos) {
            if (pos + 4U > max_head) return false;
            head = carry.substr(0U, pos + 4U);
            carry.erase(0U, pos + 4U);
            return true;
        }
        if (carry.size() >= max_head) return false;
        const int n = SSL_read(ssl, tmp, static_cast<int>(std::min<std::size_t>(sizeof(tmp), max_head - carry.size())));
        if (n <= 0) return false;
        carry.append(tmp, static_cast<std::size_t>(n));
    }
}

bool parse_decimal_size(std::string_view sv, std::size_t& out, std::uint64_t max_val) {
    sv = trim_ows(sv);
    if (sv.empty()) return false;
    const std::uint64_t cap = std::min<std::uint64_t>(max_val, std::numeric_limits<std::size_t>::max());
    std::uint64_t v = 0;
    for (unsigned char c : sv) {
        if (!std::isdigit(c)) return false;
        const std::uint64_t d = static_cast<std::uint64_t>(c - '0');
        if (v > (cap - d) / 10ULL) return false;
        v = v * 10ULL + d;
    }
    out = static_cast<std::size_t>(v);
    return true;
}

enum class DechunkStatus { Incomplete, Complete, Invalid };

DechunkStatus dechunk_http_body(std::string_view raw, std::string& out, std::size_t max_out) {
    out.clear();
    std::size_t pos = 0;
    while (pos < raw.size()) {
        const std::size_t crlf = raw.find("\r\n", pos);
        if (crlf == std::string_view::npos) return (raw.size() - pos > 64U) ? DechunkStatus::Invalid : DechunkStatus::Incomplete;
        std::string_view sz_sv = raw.substr(pos, crlf - pos);
        if (const std::size_t semi = sz_sv.find(';'); semi != std::string_view::npos) sz_sv = sz_sv.substr(0U, semi);
        sz_sv = trim_ows(sz_sv);
        if (sz_sv.empty() || sz_sv.size() > 8U) return DechunkStatus::Invalid;
        std::uint64_t chunk_sz = 0;
        for (unsigned char c : sz_sv) {
            std::uint64_t d = 0;
            if (c >= '0' && c <= '9') d = static_cast<std::uint64_t>(c - '0');
            else if (c >= 'a' && c <= 'f') d = static_cast<std::uint64_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') d = static_cast<std::uint64_t>(c - 'A' + 10);
            else return DechunkStatus::Invalid;
            chunk_sz = (chunk_sz << 4U) | d;
        }
        pos = crlf + 2U;
        if (chunk_sz == 0ULL) {
            if (pos + 2U > raw.size()) return DechunkStatus::Incomplete;
            if (raw[pos] == '\r' && raw[pos + 1U] == '\n') return DechunkStatus::Complete;
            const std::size_t tr_end = raw.find("\r\n\r\n", pos);
            return (tr_end == std::string_view::npos) ? DechunkStatus::Incomplete : DechunkStatus::Complete;
        }
        if (chunk_sz > static_cast<std::uint64_t>(max_out - out.size())) return DechunkStatus::Invalid;
        if (pos + static_cast<std::size_t>(chunk_sz) + 2U > raw.size()) return DechunkStatus::Incomplete;
        out.append(raw.substr(pos, static_cast<std::size_t>(chunk_sz)));
        pos += static_cast<std::size_t>(chunk_sz);
        if (raw[pos] != '\r' || raw[pos + 1U] != '\n') return DechunkStatus::Invalid;
        pos += 2U;
    }
    return DechunkStatus::Incomplete;
}

bool normalize_request_target(std::string_view target, std::string_view norm_sni, std::string& norm_path) {
    if (target.empty() || has_bare_ctl(target) || target.find(' ') != std::string_view::npos) return false;
    const std::string low = lower_ascii(target);
    std::size_t scheme_len = 0;
    if (low.starts_with("https://")) scheme_len = 8U;
    else if (low.starts_with("http://")) scheme_len = 7U;
    if (scheme_len > 0U) {
        const std::string_view rest = target.substr(scheme_len);
        const std::size_t slash = rest.find_first_of("/?#");
        const std::string_view auth = (slash == std::string_view::npos) ? rest : rest.substr(0U, slash);
        if (auth.empty() || auth.find('@') != std::string_view::npos) return false;
        if (normalize_authority_host(auth) != norm_sni) return false;
        if (slash == std::string_view::npos || rest[slash] == '#') norm_path = "/";
        else if (rest[slash] == '?') norm_path = "/" + std::string(rest.substr(slash));
        else norm_path = std::string(rest.substr(slash));
        return true;
    }
    if (target.front() != '/' && target != "*") return false;
    norm_path = std::string(target);
    return true;
}

bool parse_status_code(std::string_view sline, int& code) noexcept {
    if (has_bare_ctl(sline) || sline.size() < 12U) return false;
    if (!sline.starts_with("HTTP/1.1 ") && !sline.starts_with("HTTP/1.0 ")) return false;
    if (!std::isdigit(static_cast<unsigned char>(sline[9])) ||
        !std::isdigit(static_cast<unsigned char>(sline[10])) ||
        !std::isdigit(static_cast<unsigned char>(sline[11]))) return false;
    if (sline.size() > 12U && sline[12] != ' ') return false;
    code = (sline[9] - '0') * 100 + (sline[10] - '0') * 10 + (sline[11] - '0');
    return true;
}

bool stream_remaining(SSL* src, SSL* dst, bool has_limit, std::size_t remaining) {
    char buf[4096];
    while (!has_limit || remaining > 0U) {
        const std::size_t want = has_limit ? std::min<std::size_t>(sizeof(buf), remaining) : sizeof(buf);
        const int n = SSL_read(src, buf, static_cast<int>(want));
        if (n <= 0) return !has_limit;
        if (!ssl_write_all(dst, std::string_view(buf, static_cast<std::size_t>(n)))) return false;
        if (has_limit) remaining -= static_cast<std::size_t>(n);
    }
    return true;
}

}  // namespace

bool filter_http11_exchange(SSL* cli, SSL* up, std::string_view sni, const CosmeticUrlFilter& filter) {
    const std::string norm_sni = normalize_authority_host(sni);
    std::string req_carry, req_head;
    if (!ssl_read_http_head_buf(cli, req_carry, req_head)) return false;
    const std::size_t eol = req_head.find("\r\n");
    if (eol == std::string::npos) return false;
    const std::string_view rline(req_head.data(), eol);
    if (has_bare_ctl(rline)) return false;
    const std::size_t sp1 = rline.find(' '), sp2 = (sp1 == std::string_view::npos) ? sp1 : rline.find(' ', sp1 + 1U);
    if (sp1 == std::string_view::npos || sp2 == std::string_view::npos) return false;
    const std::string_view method = rline.substr(0U, sp1);
    const std::string_view target = rline.substr(sp1 + 1U, sp2 - sp1 - 1U);
    const std::string_view ver = rline.substr(sp2 + 1U);
    std::string norm_path;
    if (!is_rfc9110_token(method) || (ver != "HTTP/1.1" && ver != "HTTP/1.0") ||
        !normalize_request_target(target, norm_sni, norm_path)) return false;
    const bool is_head_req = (method == "HEAD");

    std::string fwd_head(rline);
    fwd_head += "\r\n";
    bool seen_host = false, has_cl = false, has_te = false;
    std::size_t req_cl = 0;
    for (std::size_t p = eol + 2U; p + 2U < req_head.size();) {
        const std::size_t nl = req_head.find("\r\n", p);
        if (nl == std::string::npos || nl == p) break;
        const std::string_view hdr(req_head.data() + p, nl - p);
        p = nl + 2U;
        if (has_bare_ctl(hdr)) return false;
        const std::size_t col = hdr.find(':');
        if (col == std::string_view::npos) return false;
        const std::string_view raw_name = hdr.substr(0U, col);
        if (!is_rfc9110_token(raw_name)) return false;
        const std::string k = lower_ascii(raw_name);
        const std::string_view v = trim_ows(hdr.substr(col + 1U));
        if (k == "host") {
            if (seen_host || normalize_authority_host(v) != norm_sni) return false;
            seen_host = true;
        } else if (k == "transfer-encoding") {
            has_te = true;
        } else if (k == "content-length") {
            std::size_t parsed = 0;
            if (!parse_decimal_size(v, parsed, 16ULL * 1024ULL * 1024ULL) || (has_cl && parsed != req_cl)) return false;
            has_cl = true; req_cl = parsed;
        }
        if (k == "accept-encoding" || k == "connection" || k == "proxy-connection") continue;
        fwd_head.append(hdr); fwd_head += "\r\n";
    }
    if (has_te) return false;
    if (filter.is_url_blocked(norm_sni, norm_path)) {
        static constexpr std::string_view k403 =
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        return ssl_write_all(cli, k403);
    }
    fwd_head += "Accept-Encoding: identity\r\nConnection: close\r\n\r\n";
    if (!ssl_write_all(up, fwd_head)) return false;
    if (has_cl && req_cl > 0U) {
        const std::size_t sent = std::min(req_carry.size(), req_cl);
        if (sent > 0U && !ssl_write_all(up, std::string_view(req_carry.data(), sent))) return false;
        if (sent < req_cl && !stream_remaining(cli, up, true, req_cl - sent)) return false;
    }

    std::string resp_carry, resp_head;
    int status_code = 0;
    for (int interim = 0; interim < 4; ++interim) {
        if (!ssl_read_http_head_buf(up, resp_carry, resp_head)) return false;
        const std::size_t reol = resp_head.find("\r\n");
        if (reol == std::string::npos || !parse_status_code(std::string_view(resp_head.data(), reol), status_code)) return false;
        if (status_code >= 100 && status_code < 200) {
            if (status_code == 101) return false;
            for (std::size_t p = reol + 2U; p + 2U < resp_head.size();) {
                const std::size_t nl = resp_head.find("\r\n", p);
                if (nl == std::string::npos || nl == p) break;
                if (has_bare_ctl(std::string_view(resp_head.data() + p, nl - p))) return false;
                p = nl + 2U;
            }
            if (!ssl_write_all(cli, resp_head)) return false;
            continue;
        }
        break;
    }
    if (status_code < 200) return false;
    const std::size_t reol = resp_head.find("\r\n");
    if (is_head_req || status_code == 204 || status_code == 304) return ssl_write_all(cli, resp_head);

    bool is_html = false, is_encoded = false, resp_has_te = false, is_strict_chunked = false, resp_has_cl = false;
    std::size_t resp_cl = 0;
    std::string clean_resp_head(resp_head.data(), reol);
    clean_resp_head += "\r\n";
    for (std::size_t p = reol + 2U; p + 2U < resp_head.size();) {
        const std::size_t nl = resp_head.find("\r\n", p);
        if (nl == std::string::npos || nl == p) break;
        const std::string_view hdr(resp_head.data() + p, nl - p);
        p = nl + 2U;
        if (has_bare_ctl(hdr)) return false;
        const std::size_t col = hdr.find(':');
        if (col == std::string_view::npos || !is_rfc9110_token(hdr.substr(0U, col))) return false;
        const std::string k = lower_ascii(hdr.substr(0U, col));
        const std::string vl = lower_ascii(trim_ows(hdr.substr(col + 1U)));
        if (k == "content-type" && vl.find("text/html") != std::string::npos) is_html = true;
        else if (k == "content-encoding" && !vl.empty() && vl != "identity") is_encoded = true;
        else if (k == "transfer-encoding") {
            if (resp_has_te) return false;
            resp_has_te = true;
            is_strict_chunked = (vl == "chunked");
        } else if (k == "content-length") {
            std::size_t parsed = 0;
            if (!parse_decimal_size(hdr.substr(col + 1U), parsed, 1024ULL * 1024ULL * 1024ULL) || (resp_has_cl && parsed != resp_cl)) return false;
            resp_has_cl = true; resp_cl = parsed;
        }
        if (k == "content-length" || k == "transfer-encoding" || k == "connection") continue;
        clean_resp_head.append(hdr); clean_resp_head += "\r\n";
    }
    if (resp_has_te && resp_has_cl) return false;

    static constexpr std::size_t kMaxHtml = 2U * 1024U * 1024U;
    if (is_html && !is_encoded && (!resp_has_te || is_strict_chunked) && (!resp_has_cl || resp_cl <= kMaxHtml)) {
        if (resp_has_cl) {
            std::string raw = (resp_carry.size() > resp_cl) ? resp_carry.substr(0U, resp_cl) : std::move(resp_carry);
            char buf[4096];
            while (raw.size() < resp_cl) {
                const int n = SSL_read(up, buf, static_cast<int>(std::min<std::size_t>(sizeof(buf), resp_cl - raw.size())));
                if (n <= 0) return false;
                raw.append(buf, static_cast<std::size_t>(n));
            }
            const std::string patched = filter.inject_cosmetic_css(raw, norm_sni);
            clean_resp_head += "Content-Length: " + std::to_string(patched.size()) + "\r\nConnection: close\r\n\r\n";
            return ssl_write_all(cli, clean_resp_head) && ssl_write_all(cli, patched);
        }
        std::string raw = std::move(resp_carry);
        std::string decoded;
        bool overflow = raw.size() > kMaxHtml;
        char buf[4096];
        while (!overflow) {
            if (is_strict_chunked) {
                const auto st = dechunk_http_body(raw, decoded, kMaxHtml);
                if (st == DechunkStatus::Complete) {
                    const std::string patched = filter.inject_cosmetic_css(decoded, norm_sni);
                    clean_resp_head += "Content-Length: " + std::to_string(patched.size()) + "\r\nConnection: close\r\n\r\n";
                    return ssl_write_all(cli, clean_resp_head) && ssl_write_all(cli, patched);
                }
                if (st == DechunkStatus::Invalid) return false;
            }
            const int n = SSL_read(up, buf, sizeof(buf));
            if (n <= 0) break;
            raw.append(buf, static_cast<std::size_t>(n));
            if (raw.size() > kMaxHtml) overflow = true;
        }
        if (!overflow) {
            if (is_strict_chunked) return false;
            const std::string patched = filter.inject_cosmetic_css(raw, norm_sni);
            clean_resp_head += "Content-Length: " + std::to_string(patched.size()) + "\r\nConnection: close\r\n\r\n";
            return ssl_write_all(cli, clean_resp_head) && ssl_write_all(cli, patched);
        }
        return ssl_write_all(cli, resp_head) && ssl_write_all(cli, raw) && stream_remaining(up, cli, false, 0U);
    }

    if (!ssl_write_all(cli, resp_head)) return false;
    if (resp_has_cl) {
        const std::size_t sent = std::min(resp_carry.size(), resp_cl);
        if (sent > 0U && !ssl_write_all(cli, std::string_view(resp_carry.data(), sent))) return false;
        return sent == resp_cl || stream_remaining(up, cli, true, resp_cl - sent);
    }
    return (resp_carry.empty() || ssl_write_all(cli, resp_carry)) && stream_remaining(up, cli, false, 0U);
}

}  // namespace awgcore::filter::detail
#endif
