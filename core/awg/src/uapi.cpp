#include "awg/uapi.hpp"
#include <charconv>

namespace awgcore::awg {
namespace {

std::string format_cascade_endpoint(std::string_view host, std::uint16_t port) {
    if (host.empty() || port == 0) return {};
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return std::string(host) + ":" + std::to_string(port);
    }
    if (host.find(':') != std::string_view::npos) {
        return "[" + std::string(host) + "]:" + std::to_string(port);
    }
    return std::string(host) + ":" + std::to_string(port);
}

void append_kv(std::string& out, std::string_view k, std::string_view v) {
    out.append(k);
    out.push_back('=');
    out.append(v);
    out.push_back('\n');
}

void append_u32(std::string& out, std::string_view k, std::uint32_t v) {
    append_kv(out, k, std::to_string(v));
}

template <typename T>
bool parse_decimal(std::string_view sv, T& out) noexcept {
    if (sv.empty()) return false;
    const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), out);
    return ec == std::errc{} && ptr == sv.data() + sv.size();
}

}  // namespace

std::string Uint32Range::to_uapi_string() const {
    if (lo == hi) return std::to_string(lo);
    return std::to_string(lo) + "-" + std::to_string(hi);
}

std::string serialize_uapi(const AwgDeviceUapi& dev) {
    std::string out;
    out.reserve(512);
    if (!dev.private_key_hex.empty()) append_kv(out, "private_key", dev.private_key_hex);
    append_u32(out, "listen_port", dev.listen_port);
    if (dev.replace_peers) append_kv(out, "replace_peers", "true");
    if (dev.jc) append_u32(out, "jc", *dev.jc);
    if (dev.jmin) append_u32(out, "jmin", *dev.jmin);
    if (dev.jmax) append_u32(out, "jmax", *dev.jmax);
    if (dev.s1) append_u32(out, "s1", *dev.s1);
    if (dev.s2) append_u32(out, "s2", *dev.s2);
    if (dev.s3) append_u32(out, "s3", *dev.s3);
    if (dev.s4) append_u32(out, "s4", *dev.s4);
    if (dev.h1) append_kv(out, "h1", dev.h1->to_uapi_string());
    if (dev.h2) append_kv(out, "h2", dev.h2->to_uapi_string());
    if (dev.h3) append_kv(out, "h3", dev.h3->to_uapi_string());
    if (dev.h4) append_kv(out, "h4", dev.h4->to_uapi_string());
    for (std::size_t i = 0; i < dev.i_packets.size(); ++i) {
        if (!dev.i_packets[i].empty()) {
            const std::string key = "i" + std::to_string(i + 1U);
            append_kv(out, key, dev.i_packets[i]);
        }
    }
    if (!dev.header_protection_key_hex.empty()) {
        append_kv(out, "header_protection_key", dev.header_protection_key_hex);
    }
    if (dev.content_padding_addition) append_kv(out, "content_padding_addition", dev.content_padding_addition->to_uapi_string());
    if (dev.rekey_after_time) append_kv(out, "rekey_after_time", dev.rekey_after_time->to_uapi_string());
    if (dev.rekey_timeout) append_kv(out, "rekey_timeout", dev.rekey_timeout->to_uapi_string());
    if (dev.reject_after_time) append_kv(out, "reject_after_time", dev.reject_after_time->to_uapi_string());
    if (dev.keepalive_timeout) append_kv(out, "keepalive_timeout", dev.keepalive_timeout->to_uapi_string());
    if (dev.max_handshake_attempts) append_kv(out, "max_handshake_attempts", dev.max_handshake_attempts->to_uapi_string());
    if (dev.random_trailers) append_kv(out, "random_trailers", *dev.random_trailers ? "true" : "false");
    if (dev.disable_cookies) append_kv(out, "disable_cookies", *dev.disable_cookies ? "true" : "false");

    for (const auto& peer : dev.peers) {
        if (peer.public_key_hex.empty()) continue;
        append_kv(out, "public_key", peer.public_key_hex);
        if (!peer.preshared_key_hex.empty()) append_kv(out, "preshared_key", peer.preshared_key_hex);
        append_kv(out, "protocol_version", "1");
        const std::string cascade = format_cascade_endpoint(peer.cascade_endpoint, peer.cascade_port);
        if (!cascade.empty()) append_kv(out, "endpoint", cascade);
        else if (!peer.endpoint.empty()) append_kv(out, "endpoint", peer.endpoint);
        if (peer.persistent_keepalive) {
            append_kv(out, "persistent_keepalive_interval", peer.persistent_keepalive->to_uapi_string());
        }
        if (peer.replace_allowed_ips) append_kv(out, "replace_allowed_ips", "true");
        for (const auto& cidr : peer.allowed_ips) {
            if (!cidr.empty()) append_kv(out, "allowed_ip", cidr);
        }
    }
    return out;
}

std::string build_keepalive_update_uapi(std::string_view peer_public_key_hex, std::uint32_t interval_s) {
    if (peer_public_key_hex.empty()) return {};
    std::string out;
    append_kv(out, "public_key", peer_public_key_hex);
    append_u32(out, "persistent_keepalive_interval", interval_s);
    return out;
}

bool parse_uapi_stats(std::string_view uapi_get, ports::IfaceStats& out) noexcept {
    out = {};
    bool seen = false;
    std::size_t pos = 0;
    while (pos < uapi_get.size()) {
        const auto nl = uapi_get.find('\n', pos);
        const std::string_view line = (nl == std::string_view::npos) ? uapi_get.substr(pos) : uapi_get.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? uapi_get.size() : nl + 1U;
        if (line.starts_with("tx_bytes=")) {
            std::uint64_t v = 0;
            if (parse_decimal(line.substr(9), v)) { out.tx_bytes += v; seen = true; }
        } else if (line.starts_with("rx_bytes=")) {
            std::uint64_t v = 0;
            if (parse_decimal(line.substr(9), v)) { out.rx_bytes += v; seen = true; }
        } else if (line.starts_with("last_handshake_time_sec=")) {
            std::int64_t v = 0;
            if (parse_decimal(line.substr(24), v)) {
                if (v > out.last_handshake_epoch_s) out.last_handshake_epoch_s = v;
                seen = true;
            }
        }
    }
    return seen;
}

}  // namespace awgcore::awg
