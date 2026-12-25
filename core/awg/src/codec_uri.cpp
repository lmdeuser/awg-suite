#include "awg/codec.hpp"
#include <zlib.h>
#include <algorithm>
#include <cstdint>
#include <limits>
#include <vector>

namespace awgcore::awg {
namespace {

int decode_b64_char(char c, bool url_safe) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (url_safe) return (c == '-') ? 62 : ((c == '_') ? 63 : -1);
    return (c == '+') ? 62 : ((c == '/') ? 63 : -1);
}

std::string encode_b64_impl(std::span<const std::uint8_t> data, const char* alpha, bool pad) {
    std::string out;
    out.reserve(((data.size() + 2U) / 3U) * 4U);
    std::size_t i = 0;
    while (i + 3U <= data.size()) {
        const std::uint32_t v = (static_cast<std::uint32_t>(data[i]) << 16U) |
                                (static_cast<std::uint32_t>(data[i + 1U]) << 8U) |
                                static_cast<std::uint32_t>(data[i + 2U]);
        out.push_back(alpha[(v >> 18U) & 0x3FU]);
        out.push_back(alpha[(v >> 12U) & 0x3FU]);
        out.push_back(alpha[(v >> 6U) & 0x3FU]);
        out.push_back(alpha[v & 0x3FU]);
        i += 3U;
    }
    const std::size_t rem = data.size() - i;
    if (rem == 1U) {
        const std::uint32_t v = static_cast<std::uint32_t>(data[i]) << 4U;
        out.push_back(alpha[(v >> 6U) & 0x3FU]);
        out.push_back(alpha[v & 0x3FU]);
        if (pad) out.append("==");
    } else if (rem == 2U) {
        const std::uint32_t v = (static_cast<std::uint32_t>(data[i]) << 10U) | (static_cast<std::uint32_t>(data[i + 1U]) << 2U);
        out.push_back(alpha[(v >> 12U) & 0x3FU]);
        out.push_back(alpha[(v >> 6U) & 0x3FU]);
        out.push_back(alpha[v & 0x3FU]);
        if (pad) out.push_back('=');
    }
    return out;
}

Result<std::vector<std::uint8_t>> decode_b64_impl(std::string_view text, bool url_safe) {
    std::string cleaned;
    cleaned.reserve(text.size());
    for (char c : text) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        cleaned.push_back(c);
    }
    if (cleaned.empty()) return Result<std::vector<std::uint8_t>>::success({});
    std::size_t pad_count = 0;
    while (!cleaned.empty() && cleaned.back() == '=') { cleaned.pop_back(); ++pad_count; }
    if (pad_count > 2U || (cleaned.size() % 4U) == 1U || (pad_count > 0U && ((cleaned.size() + pad_count) % 4U) != 0U)) {
        return Result<std::vector<std::uint8_t>>::failure("Invalid Base64 length or padding");
    }
    std::vector<std::uint8_t> out;
    out.reserve((cleaned.size() * 3U) / 4U + 3U);
    std::size_t i = 0;
    while (i + 4U <= cleaned.size()) {
        const int v0 = decode_b64_char(cleaned[i], url_safe), v1 = decode_b64_char(cleaned[i + 1U], url_safe);
        const int v2 = decode_b64_char(cleaned[i + 2U], url_safe), v3 = decode_b64_char(cleaned[i + 3U], url_safe);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return Result<std::vector<std::uint8_t>>::failure("Invalid Base64 char");
        const std::uint32_t v = (static_cast<std::uint32_t>(v0) << 18U) | (static_cast<std::uint32_t>(v1) << 12U) |
                                (static_cast<std::uint32_t>(v2) << 6U) | static_cast<std::uint32_t>(v3);
        out.push_back(static_cast<std::uint8_t>((v >> 16U) & 0xFFU));
        out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
        out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
        i += 4U;
    }
    const std::size_t rem = cleaned.size() - i;
    if (rem == 2U) {
        const int v0 = decode_b64_char(cleaned[i], url_safe), v1 = decode_b64_char(cleaned[i + 1U], url_safe);
        if (v0 < 0 || v1 < 0) return Result<std::vector<std::uint8_t>>::failure("Invalid Base64 char");
        const std::uint32_t v = (static_cast<std::uint32_t>(v0) << 6U) | static_cast<std::uint32_t>(v1);
        out.push_back(static_cast<std::uint8_t>((v >> 4U) & 0xFFU));
    } else if (rem == 3U) {
        const int v0 = decode_b64_char(cleaned[i], url_safe), v1 = decode_b64_char(cleaned[i + 1U], url_safe);
        const int v2 = decode_b64_char(cleaned[i + 2U], url_safe);
        if (v0 < 0 || v1 < 0 || v2 < 0) return Result<std::vector<std::uint8_t>>::failure("Invalid Base64 char");
        const std::uint32_t v = (static_cast<std::uint32_t>(v0) << 12U) | (static_cast<std::uint32_t>(v1) << 6U) | static_cast<std::uint32_t>(v2);
        out.push_back(static_cast<std::uint8_t>((v >> 10U) & 0xFFU));
        out.push_back(static_cast<std::uint8_t>((v >> 2U) & 0xFFU));
    }
    return Result<std::vector<std::uint8_t>>::success(std::move(out));
}

Result<std::vector<std::uint8_t>> inflate_bounded(std::span<const std::uint8_t> stream,
                                                  int window_bits,
                                                  std::size_t max_output_bytes) {
    if (stream.empty()) return Result<std::vector<std::uint8_t>>::failure("Empty compressed stream");
    if (stream.size() > static_cast<std::size_t>(std::numeric_limits<uInt>::max())) {
        return Result<std::vector<std::uint8_t>>::failure("qUncompress input too large");
    }
    z_stream zs{};
    zs.next_in = const_cast<Bytef*>(stream.data());
    zs.avail_in = static_cast<uInt>(stream.size());
    if (inflateInit2(&zs, window_bits) != Z_OK) {
        return Result<std::vector<std::uint8_t>>::failure("zlib inflateInit2 failed");
    }
    std::vector<std::uint8_t> out;
    std::size_t total_out = 0;
    int rc = Z_OK;
    while (rc == Z_OK) {
        if (total_out == max_output_bytes) {
            std::uint8_t extra = 0;
            zs.next_out = &extra;
            zs.avail_out = 1U;
            rc = inflate(&zs, Z_NO_FLUSH);
            if (zs.avail_out == 0U) {
                inflateEnd(&zs);
                return Result<std::vector<std::uint8_t>>::failure("qUncompress exceeds safety cap");
            }
            break;
        }
        const std::size_t want = out.empty() ? std::min<std::size_t>(stream.size() * 4U, 65536U) : out.size();
        const std::size_t chunk = std::min<std::size_t>({
            max_output_bytes - total_out,
            std::max<std::size_t>(4096U, want),
            static_cast<std::size_t>(std::numeric_limits<uInt>::max()),
        });
        out.resize(total_out + chunk);
        zs.next_out = out.data() + total_out;
        zs.avail_out = static_cast<uInt>(chunk);
        rc = inflate(&zs, Z_NO_FLUSH);
        total_out = out.size() - zs.avail_out;
        if (rc != Z_OK && rc != Z_STREAM_END) {
            inflateEnd(&zs);
            return Result<std::vector<std::uint8_t>>::failure("qUncompress stream corrupt or truncated");
        }
    }
    const uInt rem_in = zs.avail_in;
    inflateEnd(&zs);
    if (rc != Z_STREAM_END || rem_in != 0U) {
        return Result<std::vector<std::uint8_t>>::failure("qUncompress stream corrupt, truncated, or trailing bytes");
    }
    out.resize(total_out);
    return Result<std::vector<std::uint8_t>>::success(std::move(out));
}

Result<std::vector<std::uint8_t>> quncompress_prefixed(std::span<const std::uint8_t> compressed,
                                                       std::size_t max_output_bytes) {
    if (compressed.size() < 4U) return Result<std::vector<std::uint8_t>>::failure("qUncompress shorter than 4-byte header");
    const std::uint32_t expected_len = (static_cast<std::uint32_t>(compressed[0]) << 24U) |
                                       (static_cast<std::uint32_t>(compressed[1]) << 16U) |
                                       (static_cast<std::uint32_t>(compressed[2]) << 8U) |
                                       static_cast<std::uint32_t>(compressed[3]);
    if (expected_len > max_output_bytes) return Result<std::vector<std::uint8_t>>::failure("qUncompress exceeds safety cap");
    if (expected_len == 0U && compressed.size() == 4U) return Result<std::vector<std::uint8_t>>::success({});
    if (compressed.size() - 4U > static_cast<std::size_t>(std::numeric_limits<uInt>::max())) {
        return Result<std::vector<std::uint8_t>>::failure("qUncompress input too large");
    }
    std::vector<std::uint8_t> out(expected_len);
    std::uint8_t dummy = 0;
    z_stream zs{};
    zs.next_in = const_cast<Bytef*>(compressed.data() + 4U);
    zs.avail_in = static_cast<uInt>(compressed.size() - 4U);
    zs.next_out = expected_len > 0U ? out.data() : &dummy;
    zs.avail_out = expected_len > 0U ? expected_len : 1U;
    if (inflateInit(&zs) != Z_OK) return Result<std::vector<std::uint8_t>>::failure("zlib inflateInit failed");
    const int rc = inflate(&zs, Z_FINISH);
    const uLong produced = zs.total_out;
    const uInt rem_in = zs.avail_in;
    inflateEnd(&zs);
    if (rc != Z_STREAM_END || produced != expected_len || rem_in != 0U) {
        return Result<std::vector<std::uint8_t>>::failure("qUncompress stream corrupt, truncated, or trailing bytes");
    }
    return Result<std::vector<std::uint8_t>>::success(std::move(out));
}

}  // namespace

std::string base64_encode(std::span<const std::uint8_t> data) {
    return encode_b64_impl(data, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", true);
}
Result<std::vector<std::uint8_t>> base64_decode(std::string_view text) { return decode_b64_impl(text, false); }
std::string base64url_encode_unpadded(std::span<const std::uint8_t> data) {
    return encode_b64_impl(data, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", false);
}
Result<std::vector<std::uint8_t>> base64url_decode(std::string_view text) { return decode_b64_impl(text, true); }

Result<std::vector<std::uint8_t>> qcompress(std::span<const std::uint8_t> data, int level) {
    if (data.size() > 64U * 1024U * 1024U) {
        return Result<std::vector<std::uint8_t>>::failure("qCompress input exceeds 64 MiB");
    }
    const auto orig_len = static_cast<std::uint32_t>(data.size());
    const uLongf bound = compressBound(static_cast<uLong>(data.size()));
    std::vector<std::uint8_t> out(4U + bound);
    out[0] = static_cast<std::uint8_t>((orig_len >> 24U) & 0xFFU);
    out[1] = static_cast<std::uint8_t>((orig_len >> 16U) & 0xFFU);
    out[2] = static_cast<std::uint8_t>((orig_len >> 8U) & 0xFFU);
    out[3] = static_cast<std::uint8_t>(orig_len & 0xFFU);
    uLongf dest_len = bound;
    const Bytef* src = data.empty() ? reinterpret_cast<const Bytef*>("") : data.data();
    if (compress2(out.data() + 4U, &dest_len, src, static_cast<uLong>(data.size()), std::clamp(level, 0, 9)) != Z_OK) {
        return Result<std::vector<std::uint8_t>>::failure("zlib compress2 failed");
    }
    out.resize(4U + static_cast<std::size_t>(dest_len));
    return Result<std::vector<std::uint8_t>>::success(std::move(out));
}

Result<std::vector<std::uint8_t>> quncompress(std::span<const std::uint8_t> compressed, std::size_t max_output_bytes) {
    if (compressed.size() < 4U) return Result<std::vector<std::uint8_t>>::failure("qUncompress shorter than 4-byte header");
    if (compressed[0] == 0x00U && compressed[1] == 0x00U && compressed[2] == 0x00U && compressed[3] == 0xFFU) {
        const auto payload = compressed.subspan(4U);
        if (auto zlib_res = inflate_bounded(payload, MAX_WBITS, max_output_bytes); zlib_res) return zlib_res;
        if (auto raw_res = inflate_bounded(payload, -MAX_WBITS, max_output_bytes); raw_res) return raw_res;
        if (payload.size() >= 6U) {
            if (auto legacy = quncompress_prefixed(payload, max_output_bytes); legacy) return legacy;
        }
        return Result<std::vector<std::uint8_t>>::failure("qUncompress stream corrupt, truncated, or trailing bytes");
    }
    return quncompress_prefixed(compressed, max_output_bytes);
}

Result<std::string> encode_vpn_uri(std::string_view json_payload, bool v2_header) {
    if (!is_valid_utf8(json_payload)) return Result<std::string>::failure("VPN payload must be valid UTF-8");
    const std::span<const std::uint8_t> bytes(reinterpret_cast<const std::uint8_t*>(json_payload.data()), json_payload.size());
    auto comp = qcompress(bytes);
    if (!comp) return Result<std::string>::failure(comp.error);
    if (!v2_header) return Result<std::string>::success("vpn://" + base64url_encode_unpadded(comp.value));
    std::vector<std::uint8_t> framed{0x00U, 0x00U, 0x00U, 0xFFU};
    const std::size_t skip = std::min<std::size_t>(4U, comp.value.size());
    framed.insert(framed.end(), comp.value.begin() + static_cast<std::ptrdiff_t>(skip), comp.value.end());
    return Result<std::string>::success("vpn://" + base64url_encode_unpadded(framed));
}

Result<std::string> encode_vpn_uri_v2(std::string_view json_payload) { return encode_vpn_uri(json_payload, true); }

Result<std::string> decode_vpn_uri(std::string_view vpn_uri) {
    while (!vpn_uri.empty() && (vpn_uri.front() == ' ' || vpn_uri.front() == '\t' || vpn_uri.front() == '\r' || vpn_uri.front() == '\n')) vpn_uri.remove_prefix(1);
    while (!vpn_uri.empty() && (vpn_uri.back() == ' ' || vpn_uri.back() == '\t' || vpn_uri.back() == '\r' || vpn_uri.back() == '\n')) vpn_uri.remove_suffix(1);
    if (vpn_uri.starts_with("vpn://")) vpn_uri.remove_prefix(6U);
    if (vpn_uri.empty()) return Result<std::string>::failure("Empty VPN URI");
    auto decoded = base64url_decode(vpn_uri);
    if (!decoded) return Result<std::string>::failure(decoded.error);
    auto plain = quncompress(decoded.value);
    if (!plain) return Result<std::string>::failure(plain.error);
    std::string text(reinterpret_cast<const char*>(plain.value.data()), plain.value.size());
    if (!is_valid_utf8(text)) return Result<std::string>::failure("Decoded VPN URI is not valid UTF-8");
    return Result<std::string>::success(std::move(text));
}

}  // namespace awgcore::awg
