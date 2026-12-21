#include "awg/profile.hpp"
#include <array>
#include <cstdint>
#include <limits>

namespace awgcore::awg {
namespace {

constexpr std::size_t kMaxCpsRawBytes = 32768U;
constexpr std::size_t kMaxCpsAggregateBytes = 8192U;
constexpr std::uint16_t kMaxCpsRepeatCount = 1000U;

constexpr bool is_digit(char c) noexcept { return c >= '0' && c <= '9'; }
constexpr bool is_hex(char c) noexcept {
    return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
constexpr bool is_space(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}
std::string_view trim_ws(std::string_view sv) noexcept {
    while (!sv.empty() && is_space(sv.front())) sv.remove_prefix(1);
    while (!sv.empty() && is_space(sv.back())) sv.remove_suffix(1);
    return sv;
}
std::optional<std::uint32_t> parse_u32(std::string_view text) noexcept {
    if (text.empty()) return std::nullopt;
    std::uint64_t acc = 0;
    for (char c : text) {
        if (!is_digit(c)) return std::nullopt;
        acc = acc * 10ULL + static_cast<std::uint64_t>(c - '0');
        if (acc > std::numeric_limits<std::uint32_t>::max()) return std::nullopt;
    }
    return static_cast<std::uint32_t>(acc);
}
std::optional<std::uint16_t> parse_u16(std::string_view text) noexcept {
    const auto v = parse_u32(text);
    return (v && *v <= std::numeric_limits<std::uint16_t>::max()) ? std::optional<std::uint16_t>(static_cast<std::uint16_t>(*v)) : std::nullopt;
}
int b64_val(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    return (c == '+') ? 62 : ((c == '/') ? 63 : -1);
}
std::uint8_t hex_nib(char c) noexcept {
    if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
    return static_cast<std::uint8_t>(10 + (c >= 'a' ? c - 'a' : c - 'A'));
}
void secure_zero(void* ptr, std::size_t n) noexcept {
    auto* p = static_cast<volatile std::uint8_t*>(ptr);
    for (std::size_t i = 0; i < n; ++i) p[i] = 0;
}

}  // namespace

std::optional<Uint32Range> Uint32Range::parse(std::string_view text) {
    text = trim_ws(text);
    if (text.empty()) return std::nullopt;
    const std::size_t dash = text.find('-');
    if (dash == std::string_view::npos) {
        const auto v = parse_u32(text);
        return v ? std::optional<Uint32Range>(Uint32Range{*v, *v}) : std::nullopt;
    }
    const auto lo = parse_u32(text.substr(0, dash)), hi = parse_u32(text.substr(dash + 1));
    return (lo && hi && *lo <= *hi) ? std::optional<Uint32Range>(Uint32Range{*lo, *hi}) : std::nullopt;
}

std::string Uint16Range::to_string() const {
    return (lo == hi) ? std::to_string(lo) : (std::to_string(lo) + "-" + std::to_string(hi));
}

std::optional<Uint16Range> Uint16Range::parse(std::string_view text) {
    text = trim_ws(text);
    if (text.empty()) return std::nullopt;
    const std::size_t dash = text.find('-');
    if (dash == std::string_view::npos) {
        const auto v = parse_u16(text);
        return v ? std::optional<Uint16Range>(Uint16Range{*v, *v}) : std::nullopt;
    }
    const auto lo = parse_u16(text.substr(0, dash)), hi = parse_u16(text.substr(dash + 1));
    return (lo && hi && *lo <= *hi) ? std::optional<Uint16Range>(Uint16Range{*lo, *hi}) : std::nullopt;
}

bool is_valid_utf8(std::string_view text) noexcept {
    const std::size_t n = text.size();
    for (std::size_t i = 0; i < n;) {
        const auto b0 = static_cast<std::uint8_t>(text[i]);
        if (b0 == 0x00U) return false;
        if (b0 <= 0x7FU) { ++i; continue; }
        std::size_t need = 0;
        if (b0 >= 0xC2U && b0 <= 0xDFU) need = 1U;
        else if (b0 >= 0xE0U && b0 <= 0xEFU) need = 2U;
        else if (b0 >= 0xF0U && b0 <= 0xF4U) need = 3U;
        else return false;
        if (i + need >= n) return false;
        for (std::size_t k = 1U; k <= need; ++k) {
            if ((static_cast<std::uint8_t>(text[i + k]) & 0xC0U) != 0x80U) return false;
        }
        const auto b1 = static_cast<std::uint8_t>(text[i + 1U]);
        if ((b0 == 0xE0U && b1 < 0xA0U) || (b0 == 0xEDU && b1 > 0x9FU) ||
            (b0 == 0xF0U && b1 < 0x90U) || (b0 == 0xF4U && b1 > 0x8FU)) {
            return false;
        }
        i += 1U + need;
    }
    return true;
}

std::optional<std::array<std::uint8_t, 32>> decode_wg_key_base64(std::string_view key) noexcept {
    if (key.size() != 44U || key[43] != '=') return std::nullopt;
    std::array<std::uint8_t, 32> out{};
    std::size_t out_idx = 0;
    for (std::size_t i = 0; i < 40U; i += 4U) {
        const int v0 = b64_val(key[i]), v1 = b64_val(key[i + 1U]), v2 = b64_val(key[i + 2U]), v3 = b64_val(key[i + 3U]);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) { secure_zero(out.data(), out.size()); return std::nullopt; }
        const std::uint32_t t = (static_cast<std::uint32_t>(v0) << 18U) | (static_cast<std::uint32_t>(v1) << 12U) |
                                (static_cast<std::uint32_t>(v2) << 6U) | static_cast<std::uint32_t>(v3);
        out[out_idx++] = static_cast<std::uint8_t>((t >> 16U) & 0xFFU);
        out[out_idx++] = static_cast<std::uint8_t>((t >> 8U) & 0xFFU);
        out[out_idx++] = static_cast<std::uint8_t>(t & 0xFFU);
    }
    const int v0 = b64_val(key[40]), v1 = b64_val(key[41]), v2 = b64_val(key[42]);
    if (v0 < 0 || v1 < 0 || v2 < 0 || (v2 & 0x03) != 0) { secure_zero(out.data(), out.size()); return std::nullopt; }
    const std::uint32_t last = (static_cast<std::uint32_t>(v0) << 12U) | (static_cast<std::uint32_t>(v1) << 6U) | static_cast<std::uint32_t>(v2);
    out[30] = static_cast<std::uint8_t>((last >> 10U) & 0xFFU);
    out[31] = static_cast<std::uint8_t>((last >> 2U) & 0xFFU);
    return out;
}

bool is_valid_wg_key_base64(std::string_view key) noexcept {
    auto decoded = decode_wg_key_base64(key);
    if (!decoded) return false;
    secure_zero(decoded->data(), decoded->size());
    return true;
}

std::string encode_wg_key_base64(std::span<const std::uint8_t, 32> bytes) {
    static constexpr char kAlpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out(44, '=');
    std::size_t out_idx = 0;
    for (std::size_t i = 0; i < 30U; i += 3U) {
        const std::uint32_t t = (static_cast<std::uint32_t>(bytes[i]) << 16U) | (static_cast<std::uint32_t>(bytes[i + 1U]) << 8U) | static_cast<std::uint32_t>(bytes[i + 2U]);
        out[out_idx++] = kAlpha[(t >> 18U) & 0x3FU];
        out[out_idx++] = kAlpha[(t >> 12U) & 0x3FU];
        out[out_idx++] = kAlpha[(t >> 6U) & 0x3FU];
        out[out_idx++] = kAlpha[t & 0x3FU];
    }
    const std::uint32_t last = (static_cast<std::uint32_t>(bytes[30]) << 10U) | (static_cast<std::uint32_t>(bytes[31]) << 2U);
    out[40] = kAlpha[(last >> 12U) & 0x3FU];
    out[41] = kAlpha[(last >> 6U) & 0x3FU];
    out[42] = kAlpha[last & 0x3FU];
    return out;
}

std::optional<std::string> wg_key_base64_to_hex(std::string_view key) {
    auto raw = decode_wg_key_base64(key);
    if (!raw) return std::nullopt;
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(64, '0');
    for (std::size_t i = 0; i < 32U; ++i) {
        out[i * 2U] = kHex[(raw->at(i) >> 4U) & 0x0FU];
        out[i * 2U + 1U] = kHex[raw->at(i) & 0x0FU];
    }
    secure_zero(raw->data(), raw->size());
    return out;
}

Result<std::vector<CpsTag>> parse_cps_tags(std::string_view expr) {
    if (expr.empty()) return Result<std::vector<CpsTag>>::failure("CPS expression must not be empty");
    if (expr.size() > kMaxCpsRawBytes) return Result<std::vector<CpsTag>>::failure("CPS expression exceeds 32768-byte limit");
    if (!is_valid_utf8(expr)) return Result<std::vector<CpsTag>>::failure("CPS expression contains invalid UTF-8");

    std::vector<CpsTag> tags;
    for (std::size_t pos = 0; pos < expr.size();) {
        while (pos < expr.size() && is_space(expr[pos])) ++pos;
        if (pos >= expr.size()) break;
        if (expr[pos] != '<') return Result<std::vector<CpsTag>>::failure("Unexpected character outside CPS tag");
        const std::size_t close = expr.find('>', pos + 1U);
        if (close == std::string_view::npos) return Result<std::vector<CpsTag>>::failure("Unclosed CPS tag '<'");
        const std::string_view inside = expr.substr(pos + 1U, close - pos - 1U);
        if (inside.find('<') != std::string_view::npos) return Result<std::vector<CpsTag>>::failure("Nested '<' inside CPS tag");
        const std::string_view trimmed = trim_ws(inside);
        if (trimmed.empty()) return Result<std::vector<CpsTag>>::failure("Empty CPS tag '<>'");

        std::size_t sep = 0;
        while (sep < trimmed.size() && !is_space(trimmed[sep])) ++sep;
        const std::string_view name = trimmed.substr(0, sep);
        const std::string_view arg = (sep < trimmed.size()) ? trim_ws(trimmed.substr(sep + 1U)) : std::string_view{};

        CpsTag tag;
        if (name == "b") {
            if (arg.size() < 4U || arg[0] != '0' || (arg[1] != 'x' && arg[1] != 'X')) {
                return Result<std::vector<CpsTag>>::failure("CPS <b> tag requires 0xHEX payload");
            }
            const std::string_view hex = arg.substr(2);
            if (hex.empty() || (hex.size() % 2U) != 0U || hex.size() > kMaxCpsAggregateBytes * 2U) {
                return Result<std::vector<CpsTag>>::failure("CPS <b> tag hex payload invalid length");
            }
            tag.kind = CpsTagKind::Bytes;
            tag.bytes.reserve(hex.size() / 2U);
            for (std::size_t i = 0; i < hex.size(); i += 2U) {
                if (!is_hex(hex[i]) || !is_hex(hex[i + 1U])) return Result<std::vector<CpsTag>>::failure("CPS <b> non-hex digit");
                tag.bytes.push_back(static_cast<std::uint8_t>((hex_nib(hex[i]) << 4U) | hex_nib(hex[i + 1U])));
            }
            tag.length = static_cast<std::uint16_t>(tag.bytes.size());
        } else if (name == "t" || name == "c" || name == "d" || name == "ds") {
            if (!arg.empty()) return Result<std::vector<CpsTag>>::failure("CPS <" + std::string(name) + "> takes no arguments");
            tag.kind = (name == "t") ? CpsTagKind::Timestamp : (name == "c") ? CpsTagKind::Counter
                     : (name == "d") ? CpsTagKind::Data : CpsTagKind::DataString;
            tag.length = (name == "t" || name == "c") ? 4U : 0U;
        } else if (name == "r" || name == "rc" || name == "rd" || name == "dz") {
            const auto count = parse_u16(arg);
            if (!count || *count < 1U || *count > kMaxCpsRepeatCount) {
                return Result<std::vector<CpsTag>>::failure("CPS <" + std::string(name) + "> length must be in 1..1000");
            }
            tag.kind = (name == "r") ? CpsTagKind::RandomBytes : (name == "rc") ? CpsTagKind::RandomChars
                     : (name == "rd") ? CpsTagKind::RandomDigits : CpsTagKind::DataSize;
            tag.length = *count;
        } else {
            return Result<std::vector<CpsTag>>::failure("Unknown CPS tag '<" + std::string(name) + ">'");
        }
        tags.push_back(std::move(tag));
        pos = close + 1U;
    }
    if (tags.empty()) return Result<std::vector<CpsTag>>::failure("CPS expression contains no tags");
    if (cps_decoded_byte_length(tags) > kMaxCpsAggregateBytes) {
        return Result<std::vector<CpsTag>>::failure("Single CPS expression exceeds 8192-byte cap");
    }
    return Result<std::vector<CpsTag>>::success(std::move(tags));
}

std::size_t cps_decoded_byte_length(std::span<const CpsTag> tags) noexcept {
    std::size_t total = 0;
    for (const auto& t : tags) total += (t.kind == CpsTagKind::Bytes) ? t.bytes.size() : static_cast<std::size_t>(t.length);
    return total;
}

bool cps_contains_counter_tag(std::span<const CpsTag> tags) noexcept {
    for (const auto& t : tags) if (t.kind == CpsTagKind::Counter) return true;
    return false;
}

Status validate_cps_expressions(const AwgInterface& iface, bool awg_go_cps_strict) {
    const std::array<std::pair<const char*, const std::optional<std::string>*>, 5> fields{{
        {"I1", &iface.i1}, {"I2", &iface.i2}, {"I3", &iface.i3}, {"I4", &iface.i4}, {"I5", &iface.i5},
    }};
    std::size_t agg = 0;
    std::vector<std::string> warnings;
    for (const auto& [name, opt] : fields) {
        if (!opt->has_value() || opt->value().empty()) continue;
        const auto parsed = parse_cps_tags(opt->value());
        if (!parsed) return Status::failure(std::string(name) + ": " + parsed.error);
        if (cps_contains_counter_tag(parsed.value)) {
            if (awg_go_cps_strict) return Status::failure(std::string(name) + ": CPS <c> unsupported in Option A amneziawg-go/v3");
            warnings.push_back(std::string(name) + ": CPS <c> unsupported in Option A amneziawg-go/v3");
        }
        agg += cps_decoded_byte_length(parsed.value);
        if (agg > kMaxCpsAggregateBytes) return Status::failure("Aggregate I1..I5 CPS decoded size exceeds 8192 bytes");
    }
    return Status::success(std::move(warnings));
}

bool has_awg31_packet_loss_combo(const AwgProfile& profile) noexcept {
    const auto& iface = profile.interface;
    if (!iface.random_trailers.value_or(false)) return false;
    const bool has_pad = iface.s1.value_or(0) > 0 || iface.s2.value_or(0) > 0 || iface.s3.value_or(0) > 0 || iface.s4.value_or(0) > 0;
    if (!has_pad) return false;
    return (iface.h1 && iface.h1->is_range()) || (iface.h2 && iface.h2->is_range()) ||
           (iface.h3 && iface.h3->is_range()) || (iface.h4 && iface.h4->is_range());
}

}  // namespace awgcore::awg
