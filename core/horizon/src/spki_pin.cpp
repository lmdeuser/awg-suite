#include "horizon/probe.hpp"
#include <cctype>
#include "util.hpp"

namespace awgcore::horizon {
namespace {

int b64_digit(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
        return c - '0' + 52;
    }
    if (c == '+') {
        return 62;
    }
    if (c == '/') {
        return 63;
    }
    return -1;
}

bool decode_base64_32(std::string_view in, std::uint8_t out[32]) noexcept {
    if (in.size() != 44 || in[43] != '=') {
        return false;
    }
    std::size_t oi = 0;
    for (std::size_t i = 0; i < 44; i += 4) {
        const int a = b64_digit(in[i]);
        const int b = b64_digit(in[i + 1]);
        const int c = (in[i + 2] == '=') ? -2 : b64_digit(in[i + 2]);
        const int d = (in[i + 3] == '=') ? -2 : b64_digit(in[i + 3]);
        if (a < 0 || b < 0 || c == -1 || d == -1) {
            return false;
        }
        if (c == -2 && d != -2) {
            return false;
        }
        if (i < 40 && (c == -2 || d == -2)) {
            return false;
        }
        if (i == 40 && (c == -2 || d != -2)) {
            return false;
        }
        const std::uint32_t v =
            (static_cast<std::uint32_t>(a) << 18U) |
            (static_cast<std::uint32_t>(b) << 12U) |
            (static_cast<std::uint32_t>(c < 0 ? 0 : c) << 6U) |
            static_cast<std::uint32_t>(d < 0 ? 0 : d);
        if (i == 40 && (v & 0xFFU) != 0U) {
            return false;
        }
        out[oi++] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
        out[oi++] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
        if (oi < 32) {
            out[oi++] = static_cast<std::uint8_t>(v & 0xFFU);
        }
    }
    return oi == 32;
}

}  // namespace

std::optional<std::string> normalize_spki_pin(std::string_view raw) {
    raw = detail::trim_ws(raw);
    if (raw.size() > 8 && detail::lower_str(raw.substr(0, 8)) == "sha256//") {
        std::uint8_t dec[32]{};
        if (!decode_base64_32(raw.substr(8), dec)) {
            return std::nullopt;
        }
        static constexpr char kHex[] = "0123456789abcdef";
        std::string hex;
        hex.reserve(64);
        for (std::uint8_t b : dec) {
            hex.push_back(kHex[b >> 4U]);
            hex.push_back(kHex[b & 0xFU]);
        }
        return hex;
    }
    std::string hex;
    hex.reserve(64);
    for (char c : raw) {
        if (c == ':') {
            continue;
        }
        const char lc = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        const bool is_hex = (lc >= '0' && lc <= '9') || (lc >= 'a' && lc <= 'f');
        if (!is_hex) {
            return std::nullopt;
        }
        hex.push_back(lc);
    }
    if (hex.size() != 64) {
        return std::nullopt;
    }
    return hex;
}

HomeDotRecheck::HomeDotRecheck(ports::IClock& clock) noexcept : clock_(clock) {}

bool HomeDotRecheck::update(
    const HorizonEvaluation& eval,
    bool tunnel_active,
    const std::function<bool()>& dot_probe_ok) {
    if (tunnel_active || !eval.trusted || eval.root_fallback_gateway.empty()) {
        fallback_active_ = false;
        fallback_gw_.clear();
        next_recheck_ms_ = 0;
        return false;
    }
    const std::int64_t now = clock_.monotonic_ms();
    if (fallback_active_ && fallback_gw_ == eval.root_fallback_gateway && now < next_recheck_ms_) {
        return true;
    }
    const bool ok = dot_probe_ok ? dot_probe_ok() : false;
    if (ok) {
        fallback_active_ = false;
        fallback_gw_.clear();
        next_recheck_ms_ = 0;
        return false;
    }
    fallback_active_ = true;
    fallback_gw_ = eval.root_fallback_gateway;
    next_recheck_ms_ = now + kHomeDotRecheckIntervalMs;
    return true;
}

bool HomeDotRecheck::fallback_active() const noexcept {
    return fallback_active_;
}

std::string_view HomeDotRecheck::fallback_gateway() const noexcept {
    return fallback_gw_;
}

std::int64_t HomeDotRecheck::next_recheck_ms() const noexcept {
    return next_recheck_ms_;
}

}  // namespace awgcore::horizon
