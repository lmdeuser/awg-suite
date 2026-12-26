#pragma once
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace awgcore::policy::detail {

inline bool decode_utf8(std::string_view input, std::vector<std::uint32_t>& out) {
    out.clear();
    std::size_t i = 0;
    while (i < input.size()) {
        const std::uint8_t b0 = static_cast<std::uint8_t>(input[i]);
        std::uint32_t cp = 0;
        std::size_t extra = 0;
        std::uint32_t min_cp = 0;
        if (b0 < 0x80U) {
            cp = b0;
        } else if ((b0 & 0xE0U) == 0xC0U) {
            cp = b0 & 0x1FU;
            extra = 1;
            min_cp = 0x80U;
        } else if ((b0 & 0xF0U) == 0xE0U) {
            cp = b0 & 0x0FU;
            extra = 2;
            min_cp = 0x800U;
        } else if ((b0 & 0xF8U) == 0xF0U) {
            cp = b0 & 0x07U;
            extra = 3;
            min_cp = 0x10000U;
        } else {
            return false;
        }
        if (i + 1 + extra > input.size()) {
            return false;
        }
        for (std::size_t k = 1; k <= extra; ++k) {
            const std::uint8_t bk = static_cast<std::uint8_t>(input[i + k]);
            if ((bk & 0xC0U) != 0x80U) {
                return false;
            }
            cp = (cp << 6U) | (bk & 0x3FU);
        }
        if (cp < min_cp || cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) {
            return false;
        }
        out.push_back(cp);
        i += 1 + extra;
    }
    return true;
}

inline std::uint32_t fold_idna_case(std::uint32_t cp) noexcept {
    if (cp >= 'A' && cp <= 'Z') {
        return cp + ('a' - 'A');
    }
    if ((cp >= 0x00C0U && cp <= 0x00D6U) || (cp >= 0x00D8U && cp <= 0x00DEU)) {
        return cp + 0x20U;
    }
    if (cp >= 0x0410U && cp <= 0x042FU) {
        return cp + 0x20U;
    }
    if (cp == 0x0401U) {
        return 0x0451U;
    }
    if (cp >= 0x0400U && cp <= 0x040FU) {
        return cp + 0x50U;
    }
    return cp;
}

inline char punycode_digit(std::uint32_t d) noexcept {
    return (d < 26U) ? static_cast<char>('a' + d) : static_cast<char>('0' + (d - 26U));
}

inline std::uint32_t punycode_adapt(std::uint32_t delta, std::uint32_t numpoints, bool firsttime) noexcept {
    delta = firsttime ? (delta / 700U) : (delta / 2U);
    delta += delta / numpoints;
    std::uint32_t k = 0;
    while (delta > ((36U - 1U) * 26U) / 2U) {
        delta /= (36U - 1U);
        k += 36U;
    }
    return k + ((36U - 1U + 1U) * delta) / (delta + 38U);
}

inline std::optional<std::string> encode_idna_label(std::string_view label) {
    if (label.empty() || label.size() > 256U) {
        return std::nullopt;
    }
    std::vector<std::uint32_t> cps;
    if (!decode_utf8(label, cps) || cps.empty() || cps.size() > 63U) {
        return std::nullopt;
    }
    bool all_ascii = true;
    for (std::uint32_t& cp : cps) {
        cp = fold_idna_case(cp);
        if (cp >= 0x80U) {
            all_ascii = false;
        }
    }
    if (all_ascii) {
        std::string out;
        out.reserve(cps.size());
        for (std::uint32_t cp : cps) {
            out.push_back(static_cast<char>(cp));
        }
        return out;
    }

    std::string out = "xn--";
    std::uint32_t basic = 0;
    for (std::uint32_t cp : cps) {
        if (cp < 0x80U) {
            out.push_back(static_cast<char>(cp));
            ++basic;
        }
    }
    std::uint32_t handled = basic;
    if (basic > 0) {
        out.push_back('-');
    }

    std::uint32_t n = 128U;
    std::uint32_t delta = 0U;
    std::uint32_t bias = 72U;
    const std::uint32_t total = static_cast<std::uint32_t>(cps.size());
    while (handled < total) {
        std::uint32_t m = std::numeric_limits<std::uint32_t>::max();
        for (std::uint32_t cp : cps) {
            if (cp >= n && cp < m) {
                m = cp;
            }
        }
        if (m - n > (std::numeric_limits<std::uint32_t>::max() - delta) / (handled + 1U)) {
            return std::nullopt;
        }
        delta += (m - n) * (handled + 1U);
        n = m;
        for (std::uint32_t cp : cps) {
            if (cp < n) {
                if (++delta == 0U) {
                    return std::nullopt;
                }
            } else if (cp == n) {
                std::uint32_t q = delta;
                for (std::uint32_t k = 36U;; k += 36U) {
                    const std::uint32_t t = (k <= bias) ? 1U : ((k >= bias + 26U) ? 26U : (k - bias));
                    if (q < t) {
                        break;
                    }
                    out.push_back(punycode_digit(t + ((q - t) % (36U - t))));
                    q = (q - t) / (36U - t);
                }
                out.push_back(punycode_digit(q));
                bias = punycode_adapt(delta, handled + 1U, handled == basic);
                delta = 0U;
                ++handled;
            }
        }
        ++delta;
        ++n;
    }
    return out;
}

}  // namespace awgcore::policy::detail
