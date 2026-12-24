#include "gateway/x25519.hpp"
#include <sodium.h>
#include <array>

namespace awgcore::gateway {
namespace {
std::string encode_key(const unsigned char* raw) {
    std::array<char, sodium_base64_ENCODED_LEN(crypto_box_SECRETKEYBYTES, sodium_base64_VARIANT_ORIGINAL)> out{};
    if (!sodium_bin2base64(out.data(), out.size(), raw, crypto_box_SECRETKEYBYTES, sodium_base64_VARIANT_ORIGINAL)) {
        return {};
    }
    auto encoded = std::string(out.data());
    sodium_memzero(out.data(), out.size());
    return encoded;
}
}

void secure_clear(std::string& secret) noexcept {
    if (!secret.empty()) sodium_memzero(secret.data(), secret.size());
}

X25519KeyPair generate_x25519_keypair() noexcept {
    if (sodium_init() < 0) return {};
    std::array<unsigned char, crypto_box_SECRETKEYBYTES> priv{};
    std::array<unsigned char, crypto_box_PUBLICKEYBYTES> pub{};
    if (crypto_box_keypair(pub.data(), priv.data()) != 0) {
        sodium_memzero(priv.data(), priv.size());
        sodium_memzero(pub.data(), pub.size());
        return {};
    }
    X25519KeyPair out{encode_key(priv.data()), encode_key(pub.data())};
    sodium_memzero(priv.data(), priv.size());
    sodium_memzero(pub.data(), pub.size());
    return out;
}

std::string generate_psk_b64() noexcept {
    if (sodium_init() < 0) return {};
    std::array<unsigned char, 32> raw{};
    randombytes_buf(raw.data(), raw.size());
    auto out = encode_key(raw.data());
    sodium_memzero(raw.data(), raw.size());
    return out;
}

std::uint32_t random_u32_in_range(std::uint32_t lo, std::uint32_t hi) noexcept {
    if (hi <= lo || sodium_init() < 0) return lo;
    return lo + randombytes_uniform(hi - lo + 1U);
}

std::string x25519_public_from_private_b64(std::string_view private_b64) noexcept {
    if (private_b64.empty() || private_b64.size() > 128 || sodium_init() < 0) return {};
    std::array<unsigned char, crypto_box_SECRETKEYBYTES> priv{};
    std::size_t priv_len = 0;
    const int rc = sodium_base642bin(priv.data(), priv.size(), private_b64.data(), private_b64.size(), nullptr,
                                     &priv_len, nullptr, sodium_base64_VARIANT_ORIGINAL);
    if (rc != 0 || priv_len != priv.size()) {
        sodium_memzero(priv.data(), priv.size());
        return {};
    }
    std::array<unsigned char, crypto_box_PUBLICKEYBYTES> pub{};
    const int derive_rc = crypto_scalarmult_base(pub.data(), priv.data());
    sodium_memzero(priv.data(), priv.size());
    if (derive_rc != 0) {
        sodium_memzero(pub.data(), pub.size());
        return {};
    }
    auto out = encode_key(pub.data());
    sodium_memzero(pub.data(), pub.size());
    return out;
}
}  // namespace awgcore::gateway
