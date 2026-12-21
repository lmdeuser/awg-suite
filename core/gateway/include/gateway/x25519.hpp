#pragma once
#include <cstdint>
#include <string>
#include <string_view>

namespace awgcore::gateway {
struct X25519KeyPair {
    std::string private_b64;
    std::string public_b64;
};

X25519KeyPair generate_x25519_keypair() noexcept;
std::string generate_psk_b64() noexcept;
std::uint32_t random_u32_in_range(std::uint32_t lo, std::uint32_t hi) noexcept;
std::string x25519_public_from_private_b64(std::string_view private_b64) noexcept;
void secure_clear(std::string& secret) noexcept;
}  // namespace awgcore::gateway
