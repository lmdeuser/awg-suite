#include <gtest/gtest.h>
#include <sodium.h>
#include <array>
#include <string>
#include "gateway/x25519.hpp"

namespace {
std::array<unsigned char, 32> decode_key(const std::string& text) {
    std::array<unsigned char, 32> out{};
    std::size_t out_len = 0;
    const int rc = sodium_base642bin(out.data(), out.size(), text.c_str(), text.size(), nullptr,
                                     &out_len, nullptr, sodium_base64_VARIANT_ORIGINAL);
    EXPECT_EQ(rc, 0);
    EXPECT_EQ(out_len, out.size());
    return out;
}

TEST(X25519, GeneratesWireGuardKeysAndDerivesPublic) {
    auto first = awgcore::gateway::generate_x25519_keypair();
    auto second = awgcore::gateway::generate_x25519_keypair();
    ASSERT_FALSE(first.private_b64.empty());
    ASSERT_FALSE(first.public_b64.empty());
    ASSERT_FALSE(second.private_b64.empty());
    EXPECT_NE(first.private_b64, second.private_b64);
    EXPECT_NE(first.public_b64, second.public_b64);
    const auto raw_private = decode_key(first.private_b64);
    const auto raw_public = decode_key(first.public_b64);
    EXPECT_EQ(raw_public, decode_key(awgcore::gateway::x25519_public_from_private_b64(first.private_b64)));
    EXPECT_NE(raw_private, raw_public);
    EXPECT_TRUE(awgcore::gateway::x25519_public_from_private_b64("not base64").empty());
    awgcore::gateway::secure_clear(first.private_b64);
    EXPECT_EQ(first.private_b64, std::string(first.private_b64.size(), '\0'));
}
}  // namespace
