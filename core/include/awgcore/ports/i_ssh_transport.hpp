#pragma once
#include <cstdint>
#include <string>
#include <string_view>

namespace awgcore::ports {

struct SshSpec {
    std::string host;
    std::uint16_t port{22};
    std::string user;
    std::string password;
    std::string private_key;
    std::string passphrase;
    std::string pinned_host_key;
    std::int32_t timeout_ms{15000};
};

struct SshResult {
    bool ok{false};
    int exit_code{-1};
    std::string stdout_text;
    std::string stderr_text;
    std::string host_key_sha256;
    bool host_key_changed{false};
    std::string error;
    bool needs_trust_confirm{false};
};

class ISshTransport {
public:
    virtual ~ISshTransport() = default;
    virtual SshResult exec(const SshSpec& spec,
                           std::string_view cmd,
                           std::string_view stdin_data = {}) = 0;
};

}  // namespace awgcore::ports
