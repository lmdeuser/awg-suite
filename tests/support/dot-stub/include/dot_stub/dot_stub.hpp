#pragma once
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <vector>
namespace awgcore::resolver { class EventLoop; }
namespace awgcore::test_support {
enum class StubCertMode { GoodSan, WrongSan };
using QueryHandler = std::function<std::vector<std::uint8_t>(std::span<const std::uint8_t>)>;
struct DotStubOptions { StubCertMode mode{StubCertMode::GoodSan}; std::string temp_dir; QueryHandler handler; };
class DotStubServer {
public:
    DotStubServer(awgcore::resolver::EventLoop& loop, DotStubOptions opts) noexcept;
    ~DotStubServer() noexcept;
    DotStubServer(const DotStubServer&) = delete;
    DotStubServer& operator=(const DotStubServer&) = delete;
    bool ok() const noexcept;
    std::uint16_t port() const noexcept;
    const std::string& bundle_path() const noexcept;
    const std::string& wrong_bundle_path() const noexcept;
    void set_cert_mode(StubCertMode mode) noexcept;
    std::uint64_t queries_served() const noexcept;
    std::uint64_t tls_handshakes() const noexcept;
private:
    struct Impl;
    Impl* impl_{nullptr};
};
}  // namespace awgcore::test_support
