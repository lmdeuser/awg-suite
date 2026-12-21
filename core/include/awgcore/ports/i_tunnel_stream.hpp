#pragma once
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>

namespace awgcore::ports {
class ITunnelStreamListener { public:
    virtual ~ITunnelStreamListener() = default;
    virtual void on_stream_connected() noexcept = 0;
    virtual void on_stream_readable() noexcept = 0;
    virtual void on_stream_writable() noexcept = 0;
    virtual void on_stream_eof() noexcept = 0;
    virtual void on_stream_closed(int err) noexcept = 0;
};
class ITunnelStream { public:
    virtual ~ITunnelStream() = default;
    virtual int read(std::span<std::uint8_t> dst, bool& would_block, bool& eof) noexcept = 0;
    virtual int write(std::span<const std::uint8_t> src, bool& would_block) noexcept = 0;
    virtual void shutdown_write() noexcept = 0;
    virtual void set_read_paused(bool paused) noexcept = 0;
    virtual void close() noexcept = 0;
    virtual int poll_fd() const noexcept { return -1; }
};
class ITunnelStreamTransport { public:
    virtual ~ITunnelStreamTransport() = default;
    virtual std::unique_ptr<ITunnelStream> open_tcp_stream(std::string_view ip, std::uint16_t port, ITunnelStreamListener& listener) noexcept = 0;
};
}  // namespace awgcore::ports
