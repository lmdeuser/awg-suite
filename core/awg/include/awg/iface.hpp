#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include "awgcore/ports/i_protect_fd.hpp"
#include "awgcore/ports/i_tunnel_iface.hpp"

namespace awgcore::awg {

struct AwgBridgeApi {
    std::int64_t (*create)(std::int32_t mtu, void* protect_fn, void* protect_ctx){nullptr};
    std::int32_t (*set_uapi)(std::int64_t handle, char* uapi){nullptr};
    char* (*get_uapi)(std::int64_t handle){nullptr};
    std::int32_t (*up)(std::int64_t handle){nullptr};
    std::int32_t (*down)(std::int64_t handle){nullptr};
    std::int32_t (*rebind)(std::int64_t handle){nullptr};
    std::int32_t (*write_packet)(std::int64_t handle, void* buf, std::int32_t len){nullptr};
    std::int32_t (*read_packet)(std::int64_t handle, void* buf, std::int32_t cap, std::int32_t timeout_ms){nullptr};
    std::int32_t (*stats)(std::int64_t handle, std::uint64_t* tx_out, std::uint64_t* rx_out, std::int64_t* last_hs_out){nullptr};
    void (*close)(std::int64_t handle){nullptr};
    void (*free_str)(char* p){nullptr};
};

class GoAwgIface final : public ports::ITunnelIface {
public:
    GoAwgIface(AwgBridgeApi api, ports::IProtectFd& protect,
               std::uint64_t net_handle = 0, std::uint16_t mtu = 1280) noexcept;
    ~GoAwgIface() override;

    GoAwgIface(const GoAwgIface&) = delete;
    GoAwgIface& operator=(const GoAwgIface&) = delete;

    bool up() noexcept override;
    bool down() noexcept override;
    bool rebind(std::uint64_t net_handle) noexcept override;
    bool write_packet(std::span<const std::uint8_t> pkt) noexcept override;
    std::size_t read_packet(std::span<std::uint8_t> out, std::int32_t timeout_ms) noexcept override;
    bool set_uapi(std::string_view uapi) noexcept override;
    bool get_uapi(std::string& out) const noexcept override;
    bool stats(ports::IfaceStats& out) const noexcept override;
    std::uint16_t mtu() const noexcept override;

    std::int64_t handle() const noexcept { return handle_; }
    std::uint64_t net_handle() const noexcept { return net_handle_.load(std::memory_order_acquire); }
    int on_protect_fd(int fd) noexcept;

private:
    bool ensure_created() noexcept;

    AwgBridgeApi api_{};
    ports::IProtectFd& protect_;
    std::atomic<std::uint64_t> net_handle_{0};
    std::uint16_t mtu_{1280};
    std::int64_t handle_{0};
};

}  // namespace awgcore::awg
