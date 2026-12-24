#include "awg/iface.hpp"

namespace awgcore::awg {
namespace {

extern "C" int awg_go_protect_trampoline(void* ctx, int fd) {
    if (!ctx || fd < 0) return 0;
    return static_cast<GoAwgIface*>(ctx)->on_protect_fd(fd);
}

}  // namespace

GoAwgIface::GoAwgIface(AwgBridgeApi api, ports::IProtectFd& protect,
                       std::uint64_t net_handle, std::uint16_t mtu) noexcept
    : api_(api), protect_(protect), net_handle_(net_handle), mtu_(mtu ? mtu : 1280U) {}

GoAwgIface::~GoAwgIface() {
    if (handle_ > 0 && api_.close) {
        api_.close(handle_);
        handle_ = 0;
    }
}

int GoAwgIface::on_protect_fd(int fd) noexcept {
    if (fd < 0) return 0;
    return protect_.protect_and_bind(fd, net_handle_.load(std::memory_order_acquire)) ? 1 : 0;
}

bool GoAwgIface::ensure_created() noexcept {
    if (handle_ > 0) return true;
    if (!api_.create) return false;
    const std::int64_t h = api_.create(static_cast<std::int32_t>(mtu_),
                                       reinterpret_cast<void*>(&awg_go_protect_trampoline),
                                       static_cast<void*>(this));
    if (h <= 0) return false;
    handle_ = h;
    return true;
}

bool GoAwgIface::up() noexcept {
    if (!ensure_created() || !api_.up) return false;
    return api_.up(handle_) == 0;
}

bool GoAwgIface::down() noexcept {
    if (handle_ <= 0 || !api_.down) return false;
    return api_.down(handle_) == 0;
}

bool GoAwgIface::rebind(std::uint64_t net_handle) noexcept {
    net_handle_.store(net_handle, std::memory_order_release);
    if (handle_ <= 0 || !api_.rebind) return false;
    return api_.rebind(handle_) == 0;
}

bool GoAwgIface::write_packet(std::span<const std::uint8_t> pkt) noexcept {
    if (pkt.empty() || !ensure_created() || !api_.write_packet) return false;
    return api_.write_packet(handle_, const_cast<std::uint8_t*>(pkt.data()),
                             static_cast<std::int32_t>(pkt.size())) == 0;
}

std::size_t GoAwgIface::read_packet(std::span<std::uint8_t> out, std::int32_t timeout_ms) noexcept {
    if (handle_ <= 0 || out.empty() || !api_.read_packet) return 0U;
    const std::int32_t rc = api_.read_packet(handle_, out.data(),
                                             static_cast<std::int32_t>(out.size()), timeout_ms);
    return rc > 0 ? static_cast<std::size_t>(rc) : 0U;
}

bool GoAwgIface::set_uapi(std::string_view uapi) noexcept {
    if (!ensure_created() || !api_.set_uapi) return false;
    std::string buf(uapi);
    return api_.set_uapi(handle_, buf.data()) == 0;
}

bool GoAwgIface::get_uapi(std::string& out) const noexcept {
    out.clear();
    if (handle_ <= 0 || !api_.get_uapi || !api_.free_str) return false;
    char* raw = api_.get_uapi(handle_);
    if (!raw) return false;
    out.assign(raw);
    api_.free_str(raw);
    return true;
}

bool GoAwgIface::stats(ports::IfaceStats& out) const noexcept {
    out = {};
    if (handle_ <= 0 || !api_.stats) return false;
    return api_.stats(handle_, &out.tx_bytes, &out.rx_bytes, &out.last_handshake_epoch_s) == 0;
}

std::uint16_t GoAwgIface::mtu() const noexcept { return mtu_; }

}  // namespace awgcore::awg
