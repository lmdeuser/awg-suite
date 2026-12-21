#pragma once
#include <functional>

namespace awgcore::resolver {
class EventLoop {
public:
    EventLoop() noexcept;
    ~EventLoop() noexcept;
    EventLoop(const EventLoop&) = delete;
    EventLoop& operator=(const EventLoop&) = delete;
    bool ok() const noexcept;
    bool on_loop_thread() const noexcept;
    bool run_once() noexcept;
    bool run_nonblock() noexcept;
    void run_until_stopped() noexcept;
    void stop() noexcept;
    bool post(std::function<void()> fn) noexcept;
    void* native_handle() const noexcept;
private:
    struct Impl; Impl* impl_{nullptr};
};
}  // namespace awgcore::resolver
