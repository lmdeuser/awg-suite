#include "resolver/event_loop.hpp"
#include <atomic>
#include <cstdint>
#include <event2/event.h>
#include <mutex>
#include <new>
#include <sys/eventfd.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace awgcore::resolver {
struct EventLoop::Impl {
    event_base* base{event_base_new()};
    int wakeup_fd{::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)};
    event* wakeup_ev{(base && wakeup_fd >= 0) ? event_new(base, wakeup_fd, EV_READ | EV_PERSIST, &Impl::on_wakeup, this) : nullptr};
    std::thread::id owner_tid{std::this_thread::get_id()};
    std::atomic<bool> stopped{false};
    std::mutex mu;
    std::vector<std::function<void()>> queue;
    Impl() noexcept { if (wakeup_ev) event_add(wakeup_ev, nullptr); }
    static void on_wakeup(int fd, short, void* arg) noexcept {
        auto* self = static_cast<Impl*>(arg); std::uint64_t val = 0;
        while (::read(fd, &val, sizeof(val)) == static_cast<ssize_t>(sizeof(val))) {}
        std::vector<std::function<void()>> todo;
        { std::lock_guard<std::mutex> lk(self->mu); todo.swap(self->queue); }
        for (auto& fn : todo) if (fn) fn();
        if (self->stopped.load(std::memory_order_acquire) && self->base) event_base_loopbreak(self->base);
    }
    ~Impl() noexcept {
        if (wakeup_ev) { event_del(wakeup_ev); event_free(wakeup_ev); }
        if (wakeup_fd >= 0) ::close(wakeup_fd);
        if (base) event_base_free(base);
    }
};
EventLoop::EventLoop() noexcept : impl_(new (std::nothrow) Impl{}) {}
EventLoop::~EventLoop() noexcept { delete impl_; }
bool EventLoop::ok() const noexcept { return impl_ && impl_->base && impl_->wakeup_ev; }
bool EventLoop::on_loop_thread() const noexcept { return impl_ && std::this_thread::get_id() == impl_->owner_tid; }
bool EventLoop::run_once() noexcept { return ok() && on_loop_thread() && event_base_loop(impl_->base, EVLOOP_ONCE) >= 0; }
bool EventLoop::run_nonblock() noexcept { return ok() && on_loop_thread() && event_base_loop(impl_->base, EVLOOP_NONBLOCK) >= 0; }
void EventLoop::run_until_stopped() noexcept { if (ok() && on_loop_thread()) { impl_->stopped.store(false, std::memory_order_release); event_base_dispatch(impl_->base); } }
void EventLoop::stop() noexcept { if (!ok()) return; impl_->stopped.store(true, std::memory_order_release); const std::uint64_t one = 1; (void)::write(impl_->wakeup_fd, &one, sizeof(one)); }
bool EventLoop::post(std::function<void()> fn) noexcept {
    if (!ok() || !fn) return false;
    { std::lock_guard<std::mutex> lk(impl_->mu); impl_->queue.push_back(std::move(fn)); }
    const std::uint64_t one = 1; return ::write(impl_->wakeup_fd, &one, sizeof(one)) == static_cast<ssize_t>(sizeof(one));
}
void* EventLoop::native_handle() const noexcept { return impl_ ? impl_->base : nullptr; }
}  // namespace awgcore::resolver
