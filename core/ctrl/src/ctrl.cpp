#include "ctrl/ctrl.hpp"

namespace awgcore::ctrl {
CtrlDispatcher::CtrlDispatcher(ports::IStatusSink& sink) noexcept : sink_(sink) {}
bool CtrlDispatcher::dispatch_status(std::string_view cmd, const ports::StatusSnapshot& snap) noexcept {
    if (cmd != "status") return false;
    sink_.publish(snap);
    return true;
}
}  // namespace awgcore::ctrl
