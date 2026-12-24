#pragma once
#include <string_view>
#include "awgcore/ports/i_status_sink.hpp"

namespace awgcore::ctrl {
class CtrlDispatcher {
public:
    explicit CtrlDispatcher(ports::IStatusSink& sink) noexcept;
    bool dispatch_status(std::string_view cmd, const ports::StatusSnapshot& snap) noexcept;
private:
    ports::IStatusSink& sink_;
};
}  // namespace awgcore::ctrl
