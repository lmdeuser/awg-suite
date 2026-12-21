#pragma once
#include <string_view>
#include "awgcore/ports/types.hpp"

namespace awgcore::ports {
class IGeoSource {
public:
    virtual ~IGeoSource() = default;
    virtual bool lookup_country(std::string_view cc, GeoPoint& out) const noexcept = 0;
};
}  // namespace awgcore::ports
