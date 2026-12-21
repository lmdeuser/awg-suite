#pragma once
#include <string_view>
#include "awgcore/ports/i_geo_source.hpp"

namespace awgcore::consistency {
class ConsistencyChecker {
public:
    explicit ConsistencyChecker(ports::IGeoSource& geo) noexcept;
    bool verify_country(std::string_view expected_cc, std::string_view actual_cc,
                        ports::GeoPoint& out) const noexcept;
private:
    ports::IGeoSource& geo_;
};
}  // namespace awgcore::consistency
