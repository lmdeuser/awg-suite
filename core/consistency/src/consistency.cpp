#include "consistency/consistency.hpp"

namespace awgcore::consistency {
ConsistencyChecker::ConsistencyChecker(ports::IGeoSource& geo) noexcept : geo_(geo) {}
bool ConsistencyChecker::verify_country(std::string_view expected_cc, std::string_view actual_cc,
                                          ports::GeoPoint& out) const noexcept {
    if (expected_cc.empty() || expected_cc != actual_cc) return false;
    return geo_.lookup_country(expected_cc, out);
}
}  // namespace awgcore::consistency
