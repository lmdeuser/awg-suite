#include "t29.hpp"
#include <iostream>

int main() {
    const auto result = awgcore::parity::replay();
    std::cout << "T29 " << result << '\n';
    return result.starts_with("FAIL") ? 1 : 0;
}
