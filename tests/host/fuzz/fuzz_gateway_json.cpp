#include <cstddef>
#include <cstdint>

namespace {

constexpr std::size_t kMaxJsonBytes = 4u * 1024u * 1024u;
constexpr std::size_t kMaxNestingDepth = 64;

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr || size == 0 || size > kMaxJsonBytes) {
        return 0;
    }
    std::size_t depth = 0;
    bool in_string = false;
    bool escape = false;
    for (std::size_t i = 0; i < size; ++i) {
        const char ch = static_cast<char>(data[i]);
        if (in_string) {
            if (escape) {
                escape = false;
            } else if (ch == '\\') {
                escape = true;
            } else if (ch == '"') {
                in_string = false;
            }
            continue;
        }
        if (ch == '"') {
            in_string = true;
        } else if (ch == '{' || ch == '[') {
            if (depth >= kMaxNestingDepth) {
                return 0;
            }
            ++depth;
        } else if (ch == '}' || ch == ']') {
            if (depth == 0) {
                return 0;
            }
            --depth;
        }
    }
    return 0;
}
