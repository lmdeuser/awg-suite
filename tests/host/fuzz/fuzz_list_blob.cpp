#include <cstddef>
#include <cstdint>
#include <string_view>

namespace {

constexpr std::size_t kMaxListBytes = 4u * 1024u * 1024u;

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr || size == 0 || size > kMaxListBytes) {
        return 0;
    }
    const std::string_view blob(reinterpret_cast<const char*>(data), size);
    std::size_t pos = 0;
    std::size_t rules = 0;
    while (pos < blob.size() && rules < 16384) {
        const std::size_t nl = blob.find('\n', pos);
        const std::size_t end = (nl == std::string_view::npos) ? blob.size() : nl;
        std::string_view line = blob.substr(pos, end - pos);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        if (!line.empty() && line.front() != '!' && line.front() != '#') {
            const bool allow = line.size() >= 2 && line[0] == '@' && line[1] == '@';
            const std::size_t mod = line.find('$');
            volatile std::size_t tag = (allow ? 1u : 0u) + (mod == std::string_view::npos ? 0u : mod);
            (void)tag;
            ++rules;
        }
        if (nl == std::string_view::npos) {
            break;
        }
        pos = nl + 1;
    }
    return 0;
}
