#include <cstddef>
#include <cstdint>

namespace {

constexpr std::size_t kMaxDnsPacketBytes = 65535;
constexpr std::size_t kDnsHeaderBytes = 12;

bool skip_qname(const std::uint8_t* data, std::size_t size, std::size_t& offset) {
    std::size_t steps = 0;
    while (offset < size && steps < 128) {
        const std::uint8_t len = data[offset];
        if (len == 0) {
            ++offset;
            return true;
        }
        if ((len & 0xC0u) == 0xC0u) {
            if (offset + 1 >= size) {
                return false;
            }
            offset += 2;
            return true;
        }
        if ((len & 0xC0u) != 0 || len > 63 || offset + 1 + len > size) {
            return false;
        }
        offset += 1 + static_cast<std::size_t>(len);
        ++steps;
    }
    return false;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr || size < kDnsHeaderBytes || size > kMaxDnsPacketBytes) {
        return 0;
    }
    const std::uint16_t qdcount =
        static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[4]) << 8) | data[5]);
    std::size_t offset = kDnsHeaderBytes;
    const std::uint16_t capped_qd = qdcount > 16 ? 16 : qdcount;
    for (std::uint16_t i = 0; i < capped_qd; ++i) {
        if (!skip_qname(data, size, offset)) {
            return 0;
        }
        if (offset + 4 > size) {
            return 0;
        }
        offset += 4;
    }
    return 0;
}
