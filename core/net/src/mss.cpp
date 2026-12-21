#include "net/mss.hpp"
#include <algorithm>
#include <cstddef>

namespace awgcore::net {
namespace {

constexpr std::uint16_t rd_u16(std::span<const std::uint8_t> b, std::size_t off) noexcept {
    return static_cast<std::uint16_t>((std::uint16_t{b[off]} << 8U) | b[off + 1U]);
}

constexpr void wr_u16(std::span<std::uint8_t> b, std::size_t off, std::uint16_t v) noexcept {
    b[off] = static_cast<std::uint8_t>(v >> 8U);
    b[off + 1U] = static_cast<std::uint8_t>(v & 0xFFU);
}

std::uint16_t rfc1624_replace16(std::uint16_t old_sum, std::uint16_t old_val, std::uint16_t new_val) noexcept {
    std::uint32_t sum = static_cast<std::uint32_t>(static_cast<std::uint16_t>(~old_sum)) +
                        static_cast<std::uint32_t>(static_cast<std::uint16_t>(~old_val)) +
                        static_cast<std::uint32_t>(new_val);
    while ((sum >> 16U) != 0U) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return static_cast<std::uint16_t>(~sum & 0xFFFFU);
}

}  // namespace

std::uint16_t effective_mss_clamp(std::uint16_t mtu, std::uint16_t configured_mss, bool two_hop) noexcept {
    const std::uint16_t max_for_mtu = (mtu > 40U) ? static_cast<std::uint16_t>(mtu - 40U) : 0U;
    const std::uint16_t bound = two_hop ? std::min<std::uint16_t>(max_for_mtu, kTwoHopMssClamp) : max_for_mtu;
    return (configured_mss == 0U) ? bound : std::min<std::uint16_t>(configured_mss, bound);
}

bool MssClamper::clamp_tcp_syn_mss(std::span<std::uint8_t> ipv4_pkt, std::uint16_t max_mss) const noexcept {
    if (max_mss == 0U || ipv4_pkt.size() < 40U) return false;
    if ((ipv4_pkt[0] >> 4U) != 4U) return false;
    const std::size_t ihl = static_cast<std::size_t>(ipv4_pkt[0] & 0x0FU) * 4U;
    if (ihl < 20U) return false;
    const std::size_t total_len = rd_u16(ipv4_pkt, 2U);
    if (total_len < ihl + 20U || total_len > ipv4_pkt.size()) return false;
    if ((rd_u16(ipv4_pkt, 6U) & 0x1FFFU) != 0U) return false;
    if (ipv4_pkt[9] != 6U) return false;

    auto tcp = ipv4_pkt.subspan(ihl, total_len - ihl);
    const std::size_t data_off = static_cast<std::size_t>(tcp[12] >> 4U) * 4U;
    if (data_off < 20U || data_off > tcp.size()) return false;
    if ((tcp[13] & 0x02U) == 0U) return false;

    bool clamped = false;
    for (std::size_t off = 20U; off < data_off;) {
        const std::uint8_t kind = tcp[off];
        if (kind == 0U) break;
        if (kind == 1U) { ++off; continue; }
        if (off + 1U >= data_off) break;
        const std::uint8_t opt_len = tcp[off + 1U];
        if (opt_len < 2U || off + opt_len > data_off) break;
        if (kind == 2U && opt_len == 4U) {
            const std::uint16_t old_mss = rd_u16(tcp, off + 2U);
            if (old_mss > max_mss) {
                std::uint16_t csum = rd_u16(tcp, 16U);
                if (((off + 2U) & 1U) == 0U) {
                    wr_u16(tcp, off + 2U, max_mss);
                    csum = rfc1624_replace16(csum, old_mss, max_mss);
                } else {
                    const std::size_t w0_off = off + 1U;
                    const std::size_t w1_off = off + 3U;
                    const std::uint16_t old_w0 = rd_u16(tcp, w0_off);
                    const std::uint16_t old_w1 = rd_u16(tcp, w1_off);
                    wr_u16(tcp, off + 2U, max_mss);
                    const std::uint16_t new_w0 = rd_u16(tcp, w0_off);
                    const std::uint16_t new_w1 = rd_u16(tcp, w1_off);
                    csum = rfc1624_replace16(csum, old_w0, new_w0);
                    csum = rfc1624_replace16(csum, old_w1, new_w1);
                }
                wr_u16(tcp, 16U, csum);
                clamped = true;
            }
            break;
        }
        off += opt_len;
    }
    return clamped;
}

}  // namespace awgcore::net
