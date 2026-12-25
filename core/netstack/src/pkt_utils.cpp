#include "tun_bridge_priv.hpp"
#include <algorithm>
#include <cstring>
#include <time.h>

namespace awgcore::netstack {
namespace {

constexpr std::uint16_t rd_u16(std::span<const std::uint8_t> b, std::size_t o) noexcept {
    return static_cast<std::uint16_t>((std::uint16_t{b[o]} << 8U) | b[o + 1U]);
}

constexpr std::uint32_t rd_u32(std::span<const std::uint8_t> b, std::size_t o) noexcept {
    return (std::uint32_t{b[o]} << 24U) | (std::uint32_t{b[o + 1U]} << 16U) |
           (std::uint32_t{b[o + 2U]} << 8U) | std::uint32_t{b[o + 3U]};
}

constexpr void wr_u16(std::span<std::uint8_t> b, std::size_t o, std::uint16_t v) noexcept {
    b[o] = static_cast<std::uint8_t>(v >> 8U);
    b[o + 1U] = static_cast<std::uint8_t>(v & 0xFFU);
}

constexpr void wr_u32(std::span<std::uint8_t> b, std::size_t o, std::uint32_t v) noexcept {
    b[o] = static_cast<std::uint8_t>((v >> 24U) & 0xFFU);
    b[o + 1U] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
    b[o + 2U] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
    b[o + 3U] = static_cast<std::uint8_t>(v & 0xFFU);
}

std::uint16_t fold_cksum(std::uint32_t sum) noexcept {
    while ((sum >> 16U) != 0U) sum = (sum & 0xFFFFU) + (sum >> 16U);
    return static_cast<std::uint16_t>(~sum & 0xFFFFU);
}

std::uint32_t sum_bytes(std::span<const std::uint8_t> b) noexcept {
    std::uint32_t sum = 0;
    for (std::size_t i = 0; i + 1U < b.size(); i += 2U) sum += rd_u16(b, i);
    if ((b.size() & 1U) != 0U) sum += std::uint32_t{b.back()} << 8U;
    return sum;
}

}  // namespace

std::int64_t monotonic_ms_now() noexcept {
    timespec ts{};
    if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return static_cast<std::int64_t>(ts.tv_sec) * 1000LL + static_cast<std::int64_t>(ts.tv_nsec / 1000000LL);
}

std::uint32_t ipv4_hdr_cksum(std::span<const std::uint8_t> hdr) noexcept {
    return fold_cksum(sum_bytes(hdr));
}

std::uint16_t inet_l4_cksum(std::uint32_t src_ip, std::uint32_t dst_ip,
                            std::uint8_t proto, std::span<const std::uint8_t> l4) noexcept {
    std::uint32_t sum = (src_ip >> 16U) + (src_ip & 0xFFFFU) +
                        (dst_ip >> 16U) + (dst_ip & 0xFFFFU) +
                        static_cast<std::uint32_t>(proto) +
                        static_cast<std::uint32_t>(l4.size());
    sum += sum_bytes(l4);
    return fold_cksum(sum);
}

bool parse_ipv4_packet(std::span<const std::uint8_t> pkt, ParsedIpv4& out) noexcept {
    if (pkt.size() < 20U || (pkt[0] >> 4U) != 4U) return false;
    const std::size_t ihl = static_cast<std::size_t>(pkt[0] & 0x0FU) * 4U;
    const std::size_t total_len = rd_u16(pkt, 2U);
    if (ihl < 20U || total_len < ihl || total_len > pkt.size()) return false;
    if ((rd_u16(pkt, 6U) & 0x3FFFU) != 0U) return false;

    out = {};
    out.ihl = ihl;
    out.total_len = total_len;
    out.proto = pkt[9];
    out.src_ip = rd_u32(pkt, 12U);
    out.dst_ip = rd_u32(pkt, 16U);
    out.l4_off = ihl;
    if (out.proto == 6U) {
        if (total_len < ihl + 20U) return false;
        const std::size_t doff = static_cast<std::size_t>(pkt[ihl + 12U] >> 4U) * 4U;
        if (doff < 20U || ihl + doff > total_len) return false;
        out.src_port = rd_u16(pkt, ihl);
        out.dst_port = rd_u16(pkt, ihl + 2U);
        out.tcp_flags = pkt[ihl + 13U];
        out.payload_off = ihl + doff;
        out.payload_len = total_len - out.payload_off;
        return true;
    }
    if (out.proto == 17U) {
        if (total_len < ihl + 8U) return false;
        const std::size_t ulen = rd_u16(pkt, ihl + 4U);
        if (ulen < 8U || ihl + ulen > total_len) return false;
        out.src_port = rd_u16(pkt, ihl);
        out.dst_port = rd_u16(pkt, ihl + 2U);
        out.payload_off = ihl + 8U;
        out.payload_len = ulen - 8U;
        return true;
    }
    if (out.proto == 1U) {
        if (total_len < ihl + 8U) return false;
        out.payload_off = ihl;
        out.payload_len = total_len - ihl;
        return true;
    }
    out.payload_off = ihl;
    out.payload_len = total_len - ihl;
    return true;
}

std::vector<std::uint8_t> build_ipv4_udp(std::uint32_t src_ip, std::uint16_t src_port,
                                         std::uint32_t dst_ip, std::uint16_t dst_port,
                                         std::span<const std::uint8_t> payload) noexcept {
    if (payload.size() > 65507U) return {};
    std::vector<std::uint8_t> p(28U + payload.size(), 0U);
    p[0] = 0x45U;
    wr_u16(p, 2U, static_cast<std::uint16_t>(p.size()));
    wr_u16(p, 6U, 0x4000U);
    p[8] = 64U; p[9] = 17U;
    wr_u32(p, 12U, src_ip); wr_u32(p, 16U, dst_ip);
    wr_u16(p, 10U, static_cast<std::uint16_t>(ipv4_hdr_cksum({p.data(), 20U})));
    wr_u16(p, 20U, src_port); wr_u16(p, 22U, dst_port);
    wr_u16(p, 24U, static_cast<std::uint16_t>(8U + payload.size()));
    if (!payload.empty()) std::memcpy(p.data() + 28U, payload.data(), payload.size());
    std::uint16_t uck = inet_l4_cksum(src_ip, dst_ip, 17U, {p.data() + 20U, 8U + payload.size()});
    if (uck == 0U) uck = 0xFFFFU;
    wr_u16(p, 26U, uck);
    return p;
}

std::vector<std::uint8_t> build_ipv4_tcp_rst(std::span<const std::uint8_t> orig_pkt, const ParsedIpv4& p) noexcept {
    if (p.proto != 6U || (p.tcp_flags & 0x04U) != 0U) return {};
    std::vector<std::uint8_t> r(40U, 0U);
    r[0] = 0x45U; wr_u16(r, 2U, 40U); wr_u16(r, 6U, 0x4000U); r[8] = 64U; r[9] = 6U;
    wr_u32(r, 12U, p.dst_ip); wr_u32(r, 16U, p.src_ip);
    wr_u16(r, 10U, static_cast<std::uint16_t>(ipv4_hdr_cksum({r.data(), 20U})));
    wr_u16(r, 20U, p.dst_port); wr_u16(r, 22U, p.src_port);
    const std::uint32_t seq = rd_u32(orig_pkt, p.l4_off + 4U);
    const std::uint32_t ack = rd_u32(orig_pkt, p.l4_off + 8U);
    if ((p.tcp_flags & 0x10U) != 0U) {
        wr_u32(r, 24U, ack);
        r[33] = 0x04U;
    } else {
        const std::uint32_t inc = static_cast<std::uint32_t>(p.payload_len) + ((p.tcp_flags & 0x02U) ? 1U : 0U) + ((p.tcp_flags & 0x01U) ? 1U : 0U);
        wr_u32(r, 28U, seq + inc);
        r[33] = 0x14U;
    }
    r[32] = 0x50U;
    wr_u16(r, 36U, inet_l4_cksum(p.dst_ip, p.src_ip, 6U, {r.data() + 20U, 20U}));
    return r;
}

std::vector<std::uint8_t> build_ipv4_icmp_unreach(std::span<const std::uint8_t> orig_pkt,
                                                  const ParsedIpv4& p, std::uint8_t code) noexcept {
    const std::size_t quote_len = std::min<std::size_t>(orig_pkt.size(), p.ihl + 8U);
    std::vector<std::uint8_t> r(28U + quote_len, 0U);
    r[0] = 0x45U; wr_u16(r, 2U, static_cast<std::uint16_t>(r.size()));
    r[8] = 64U; r[9] = 1U;
    wr_u32(r, 12U, p.dst_ip); wr_u32(r, 16U, p.src_ip);
    wr_u16(r, 10U, static_cast<std::uint16_t>(ipv4_hdr_cksum({r.data(), 20U})));
    r[20] = 3U; r[21] = code;
    std::memcpy(r.data() + 28U, orig_pkt.data(), quote_len);
    wr_u16(r, 22U, fold_cksum(sum_bytes({r.data() + 20U, 8U + quote_len})));
    return r;
}

std::vector<std::uint8_t> build_ipv4_icmp_echo(std::uint32_t src_ip, std::uint32_t dst_ip,
                                               std::uint16_t icmp_id, std::span<const std::uint8_t> icmp_body) noexcept {
    if (icmp_body.size() < 8U || icmp_body.size() > 65515U) return {};
    std::vector<std::uint8_t> r(20U + icmp_body.size(), 0U);
    r[0] = 0x45U; wr_u16(r, 2U, static_cast<std::uint16_t>(r.size()));
    r[8] = 64U; r[9] = 1U;
    wr_u32(r, 12U, src_ip); wr_u32(r, 16U, dst_ip);
    wr_u16(r, 10U, static_cast<std::uint16_t>(ipv4_hdr_cksum({r.data(), 20U})));
    std::memcpy(r.data() + 20U, icmp_body.data(), icmp_body.size());
    wr_u16(r, 24U, icmp_id);
    wr_u16(r, 22U, 0U);
    wr_u16(r, 22U, fold_cksum(sum_bytes({r.data() + 20U, icmp_body.size()})));
    return r;
}

bool rewrite_ipv4_tcp_nat(std::span<std::uint8_t> pkt, std::size_t ihl,
                          std::uint32_t new_src_ip, std::uint16_t new_src_port,
                          std::uint32_t new_dst_ip, std::uint16_t new_dst_port) noexcept {
    if (pkt.size() < ihl + 20U) return false;
    const std::size_t total_len = rd_u16(pkt, 2U);
    if (total_len > pkt.size() || total_len < ihl + 20U) return false;
    wr_u32(pkt, 12U, new_src_ip);
    wr_u32(pkt, 16U, new_dst_ip);
    wr_u16(pkt, 10U, 0U);
    wr_u16(pkt, 10U, static_cast<std::uint16_t>(ipv4_hdr_cksum({pkt.data(), ihl})));
    wr_u16(pkt, ihl, new_src_port);
    wr_u16(pkt, ihl + 2U, new_dst_port);
    wr_u16(pkt, ihl + 16U, 0U);
    wr_u16(pkt, ihl + 16U, inet_l4_cksum(new_src_ip, new_dst_ip, 6U, {pkt.data() + ihl, total_len - ihl}));
    return true;
}

}  // namespace awgcore::netstack
