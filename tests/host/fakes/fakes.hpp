#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include "awgcore/ports/i_clock.hpp"
#include "awgcore/ports/i_decider.hpp"
#include "awgcore/ports/i_feed_source.hpp"
#include "awgcore/ports/i_geo_source.hpp"
#include "awgcore/ports/i_packet_sink.hpp"
#include "awgcore/ports/i_protect_fd.hpp"
#include "awgcore/ports/i_proto_sink.hpp"
#include "awgcore/ports/i_resolver.hpp"
#include "awgcore/ports/i_rng.hpp"
#include "awgcore/ports/i_status_sink.hpp"

namespace awgcore::fakes {

struct FakeDecider final : ports::IDecider {
    ports::Decision next{ports::Direction::Vpn, "fake_vpn"};
    ports::Decision decide(const ports::FlowKey& flow) const noexcept override {
        if ((flow.dst_ipv4 >> 24U) == 127U) return {ports::Direction::Local, "fake_local"};
        return next;
    }
};

struct FakeResolver final : ports::IResolver {
    std::vector<std::uint8_t> canned{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0};
    std::size_t resolve_wire(std::span<const std::uint8_t> query, std::span<std::uint8_t> reply) noexcept override {
        if (query.size() < 12 || reply.empty()) return 0;
        const std::size_t n = std::min(canned.size(), reply.size());
        std::copy_n(canned.data(), n, reply.data());
        return n;
    }
};

struct FakeClock final : ports::IClock {
    std::int64_t mono{1000};
    std::int64_t boot{1000};
    std::int64_t real{1700000000000LL};
    std::int64_t monotonic_ms() const noexcept override { return mono; }
    std::int64_t boottime_ms() const noexcept override { return boot; }
    std::int64_t realtime_ms() const noexcept override { return real; }
};

struct FakeRng final : ports::IRng {
    std::uint64_t state{0x9E3779B97F4A7C15ULL};
    std::uint64_t next_u64() noexcept override {
        state ^= state >> 12U;
        state ^= state << 25U;
        state ^= state >> 27U;
        return state * 0x2545F4914F6CDD1DULL;
    }
    void fill_bytes(std::span<std::uint8_t> out) noexcept override {
        for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<std::uint8_t>(next_u64() & 0xFFU);
    }
};

struct FakeFeedSource final : ports::IFeedSource {
    std::string payload{"1.2.3.0/24\n"};
    std::size_t read_feed(std::string_view id, std::span<std::uint8_t> out) noexcept override {
        if (id.empty() || out.empty()) return 0;
        const std::size_t n = std::min(payload.size(), out.size());
        for (std::size_t i = 0; i < n; ++i) out[i] = static_cast<std::uint8_t>(payload[i]);
        return n;
    }
};

struct FakeGeoSource final : ports::IGeoSource {
    ports::GeoPoint preset{52.3676, 4.9041, 2.0, 10.0f, "NL"};
    bool lookup_country(std::string_view cc, ports::GeoPoint& out) const noexcept override {
        if (cc != preset.country) return false;
        out = preset;
        return true;
    }
};

struct FakeSink final : ports::IPacketSink, ports::IProtoSink, ports::IStatusSink {
    static constexpr std::size_t kMaxRecorded = 64;
    std::vector<std::vector<std::uint8_t>> packets;
    std::vector<std::pair<std::string, std::vector<std::uint8_t>>> frames;
    std::vector<ports::StatusSnapshot> statuses;

    bool write_packet(std::span<const std::uint8_t> pkt) noexcept override {
        if (packets.size() >= kMaxRecorded) packets.erase(packets.begin());
        packets.emplace_back(pkt.begin(), pkt.end());
        return true;
    }
    bool send_frame(std::string_view tag, std::span<const std::uint8_t> payload) noexcept override {
        if (frames.size() >= kMaxRecorded) frames.erase(frames.begin());
        frames.emplace_back(std::string(tag), std::vector<std::uint8_t>(payload.begin(), payload.end()));
        return true;
    }
    void publish(const ports::StatusSnapshot& snap) noexcept override {
        if (statuses.size() >= kMaxRecorded) statuses.erase(statuses.begin());
        statuses.push_back(snap);
    }
};

struct FakeProtectFd final : ports::IProtectFd {
    static constexpr std::size_t kMaxRecorded = 64;
    bool allow{true};
    std::vector<std::pair<int, std::uint64_t>> calls;
    bool protect_and_bind(int fd, std::uint64_t net_handle) noexcept override {
        if (calls.size() >= kMaxRecorded) calls.erase(calls.begin());
        calls.emplace_back(fd, net_handle);
        return allow;
    }
};

}  // namespace awgcore::fakes
