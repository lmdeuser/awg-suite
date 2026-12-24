#include "netstack/netstack.hpp"

namespace awgcore::netstack {
FlowRouter::FlowRouter(ports::IDecider& decider, ports::IPacketSink& vpn_sink, ports::IPacketSink& direct_sink) noexcept
    : decider_(decider), vpn_sink_(vpn_sink), direct_sink_(direct_sink) {}
ports::Direction FlowRouter::route_packet(const ports::FlowKey& flow, std::span<const std::uint8_t> pkt) noexcept {
    const auto d = decider_.decide(flow);
    if (d.dir == ports::Direction::Vpn) {
        if (!vpn_sink_.write_packet(pkt)) return ports::Direction::Block;
    } else if (d.dir == ports::Direction::Direct) {
        if (!direct_sink_.write_packet(pkt)) return ports::Direction::Block;
    }
    return d.dir;
}
}  // namespace awgcore::netstack
