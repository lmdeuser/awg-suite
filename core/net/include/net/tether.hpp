#pragma once
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace awgcore::net {

enum class TetherMode : std::uint8_t {
    Off = 0,
    Dns = 1,
    Full = 2,
};

struct DumpsysTetheringSnapshot {
    bool bpf_offload_enabled{false};
    std::vector<std::string> active_ifaces;
    std::string upstream_iface;
};

struct TetherProbeInput {
    TetherMode configured_mode{TetherMode::Off};
    bool tunnel_active{false};
    bool lockdown_enabled{false};
    bool kill_switch{false};
    bool bpf_offload_enabled{false};
    bool root_available{false};
    bool full_rules_installed{false};
    std::vector<std::string> active_tether_ifaces;
    std::string upstream_iface;
};

struct TetherEvaluation {
    TetherMode configured_mode{TetherMode::Off};
    std::string status_label{"off"};
    bool clients_filtered_dns{false};
    bool clients_routed_vpn{false};
    bool clients_direct_data{false};
    bool clients_keep_internet_under_lockdown{true};
    bool lockdown_enabled{false};
    bool kill_switch{false};
    bool bpf_offload_enabled{false};
    bool root_available{false};
    std::vector<std::string> active_ifaces;
    std::string upstream_iface;
    std::string reason;
};

struct TetherRootPlan {
    bool ok{false};
    std::vector<std::string> commands;
    std::string error;
};

std::optional<TetherMode> parse_tether_mode(std::string_view raw) noexcept;
std::string_view tether_mode_name(TetherMode mode) noexcept;

bool validate_iface_name(std::string_view name) noexcept;
DumpsysTetheringSnapshot parse_dumpsys_tethering(std::string_view dumpsys_text);
std::vector<std::string> parse_ip_json_tether_ifaces(std::string_view ip_addr_json);

TetherEvaluation evaluate_tether(const TetherProbeInput& in);
std::string tether_evaluation_to_json(const TetherEvaluation& ev);

TetherRootPlan build_full_tether_install_commands(
    std::span<const std::string> tether_ifaces,
    std::string_view tun_iface,
    std::uint32_t fwmark,
    std::uint32_t table_id,
    std::uint16_t mss_clamp = 1240U);

TetherRootPlan build_full_tether_remove_commands(
    std::span<const std::string> tether_ifaces,
    std::string_view tun_iface,
    std::uint32_t fwmark,
    std::uint32_t table_id,
    std::uint16_t mss_clamp = 1240U);

std::vector<std::string> detect_tether_leftovers(
    std::string_view ip_rule_output,
    std::string_view iptables_mangle_output,
    std::string_view iptables_nat_output,
    std::uint32_t fwmark,
    std::uint32_t table_id,
    std::string_view iptables_filter_output = {});

std::string tether_root_plan_to_json(const TetherRootPlan& plan);

}  // namespace awgcore::net
