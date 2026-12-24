#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "awgcore/ports/i_ssh_transport.hpp"

namespace awgcore::service {

enum class AwgVersion : std::uint8_t { Awg15, Awg20, Awg31 };
enum class CpsPreset : std::uint8_t { None, QuicInitial, DnsQuery, StunBinding, Custom };

struct CpsParameters {
    int jc{4};
    int jmin{8};
    int jmax{80};
    int s1{15};
    int s2{25};
    int s3{30};
    int s4{40};
    std::string h1{"100000100"};
    std::string h2{"200000200"};
    std::string h3{"300000300"};
    std::string h4{"400000400"};
    std::string i1;
    std::string i2;
    std::string i3;
    std::string i4;
    std::string i5;
    bool random_trailers{false};
    bool disable_cookies{false};
};

struct ContainerInfo {
    std::string name;
    std::string image;
    std::string state;
    std::string status;
    std::string ports;
};

struct PreflightReport {
    bool ok{false};
    std::string error;
    bool is_root{false};
    bool has_sudo{false};
    std::string os_id;
    std::string os_version;
    std::string os_pretty_name;
    std::string kernel_release;
    bool has_lib_modules{false};
    bool has_kernel_amneziawg{false};
    bool has_docker{false};
    bool docker_running{false};
    bool udp_port_free{false};
    std::uint64_t ram_total_mib{0};
    std::uint64_t ram_available_mib{0};
    std::uint64_t disk_free_mib{0};
    bool has_opt_amnezia{false};
    std::vector<ContainerInfo> existing_containers;
    std::string host_key_sha256;
    bool host_key_changed{false};
    bool needs_trust_confirm{false};
};

struct AdoptedPeerSummary {
    std::string public_key;
    std::string name;
    std::string creation_date;
};

struct AdoptedServerInfo {
    bool ok{false};
    std::string error;
    std::string os_pretty_name;
    std::string primary_container;
    std::string awg_conf_path;
    std::string clients_table_path;
    std::string awg_conf_raw;
    std::string clients_table_raw;
    std::uint16_t listen_port{0};
    std::string server_address;
    std::string server_public_key;
    bool dns_container_running{false};
    std::vector<ContainerInfo> containers;
    std::vector<AdoptedPeerSummary> peers;
    std::string host_key_sha256;
    bool host_key_changed{false};
    bool needs_trust_confirm{false};
};

struct DeployConfig {
    std::string container_name{"amnezia-awg2"};
    AwgVersion awg_version{AwgVersion::Awg20};
    CpsPreset cps_preset{CpsPreset::QuicInitial};
    CpsParameters cps{};
    std::uint16_t listen_port{51820};
    std::string subnet_cidr{"10.8.1.0/24"};
    std::string server_tunnel_ip{"10.8.1.1/24"};
    std::string dns1{"1.1.1.1"};
    std::string dns2{"9.9.9.9"};
    int mtu{1280};
    bool enable_bbr{true};
    bool enable_firewall{true};
    bool prefer_kernel_module{true};
    std::string awg_base_image{"amneziavpn/amneziawg-go:latest"};
    std::string dns_base_image{"mvance/unbound:latest"};
};

struct DeployResult {
    bool ok{false};
    std::string message;
    std::string detail;
    std::string server_public_key;
    std::string host_key_sha256;
    bool host_key_changed{false};
    bool needs_trust_confirm{false};
};

struct PeerEntry {
    std::string public_key;
    std::string name;
    std::string creation_date;
    std::string allowed_ips;
    std::string endpoint;
    std::uint64_t rx_bytes{0};
    std::uint64_t tx_bytes{0};
    std::uint64_t last_handshake_epoch{0};
    std::string preshared_key;
};

struct CreatedPeerResult {
    bool ok{false};
    std::string error;
    std::string detail;
    std::optional<PeerEntry> peer;
    std::string conf_text;
    std::string vpn_uri;
    std::string host_key_sha256;
    bool host_key_changed{false};
    bool needs_trust_confirm{false};
};

struct PeerListResult {
    bool ok{false};
    std::string error;
    std::vector<PeerEntry> peers;
    std::string host_key_sha256;
    bool host_key_changed{false};
    bool needs_trust_confirm{false};
};

struct PeerOpResult {
    bool ok{false};
    std::string error;
    std::string detail;
    std::string host_key_sha256;
    bool host_key_changed{false};
    bool needs_trust_confirm{false};
};

std::string build_cve_2026_98432_rule_sh();
CpsParameters make_cps_preset(AwgVersion version, CpsPreset preset);

class ServerDeployer {
public:
    explicit ServerDeployer(ports::ISshTransport& ssh) noexcept;

    PreflightReport preflight_probe(const ports::SshSpec& spec,
                                    std::uint16_t check_udp_port = 51820);
    AdoptedServerInfo adopt_existing(const ports::SshSpec& spec);
    DeployResult deploy_fresh(const ports::SshSpec& spec, const DeployConfig& cfg);

private:
    ports::ISshTransport& ssh_;
};

class PeerRegistry {
public:
    explicit PeerRegistry(ports::ISshTransport& ssh) noexcept;

    static std::string allocate_next_ipv4_cidr(std::string_view awg_conf_raw);

    PeerListResult list_peers(const ports::SshSpec& spec,
                              std::string_view container_name = "amnezia-awg2");
    CreatedPeerResult create_one_time_peer(const ports::SshSpec& spec,
                                           std::string_view peer_name,
                                           std::string_view endpoint_host,
                                           std::string_view container_name = "amnezia-awg2",
                                           std::string_view dns1 = "1.1.1.1",
                                           std::string_view dns2 = "9.9.9.9",
                                           bool with_preshared_key = true);
    PeerOpResult rename_peer(const ports::SshSpec& spec,
                             std::string_view public_key,
                             std::string_view new_name,
                             std::string_view container_name = "amnezia-awg2");
    PeerOpResult revoke_peer(const ports::SshSpec& spec,
                             std::string_view public_key,
                             std::string_view container_name = "amnezia-awg2");

private:
    ports::ISshTransport& ssh_;
};

}  // namespace awgcore::service
