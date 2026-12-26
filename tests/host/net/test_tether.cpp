#include <gtest/gtest.h>
#include <string>
#include <vector>
#include "net/tether.hpp"

namespace {
using namespace awgcore::net;

TEST(TetherTest, ParsesDumpsysTetheringOffloadAndActiveIfaces) {
    const std::string sample =
        "Tethering:\n"
        "  Configuration:\n"
        "    enableBpfOffload: true\n"
        "  Tether state:\n"
        "    rndis0 - TetheredState - lastError = 0\n"
        "    ap0 - TetheredState - lastError = 0\n"
        "    softap1 - LocalOnlyHotspotState - lastError = 0\n"
        "    Current upstream interface(s): [wlan0]\n"
        "  BPF offload:\n"
        "    mIsBpfEnabled: true\n";
    const auto parsed = parse_dumpsys_tethering(sample);
    EXPECT_TRUE(parsed.bpf_offload_enabled);
    EXPECT_TRUE(parse_dumpsys_tethering("enableBpfOffload=true\n").bpf_offload_enabled);
    ASSERT_EQ(parsed.active_ifaces.size(), 2U);
    EXPECT_EQ(parsed.active_ifaces[0], "rndis0");
    EXPECT_EQ(parsed.active_ifaces[1], "ap0");
    EXPECT_EQ(parsed.upstream_iface, "wlan0");
}

TEST(TetherTest, ParsesIpJsonAddrTetherInterfacesSafely) {
    const std::string ip_json =
        "[{\"ifname\":\"lo\",\"operstate\":\"UNKNOWN\"},"
        "{\"ifname\":\"wlan0\",\"operstate\":\"UP\"},"
        "{\"ifname\":\"ap0\",\"operstate\":\"UP\"},"
        "{\"ifname\":\"rndis0\",\"operstate\":\"UP\"},"
        "{\"ifname\":\"ap1\",\"operstate\":\"DOWN\"},"
        "{\"ifname\":\"ap0;rm\",\"operstate\":\"UP\"}]";
    const auto ifaces = parse_ip_json_tether_ifaces(ip_json);
    ASSERT_EQ(ifaces.size(), 2U);
    EXPECT_EQ(ifaces[0], "ap0");
    EXPECT_EQ(ifaces[1], "rndis0");
}

TEST(TetherTest, EvaluatesDnsDegradedOffloadRiskOffAndLockdownMatrix) {
    TetherProbeInput in;
    in.configured_mode = TetherMode::Dns;
    in.tunnel_active = true;
    in.lockdown_enabled = true;
    in.kill_switch = false;
    in.bpf_offload_enabled = false;
    in.active_tether_ifaces = {"ap0"};

    const auto degraded = evaluate_tether(in);
    EXPECT_EQ(degraded.status_label, "degraded");
    EXPECT_TRUE(degraded.clients_filtered_dns);
    EXPECT_FALSE(degraded.clients_routed_vpn);
    EXPECT_TRUE(degraded.clients_direct_data);
    EXPECT_TRUE(degraded.clients_keep_internet_under_lockdown);

    in.bpf_offload_enabled = true;
    const auto offload_risk = evaluate_tether(in);
    EXPECT_EQ(offload_risk.status_label, "offload-risk");
    EXPECT_TRUE(offload_risk.bpf_offload_enabled);
    EXPECT_TRUE(offload_risk.clients_keep_internet_under_lockdown);

    in.kill_switch = true;
    const auto ks_dns = evaluate_tether(in);
    EXPECT_FALSE(ks_dns.clients_keep_internet_under_lockdown);

    in.configured_mode = TetherMode::Off;
    const auto off = evaluate_tether(in);
    EXPECT_EQ(off.status_label, "off");
    EXPECT_FALSE(off.clients_filtered_dns);
    EXPECT_FALSE(off.clients_routed_vpn);
    EXPECT_TRUE(off.clients_direct_data);
}

TEST(TetherTest, EvaluatesFullTierNonRootNaAndRootPlansAndLeftovers) {
    TetherProbeInput in;
    in.configured_mode = TetherMode::Full;
    in.tunnel_active = true;
    in.root_available = false;
    in.active_tether_ifaces = {"ap0"};
    const auto non_root = evaluate_tether(in);
    EXPECT_EQ(non_root.status_label, "na");
    EXPECT_FALSE(non_root.clients_routed_vpn);

    in.root_available = true;
    in.full_rules_installed = true;
    in.bpf_offload_enabled = false;
    const auto full_ok = evaluate_tether(in);
    EXPECT_EQ(full_ok.status_label, "full");
    EXPECT_TRUE(full_ok.clients_filtered_dns);
    EXPECT_TRUE(full_ok.clients_routed_vpn);
    EXPECT_FALSE(full_ok.clients_direct_data);

    // Reject shell injection and dot-segments in interface names.
    EXPECT_FALSE(validate_iface_name("ap0;id"));
    EXPECT_FALSE(validate_iface_name("-bad"));
    EXPECT_FALSE(validate_iface_name("."));
    EXPECT_FALSE(validate_iface_name(".."));
    EXPECT_TRUE(validate_iface_name("ap_br_ap0"));

    const std::vector<std::string> ok_ifaces = {"ap0", "rndis0"};
    const auto install = build_full_tether_install_commands(ok_ifaces, "tun0", 0x51820U, 51820U, 1240U);
    ASSERT_TRUE(install.ok) << install.error;
    EXPECT_GE(install.commands.size(), 6U);

    const std::vector<std::string> bad_ifaces = {"ap0;whoami"};
    const auto bad_install = build_full_tether_install_commands(bad_ifaces, "tun0", 0x51820U, 51820U, 1240U);
    EXPECT_FALSE(bad_install.ok);

    const std::vector<std::string> rm_ifaces = {"ap0"};
    const auto remove = build_full_tether_remove_commands(rm_ifaces, "tun0", 0x51820U, 51820U);
    ASSERT_TRUE(remove.ok) << remove.error;
    EXPECT_FALSE(remove.commands.empty());

    const auto clean = detect_tether_leftovers(
        "0: from all lookup local\n10000: from all fwmark 0x518200 lookup 518200\n",
        "Chain PREROUTING\n", "Chain POSTROUTING\n", 0x51820U, 51820U, "Chain FORWARD\n");
    EXPECT_TRUE(clean.empty());

    const auto dirty = detect_tether_leftovers(
        "10000: from all fwmark 0x51820 lookup 51820\n",
        "-A PREROUTING -i ap0 -m comment --comment awg_tether_v1 -j MARK --set-mark 0x51820\n",
        "-A POSTROUTING -o tun0 -m comment --comment awg_tether_v1 -j MASQUERADE\n",
        0x51820U, 51820U,
        "-A FORWARD -i ap0 -o tun0 -m comment --comment awg_tether_v1 -j ACCEPT\n");
    EXPECT_EQ(dirty.size(), 4U);

    const std::string json = tether_evaluation_to_json(full_ok);
    EXPECT_NE(json.find("\"status\":\"full\""), std::string::npos);
    EXPECT_NE(json.find("\"root_available\":true"), std::string::npos);
}

}  // namespace
