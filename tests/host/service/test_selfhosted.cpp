#include <gtest/gtest.h>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "awg/codec.hpp"
#include "awg/profile.hpp"
#include "gateway/x25519.hpp"
#include "service/selfhosted.hpp"
#include "service/selfhosted_json.hpp"

namespace {

using namespace awgcore::ports;
using namespace awgcore::service;

struct RecordedCall { std::string cmd; std::string stdin_data; };

class FakeSshTransport final : public ISshTransport {
public:
    std::function<SshResult(const SshSpec&, std::string_view, std::string_view)> handler;
    std::vector<RecordedCall> calls;

    SshResult exec(const SshSpec& spec, std::string_view cmd, std::string_view stdin_data = {}) override {
        calls.push_back({std::string(cmd), std::string(stdin_data)});
        if (handler) return handler(spec, cmd, stdin_data);
        return {true, 0, {}, {}, {}, false, {}};
    }
};

SshSpec root_spec() { return {"198.51.100.10", 22, "root", {}, "KEY", {}, {}, 15000}; }

std::string make_server_conf(std::string_view priv_b64) {
    return "[Interface]\nPrivateKey = " + std::string(priv_b64) +
           "\nAddress = 10.8.1.1/24\nListenPort = 51820\nMTU = 1280\n"
           "Jc = 4\nJmin = 8\nJmax = 80\nS1 = 16\nS2 = 24\nS3 = 32\nS4 = 48\n"
           "H1 = 100000100\nH2 = 200000200\nH3 = 300000300\nH4 = 400000400\n";
}

TEST(SelfHosted, Cve202698432KernelMatrixAndRule) {
    const std::string sh = build_cve_2026_98432_rule_sh();
    for (const char* ver : {"5.10.272", "6.1.190", "6.6.159", "6.12.113", "6.18.56", "7.2.10"}) {
        EXPECT_NE(sh.find(ver), std::string::npos) << "missing kernel version " << ver;
    }
    EXPECT_NE(sh.find("iptables -t raw"), std::string::npos);
    EXPECT_NE(sh.find("u32"), std::string::npos);
    EXPECT_NE(sh.find("0>>24&0xF=6:15"), std::string::npos);
    EXPECT_NE(sh.find("cve-2026-98432"), std::string::npos);
}

TEST(SelfHosted, PreflightProbeAndAdoptExisting) {
    FakeSshTransport ssh;
    const auto srv_kp = awgcore::gateway::generate_x25519_keypair();
    const std::string conf = make_server_conf(srv_kp.private_b64) +
                             "\n[Peer]\nPublicKey = " + awgcore::gateway::generate_x25519_keypair().public_b64 +
                             "\nAllowedIPs = 10.8.1.2/32\n";
    ssh.handler = [&](const SshSpec&, std::string_view cmd, std::string_view) -> SshResult {
        if (cmd.find("__PRIV__") != std::string_view::npos) {
            return {true, 0,
                    "__PRIV__\n1000\nSUDO=1\n__OS__\nID=ubuntu\nVERSION_ID=24.04\nPRETTY_NAME=Ubuntu 24.04\n"
                    "__KERNEL__\n6.8.0-45-generic\nLIBMOD=1\nKMOD_AWG=0\n__MEM__\n2048 1536\n"
                    "__DISK__\n25000\n__OPT__\nOPT=1\n__DOCKER__\nDBIN=1\nDUP=1\n"
                    "amnezia-awg2\tamneziavpn/amneziawg-go:latest\trunning\tUp 2h\t0.0.0.0:51820->51820/udp\n"
                    "amnezia-dns\tmvance/unbound:latest\trunning\tUp 2h\t\n__UDP__\nUDP_FREE=0\n",
                    {}, {}, false, {}};
        }
        return {true, 0,
                "__OS__\nUbuntu 24.04\n__CONTAINERS__\n"
                "amnezia-awg2\timg\trunning\tUp\t51820/udp\namnezia-dns\tdns\trunning\tUp\t\n"
                "__PRIMARY__\namnezia-awg2\n__CPATH__\namnezia-awg2:/opt/amnezia/awg/awg0.conf\n"
                "__CDATA__\n" + conf +
                "__TPATH__\namnezia-awg2:/opt/amnezia/awg/clientsTable\n"
                "__TDATA__\n[{\"clientId\":\"pk1\",\"userData\":{\"clientName\":\"Laptop\",\"creationDate\":\"2026-12-20T00:00:00Z\"}}]\n",
                {}, {}, false, {}};
    };
    ServerDeployer dep(ssh);
    auto user_spec = root_spec();
    user_spec.user = "ubuntu";
    const auto rep = dep.preflight_probe(user_spec, 51820);
    ASSERT_TRUE(rep.ok);
    EXPECT_FALSE(rep.is_root);
    EXPECT_TRUE(rep.has_sudo);
    EXPECT_EQ(rep.os_id, "ubuntu");
    EXPECT_TRUE(rep.has_docker);
    EXPECT_TRUE(rep.docker_running);
    EXPECT_FALSE(rep.udp_port_free);
    EXPECT_EQ(rep.existing_containers.size(), 2U);
    EXPECT_NE(ssh.calls.back().cmd.find("sudo -n"), std::string::npos);

    const auto adopted = dep.adopt_existing(root_spec());
    ASSERT_TRUE(adopted.ok);
    EXPECT_EQ(adopted.primary_container, "amnezia-awg2");
    EXPECT_EQ(adopted.listen_port, 51820);
    EXPECT_EQ(adopted.server_public_key, srv_kp.public_b64);
    EXPECT_TRUE(adopted.dns_container_running);
    ASSERT_EQ(adopted.peers.size(), 1U);
    EXPECT_EQ(adopted.peers[0].name, "Laptop");
}

TEST(SelfHosted, DeployFreshValidationAndExecution) {
    FakeSshTransport ssh;
    ServerDeployer dep(ssh);

    DeployConfig bad_ct;
    bad_ct.container_name = "evil-container";
    EXPECT_FALSE(dep.deploy_fresh(root_spec(), bad_ct).ok);
    bad_ct.container_name = "amnezia-awg2;id";
    EXPECT_FALSE(dep.deploy_fresh(root_spec(), bad_ct).ok);

    DeployConfig bad_img;
    bad_img.awg_base_image = "img;whoami";
    EXPECT_FALSE(dep.deploy_fresh(root_spec(), bad_img).ok);
    EXPECT_TRUE(ssh.calls.empty());

    DeployConfig ok_cfg;
    ok_cfg.cps = make_cps_preset(AwgVersion::Awg20, CpsPreset::QuicInitial);
    const auto res = dep.deploy_fresh(root_spec(), ok_cfg);
    ASSERT_TRUE(res.ok) << res.message;
    EXPECT_FALSE(res.server_public_key.empty());
    ASSERT_EQ(ssh.calls.size(), 2U);
    EXPECT_NE(ssh.calls[0].cmd.find("cve-2026-98432"), std::string::npos);
    EXPECT_NE(ssh.calls[0].cmd.find("99-amneziawg.conf"), std::string::npos);
    EXPECT_NE(ssh.calls[1].cmd.find("docker run -d"), std::string::npos);
    EXPECT_NE(ssh.calls[1].stdin_data.find("PrivateKey = "), std::string::npos);
}

TEST(SelfHosted, AllocateNextIpv4CidrSkipsReservedAndDetectsExhaustion) {
    const std::string base = "[Interface]\nAddress = 10.8.1.1/24\n[Peer]\nAllowedIPs = 10.8.1.2/32\n";
    EXPECT_EQ(PeerRegistry::allocate_next_ipv4_cidr(base), "10.8.1.3/32");

    std::string full = "[Interface]\nAddress = 10.8.1.1/24\n";
    for (int i = 2; i <= 254; ++i) {
        full += "[Peer]\nAllowedIPs = 10.8.1." + std::to_string(i) + "/32\n";
    }
    EXPECT_TRUE(PeerRegistry::allocate_next_ipv4_cidr(full).empty());
}

TEST(SelfHosted, ListCreateRenameRevokePeersAndCredentialStrip) {
    FakeSshTransport ssh;
    const auto srv_kp = awgcore::gateway::generate_x25519_keypair();
    const auto p1_kp = awgcore::gateway::generate_x25519_keypair();
    std::string srv_conf = make_server_conf(srv_kp.private_b64) +
                           "\n[Peer]\nPublicKey = " + p1_kp.public_b64 + "\nAllowedIPs = 10.8.1.2/32\n";
    std::string clients_json =
        "[{\"clientId\":\"" + p1_kp.public_b64 +
        "\",\"userData\":{\"clientName\":\"Phone\",\"creationDate\":\"2026-12-20T00:00:00Z\"}}]\n";
    bool syncconf_seen = false;

    ssh.handler = [&](const SshSpec&, std::string_view cmd, std::string_view stdin_data) -> SshResult {
        if (cmd.find("__SHOW__") != std::string_view::npos) {
            const std::string dump = "priv\tpub\t51820\t0\n" + p1_kp.public_b64 +
                                     "\t(none)\t198.51.100.55:44321\t10.8.1.2/32\t1700000100\t1234\t5678\t25\n";
            return {true, 0, "__CONF__\n" + srv_conf + "__CLIENTS__\n" + clients_json + "__SHOW__\n" + dump, {}, {}, false, {}};
        }
        if (cmd.find("__ST__:") != std::string_view::npos) {
            return {true, 0,
                    "__ST__:docker:/opt/amnezia/awg:awg0.conf:1\n__CONF__\n" + srv_conf +
                    "__CLIENTS__\n" + clients_json + "__PUB__\n" + srv_kp.public_b64 + "\n",
                    {}, {}, false, {}};
        }
        if (cmd.find("awg0.conf") != std::string_view::npos && !stdin_data.empty()) {
            srv_conf = std::string(stdin_data);
        } else if (cmd.find("clientsTable") != std::string_view::npos && !stdin_data.empty()) {
            clients_json = std::string(stdin_data);
        } else if (cmd.find("syncconf") != std::string_view::npos) {
            syncconf_seen = true;
        }
        return {true, 0, {}, {}, {}, false, {}};
    };

    PeerRegistry reg(ssh);
    auto admin = root_spec();
    admin.password = "pw-x";
    admin.private_key = "fake-openssh-key-fixture";
    admin.passphrase = "ssh-passphrase";
    admin.pinned_host_key = "SHA256:abcdef";

    const auto listed = reg.list_peers(admin);
    ASSERT_TRUE(listed.ok);
    ASSERT_EQ(listed.peers.size(), 1U);
    EXPECT_EQ(listed.peers[0].name, "Phone");
    EXPECT_EQ(listed.peers[0].endpoint, "198.51.100.55:44321");
    EXPECT_EQ(listed.peers[0].last_handshake_epoch, 1700000100U);
    EXPECT_EQ(listed.peers[0].rx_bytes, 1234U);
    EXPECT_EQ(listed.peers[0].tx_bytes, 5678U);

    const auto c1 = reg.create_one_time_peer(admin, "Tablet", "198.51.100.10");
    ASSERT_TRUE(c1.ok) << c1.error;
    ASSERT_TRUE(c1.peer.has_value());
    EXPECT_EQ(c1.peer->allowed_ips, "10.8.1.3/32");
    EXPECT_TRUE(syncconf_seen);
    EXPECT_NE(clients_json.find("Tablet"), std::string::npos);

    const auto parsed_conf = awgcore::awg::parse_conf(c1.conf_text);
    ASSERT_TRUE(parsed_conf.ok) << parsed_conf.error;
    EXPECT_EQ(parsed_conf.value.peers.front().public_key, srv_kp.public_b64);

    const auto decoded_rec = awgcore::awg::import_vpn_uri_or_json(c1.vpn_uri);
    ASSERT_TRUE(decoded_rec.ok) << decoded_rec.error;
    EXPECT_TRUE(decoded_rec.value.user_name.empty());
    EXPECT_TRUE(decoded_rec.value.password.empty());
    EXPECT_TRUE(decoded_rec.value.key_path.empty());
    EXPECT_TRUE(decoded_rec.value.pinned_host_key.empty());
    EXPECT_EQ(decoded_rec.value.port, 0);

    const auto c2 = reg.create_one_time_peer(admin, "Desktop", "198.51.100.10");
    ASSERT_TRUE(c2.ok);
    EXPECT_NE(c1.peer->public_key, c2.peer->public_key);
    EXPECT_EQ(c2.peer->allowed_ips, "10.8.1.4/32");

    ASSERT_TRUE(reg.rename_peer(admin, c1.peer->public_key, "Tablet-Renamed").ok);
    EXPECT_NE(clients_json.find("Tablet-Renamed"), std::string::npos);

    syncconf_seen = false;
    ASSERT_TRUE(reg.revoke_peer(admin, c1.peer->public_key).ok);
    EXPECT_TRUE(syncconf_seen);
    EXPECT_EQ(srv_conf.find(c1.peer->public_key), std::string::npos);
    EXPECT_EQ(clients_json.find(c1.peer->public_key), std::string::npos);
    EXPECT_NE(srv_conf.find(c2.peer->public_key), std::string::npos);
}

TEST(SelfHosted, JsonDispatcherAllOpsAndErrors) {
    FakeSshTransport ssh;
    const auto srv_kp = awgcore::gateway::generate_x25519_keypair();
    const auto p1_kp = awgcore::gateway::generate_x25519_keypair();
    std::string srv_conf = make_server_conf(srv_kp.private_b64) +
                           "\n[Peer]\nPublicKey = " + p1_kp.public_b64 + "\nAllowedIPs = 10.8.1.2/32\n";
    std::string clients_json =
        "[{\"clientId\":\"" + p1_kp.public_b64 +
        "\",\"userData\":{\"clientName\":\"Phone\",\"creationDate\":\"2026-12-20T00:00:00Z\"}}]\n";
    ssh.handler = [&](const SshSpec&, std::string_view cmd, std::string_view stdin_data) -> SshResult {
        if (cmd.find("__PRIV__") != std::string_view::npos) {
            return {true, 0, "__PRIV__\n0\nSUDO=1\n__OS__\nID=ubuntu\nVERSION_ID=24.04\nPRETTY_NAME=Ubuntu 24.04\n"
                    "__KERNEL__\n6.8.0\nLIBMOD=1\nKMOD_AWG=1\n__MEM__\n4096 3000\n__DISK__\n50000\n"
                    "__OPT__\nOPT=1\n__DOCKER__\nDBIN=1\nDUP=1\n__UDP__\nUDP_FREE=1\n", {}, {}, false, {}};
        }
        if (cmd.find("__PRIMARY__") != std::string_view::npos) {
            return {true, 0, "__OS__\nUbuntu 24.04\n__CONTAINERS__\namnezia-awg2\timg\trunning\tUp\t51820/udp\n"
                    "__PRIMARY__\namnezia-awg2\n__CPATH__\n/opt/amnezia/awg/awg0.conf\n__CDATA__\n" + srv_conf +
                    "__TPATH__\n/opt/amnezia/awg/clientsTable\n__TDATA__\n" + clients_json, {}, {}, false, {}};
        }
        if (cmd.find("__SHOW__") != std::string_view::npos) {
            return {true, 0, "__CONF__\n" + srv_conf + "__CLIENTS__\n" + clients_json + "__SHOW__\npriv\tpub\t51820\t0\n", {}, {}, false, {}};
        }
        if (cmd.find("__ST__:") != std::string_view::npos) {
            return {true, 0, "__ST__:docker:/opt/amnezia/awg:awg0.conf:1\n__CONF__\n" + srv_conf +
                    "__CLIENTS__\n" + clients_json + "__PUB__\n" + srv_kp.public_b64 + "\n", {}, {}, false, {}};
        }
        if (cmd.find("docker build") == std::string_view::npos && cmd.find("awg0.conf") != std::string_view::npos && !stdin_data.empty()) srv_conf = std::string(stdin_data);
        else if (cmd.find("clientsTable") != std::string_view::npos && !stdin_data.empty()) clients_json = std::string(stdin_data);
        return {true, 0, {}, {}, {}, false, {}};
    };
    const std::string ssh_json = "\"ssh\":{\"host\":\"198.51.100.10\",\"port\":22,\"user\":\"root\",\"private_key\":\"KEY\"}";
    EXPECT_NE(execute_selfhosted_json(ssh, "{bad").find("\"ok\":false"), std::string::npos);
    EXPECT_NE(execute_selfhosted_json(ssh, "{\"op\":\"unknown\"," + ssh_json + "}").find("\"ok\":false"), std::string::npos);
    EXPECT_NE(execute_selfhosted_json(ssh, "{\"op\":\"preflight\"," + ssh_json + ",\"udp_port\":51820}").find("\"udp_port_free\":true"), std::string::npos);
    EXPECT_NE(execute_selfhosted_json(ssh, "{\"op\":\"adopt\"," + ssh_json + "}").find("\"primary_container\":\"amnezia-awg2\""), std::string::npos);
    const std::string dep_req = "{\"op\":\"deploy\"," + ssh_json + ",\"deploy\":{\"container_name\":\"amnezia-awg2\",\"awg_version\":\"2.0\",\"cps_preset\":\"quic\",\"listen_port\":51820,\"mtu\":1280,\"enable_bbr\":true,\"enable_firewall\":true}}";
    EXPECT_NE(execute_selfhosted_json(ssh, dep_req).find("\"ok\":true"), std::string::npos);
    EXPECT_NE(execute_selfhosted_json(ssh, "{\"op\":\"list_peers\"," + ssh_json + "}").find("\"Phone\""), std::string::npos);
    const std::string cp = execute_selfhosted_json(ssh, "{\"op\":\"create_peer\"," + ssh_json + ",\"peer_name\":\"Tablet\",\"endpoint_host\":\"198.51.100.10\",\"with_preshared_key\":true}");
    EXPECT_NE(cp.find("\"vpn_uri\":\"vpn://"), std::string::npos);
    EXPECT_NE(execute_selfhosted_json(ssh, "{\"op\":\"rename_peer\"," + ssh_json + ",\"public_key\":\"" + p1_kp.public_b64 + "\",\"new_name\":\"Phone2\"}").find("\"ok\":true"), std::string::npos);
    EXPECT_NE(execute_selfhosted_json(ssh, "{\"op\":\"revoke_peer\"," + ssh_json + ",\"public_key\":\"" + p1_kp.public_b64 + "\"}").find("\"ok\":true"), std::string::npos);
    EXPECT_EQ(srv_conf.find(p1_kp.public_b64), std::string::npos);
}

TEST(SelfHosted, JsonDispatcherEmitsHostKeyTofuAndMismatchFields) {
    FakeSshTransport ssh;
    const auto srv_kp = awgcore::gateway::generate_x25519_keypair();
    const std::string srv_conf = make_server_conf(srv_kp.private_b64);
    ssh.handler = [&](const SshSpec& spec, std::string_view cmd, std::string_view) -> SshResult {
        if (spec.pinned_host_key.empty()) {
            return {false, -1, {}, {}, "SHA256:unpinnedHostKey", false, "untrusted_host_key", true};
        }
        if (spec.pinned_host_key != "SHA256:pinnedKey") {
            return {false, -1, {}, {}, "SHA256:changedKey", true, "ssh host key mismatch", false};
        }
        if (cmd.find("__PRIV__") != std::string_view::npos) {
            return {true, 0, "__PRIV__\n0\nSUDO=1\n__OS__\nID=ubuntu\nVERSION_ID=24.04\nPRETTY_NAME=Ubuntu 24.04\n"
                    "__KERNEL__\n6.8.0\nLIBMOD=1\nKMOD_AWG=1\n__MEM__\n4096 3000\n__DISK__\n50000\n"
                    "__OPT__\nOPT=1\n__DOCKER__\nDBIN=1\nDUP=1\n__UDP__\nUDP_FREE=1\n", {}, "SHA256:pinnedKey", false, {}, false};
        }
        if (cmd.find("__PRIMARY__") != std::string_view::npos) {
            return {true, 0, "__OS__\nUbuntu 24.04\n__CONTAINERS__\namnezia-awg2\timg\trunning\tUp\t51820/udp\n"
                    "__PRIMARY__\namnezia-awg2\n__CPATH__\n/opt/amnezia/awg/awg0.conf\n__CDATA__\n" + srv_conf +
                    "__TPATH__\n/opt/amnezia/awg/clientsTable\n__TDATA__\n[]\n", {}, "SHA256:pinnedKey", false, {}, false};
        }
        if (cmd.find("__SHOW__") != std::string_view::npos) {
            return {true, 0, "__CONF__\n" + srv_conf + "__CLIENTS__\n[]\n__SHOW__\npriv\tpub\t51820\t0\n", {}, "SHA256:pinnedKey", false, {}, false};
        }
        return {true, 0, {}, {}, "SHA256:pinnedKey", false, {}, false};
    };

    const std::string unpinned_ssh = "\"ssh\":{\"host\":\"198.51.100.10\",\"port\":22,\"user\":\"root\",\"private_key\":\"KEY\"}";
    const std::string mismatch_ssh = "\"ssh\":{\"host\":\"198.51.100.10\",\"port\":22,\"user\":\"root\",\"private_key\":\"KEY\",\"pinned_host_key\":\"SHA256:wrong\"}";
    const std::string pinned_ssh = "\"ssh\":{\"host\":\"198.51.100.10\",\"port\":22,\"user\":\"root\",\"private_key\":\"KEY\",\"pinned_host_key\":\"SHA256:pinnedKey\"}";

    for (const std::string& op_req : {
             std::string("{\"op\":\"preflight\"," + unpinned_ssh + ",\"udp_port\":51820}"),
             std::string("{\"op\":\"adopt\"," + unpinned_ssh + "}"),
             std::string("{\"op\":\"deploy\"," + unpinned_ssh + ",\"deploy\":{\"container_name\":\"amnezia-awg2\"}}"),
             std::string("{\"op\":\"list_peers\"," + unpinned_ssh + "}")}) {
        const std::string resp = execute_selfhosted_json(ssh, op_req);
        EXPECT_NE(resp.find("\"ok\":false"), std::string::npos) << resp;
        EXPECT_NE(resp.find("\"host_key_sha256\":\"SHA256:unpinnedHostKey\""), std::string::npos) << resp;
        EXPECT_NE(resp.find("\"needs_trust_confirm\":true"), std::string::npos) << resp;
        EXPECT_NE(resp.find("\"host_key_changed\":false"), std::string::npos) << resp;
    }

    const std::string mismatch_resp = execute_selfhosted_json(ssh, "{\"op\":\"preflight\"," + mismatch_ssh + "}");
    EXPECT_NE(mismatch_resp.find("\"ok\":false"), std::string::npos) << mismatch_resp;
    EXPECT_NE(mismatch_resp.find("\"host_key_sha256\":\"SHA256:changedKey\""), std::string::npos) << mismatch_resp;
    EXPECT_NE(mismatch_resp.find("\"host_key_changed\":true"), std::string::npos) << mismatch_resp;
    EXPECT_NE(mismatch_resp.find("\"needs_trust_confirm\":false"), std::string::npos) << mismatch_resp;

    for (const std::string& op_req : {
             std::string("{\"op\":\"preflight\"," + pinned_ssh + ",\"udp_port\":51820}"),
             std::string("{\"op\":\"adopt\"," + pinned_ssh + "}"),
             std::string("{\"op\":\"deploy\"," + pinned_ssh + ",\"deploy\":{\"container_name\":\"amnezia-awg2\"}}"),
             std::string("{\"op\":\"list_peers\"," + pinned_ssh + "}")}) {
        const std::string resp = execute_selfhosted_json(ssh, op_req);
        EXPECT_NE(resp.find("\"ok\":true"), std::string::npos) << resp;
        EXPECT_NE(resp.find("\"host_key_sha256\":\"SHA256:pinnedKey\""), std::string::npos) << resp;
        EXPECT_NE(resp.find("\"needs_trust_confirm\":false"), std::string::npos) << resp;
        EXPECT_NE(resp.find("\"host_key_changed\":false"), std::string::npos) << resp;
    }
}

TEST(SelfHosted, VerifyCpsNoCounterTagSecretStrippingAndListPeersFailure) {
    const auto q = make_cps_preset(AwgVersion::Awg20, CpsPreset::QuicInitial);
    const auto st = make_cps_preset(AwgVersion::Awg20, CpsPreset::StunBinding);
    EXPECT_EQ(q.i1.find("<c>"), std::string::npos);
    EXPECT_EQ(q.i2.find("<c>"), std::string::npos);
    EXPECT_EQ(st.i1.find("<c>"), std::string::npos);

    FakeSshTransport ssh;
    const auto srv_kp = awgcore::gateway::generate_x25519_keypair();
    const std::string srv_conf = make_server_conf(srv_kp.private_b64) +
        "# I1 = <b 0xc30000000108><r 8><t>\n"
        "[Peer]\nPublicKey = " + awgcore::gateway::generate_x25519_keypair().public_b64 + "\nAllowedIPs = 10.8.1.2/32\n";
    ssh.handler = [&](const SshSpec&, std::string_view cmd, std::string_view) -> SshResult {
        if (cmd.find("__PRIMARY__") != std::string_view::npos) {
            return {true, 0, "__OS__\nUbuntu\n__CONTAINERS__\namnezia-awg2\timg\trunning\tUp\t51820/udp\n"
                    "__PRIMARY__\namnezia-awg2\n__CPATH__\n/opt/amnezia/awg/awg0.conf\n__CDATA__\n" + srv_conf +
                    "__TPATH__\n/opt/amnezia/awg/clientsTable\n__TDATA__\n[]\n", {}, {}, false, {}};
        }
        if (cmd.find("__ST__:") != std::string_view::npos) {
            return {true, 0, "__ST__:docker:/opt/amnezia/awg:awg0.conf:1\n__CONF__\n" + srv_conf +
                    "__CLIENTS__\n[]\n__PUB__\n" + srv_kp.public_b64 + "\n__PSK__\n" + awgcore::gateway::generate_psk_b64() + "\n", {}, {}, false, {}};
        }
        if (cmd.find("__SHOW__") != std::string_view::npos) {
            return {false, 1, {}, "No such container: amnezia-awg2", {}, false, {}};
        }
        return {true, 0, {}, {}, {}, false, {}};
    };
    const std::string ssh_json = "\"ssh\":{\"host\":\"198.51.100.10\",\"port\":22,\"user\":\"root\",\"private_key\":\"KEY\"}";
    const std::string adopted = execute_selfhosted_json(ssh, "{\"op\":\"adopt\"," + ssh_json + "}");
    EXPECT_NE(adopted.find("\"ok\":true"), std::string::npos) << adopted;
    EXPECT_EQ(adopted.find("awg_conf_raw"), std::string::npos) << adopted;
    EXPECT_EQ(adopted.find(srv_kp.private_b64), std::string::npos) << adopted;
    EXPECT_NE(adopted.find("\"client_vpn_uri\":\"vpn://"), std::string::npos) << adopted;

    const std::string listed = execute_selfhosted_json(ssh, "{\"op\":\"list_peers\"," + ssh_json + "}");
    EXPECT_NE(listed.find("\"ok\":false"), std::string::npos) << listed;
}

TEST(SelfHosted, SudoNoDoubleExecAwg15AutoPeerAndMixedDns) {
    FakeSshTransport ssh;
    const auto srv_kp = awgcore::gateway::generate_x25519_keypair();
    const std::string srv_conf = make_server_conf(srv_kp.private_b64);
    std::vector<std::string> cmds;
    ssh.handler = [&](const SshSpec&, std::string_view cmd, std::string_view) -> SshResult {
        cmds.emplace_back(cmd);
        if (cmd.find("__ST__:") != std::string_view::npos) {
            return {true, 0, "__ST__:docker:/opt/amnezia/awg:wg0.conf:1\n__CONF__\n" + srv_conf +
                    "__CLIENTS__\n[]\n__PUB__\n" + srv_kp.public_b64 + "\n__PSK__\n" + awgcore::gateway::generate_psk_b64() + "\n", {}, {}, false, {}};
        }
        return {true, 0, {}, {}, {}, false, {}};
    };
    const std::string ssh_pw = "\"ssh\":{\"host\":\"198.51.100.10\",\"port\":22,\"user\":\"ubuntu\",\"password\":\"pw\"}";
    const std::string dep_dot = execute_selfhosted_json(
        ssh, "{\"op\":\"deploy\"," + ssh_pw + ",\"deploy\":{\"awg_version\":\"1.5\",\"dns1\":\"1.1.1.1\",\"dns2\":\"8.8.8.8\"}}");
    EXPECT_NE(dep_dot.find("\"ok\":true"), std::string::npos) << dep_dot;
    EXPECT_NE(dep_dot.find("\"client_vpn_uri\":\"vpn://"), std::string::npos) << dep_dot;
    bool saw_sudo_probe = false, saw_dot_google = false, saw_fw_restart = false, saw_awg15_peer = false;
    for (const auto& c : cmds) {
        if (c.find("sudo -n true") != std::string::npos) saw_sudo_probe = true;
        EXPECT_EQ(c.find("2>/dev/null || sudo -S"), std::string::npos) << c;
        if (c.find("forward-tls-upstream: yes") != std::string::npos && c.find("8.8.8.8@853#dns.google") != std::string::npos) saw_dot_google = true;
        if (c.find("_FW_REL") != std::string::npos && c.find("systemctl restart docker") != std::string::npos) saw_fw_restart = true;
        if (c.find("__ST__:") != std::string::npos && c.find("amnezia-awg") != std::string::npos && c.find("amnezia-awg2") == std::string::npos) saw_awg15_peer = true;
    }
    EXPECT_TRUE(saw_sudo_probe);
    EXPECT_TRUE(saw_dot_google);
    EXPECT_TRUE(saw_fw_restart);
    EXPECT_TRUE(saw_awg15_peer);

    cmds.clear();
    const std::string dep_mix = execute_selfhosted_json(
        ssh, "{\"op\":\"deploy\"," + ssh_pw + ",\"deploy\":{\"awg_version\":\"2.0\",\"dns1\":\"1.1.1.1\",\"dns2\":\"10.0.0.53\"}}");
    EXPECT_NE(dep_mix.find("\"ok\":true"), std::string::npos) << dep_mix;
    bool saw_plain_mix = false;
    for (const auto& c : cmds) {
        if (c.find("forward-tls-upstream: no") != std::string::npos) {
            EXPECT_EQ(c.find("@853#"), std::string::npos) << c;
            saw_plain_mix = true;
        }
    }
    EXPECT_TRUE(saw_plain_mix);
}

TEST(SelfHosted, AutoPeerForwardsDeployDnsAndIgnoresDockerDnsOnHostMode) {
    FakeSshTransport ssh;
    const auto srv_kp = awgcore::gateway::generate_x25519_keypair();
    ssh.handler = [&](const SshSpec&, std::string_view cmd, std::string_view) -> SshResult {
        if (cmd.find("__ST__:") != std::string_view::npos) {
            return {true, 0,
                    "__ST__:host:/opt/amnezia/awg2:awg0.conf:1\n__CONF__\n"
                    "[Interface]\nPrivateKey = " + srv_kp.private_b64 + "\nAddress = 10.8.1.1/24\nListenPort = 51820\n"
                    "__CLIENTS__\n[]\n__PUB__\n" + srv_kp.public_b64 + "\n__PSK__\n", {}, {}, false, {}};
        }
        return {true, 0, {}, {}, {}, false, {}};
    };
    const auto r = PeerRegistry(ssh).create_one_time_peer(
        SshSpec{.host = "198.51.100.10", .port = 22, .user = "root"},
        "Phone", "198.51.100.10", "amnezia-awg2", "9.9.9.9", "149.112.112.112");
    ASSERT_TRUE(r.ok) << r.error;
    EXPECT_NE(r.conf_text.find("DNS = 9.9.9.9, 149.112.112.112"), std::string::npos) << r.conf_text;
    EXPECT_EQ(r.conf_text.find("172.29.172.254"), std::string::npos) << r.conf_text;
}

TEST(SelfHosted, SshCommandsNeverExposeSecretsOnCmdlineAndPeerStripsTableFwMark) {
    FakeSshTransport ssh;
    const auto srv_kp = awgcore::gateway::generate_x25519_keypair();
    std::string srv_conf = make_server_conf(srv_kp.private_b64) + "Table = off\nFwMark = 0xca6c\n";
    ssh.handler = [&](const SshSpec&, std::string_view cmd, std::string_view) -> SshResult {
        if (cmd.find("__ST__:") != std::string_view::npos) {
            return {true, 0, "__ST__:docker:/opt/amnezia/awg:awg0.conf:1\n__CONF__\n" + srv_conf +
                    "__CLIENTS__\n[]\n__PUB__\n" + srv_kp.public_b64 + "\n__PSK__\n", {}, {}, false, {}};
        }
        return {true, 0, {}, {}, {}, false, {}};
    };
    SshSpec user{"198.51.100.10", 22, "ubuntu", "sudo-pw", {}, {}, "SHA256:pin", 15000};
    ASSERT_TRUE(ServerDeployer(ssh).deploy_fresh(user, DeployConfig{}).ok);
    for (const auto& c : ssh.calls) {
        EXPECT_EQ(c.cmd.find("base64 -d"), std::string::npos) << "stdin secret leaked to cmdline: " << c.cmd;
        EXPECT_EQ(c.cmd.find("sudo-pw"), std::string::npos) << "password leaked to cmdline: " << c.cmd;
    }
    const auto peer = PeerRegistry(ssh).create_one_time_peer(user, "Laptop", "198.51.100.10");
    ASSERT_TRUE(peer.ok) << peer.error;
    EXPECT_EQ(peer.conf_text.find("Table"), std::string::npos) << peer.conf_text;
    EXPECT_EQ(peer.conf_text.find("FwMark"), std::string::npos) << peer.conf_text;
    EXPECT_NE(build_cve_2026_98432_rule_sh().find("sed"), std::string::npos);
}

}  // namespace
