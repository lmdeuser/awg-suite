package dev.awg.suite.ui

import dev.awg.suite.gateway.subscription.SubscriptionJson
import dev.awg.suite.profile.ProfileMetadata
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MyServersLogicTest {
    private val spec = SshServerSpec("203.0.113.10", 2222, "admin", "secret", pinnedHostKey = "SHA256:abc123", containerName = "amnezia-awg2")

    @Test
    fun buildsSelfHostedJsonPayloadsMatchingCoreService() {
        val pre = SubscriptionJson.parseObject(MyServersLogic.buildPreflightRequest(spec, 51820))
        assertEquals("preflight", pre["op"]); assertEquals(51820L, pre["udp_port"])
        val sshPre = SubscriptionJson.objectAt(pre, "ssh")
        assertEquals("203.0.113.10", sshPre["host"]); assertEquals(2222L, sshPre["port"])
        assertEquals("admin", sshPre["user"]); assertEquals("SHA256:abc123", sshPre["pinned_host_key"])

        assertEquals("adopt", SubscriptionJson.parseObject(MyServersLogic.buildAdoptRequest(spec))["op"])
        val deploy = SubscriptionJson.parseObject(MyServersLogic.buildDeployRequest(spec))
        assertEquals("deploy", deploy["op"])
        val depObj = SubscriptionJson.objectAt(deploy, "deploy")
        assertEquals("3.1", depObj["awg_version"]); assertEquals("quic", depObj["cps_preset"]); assertEquals(51820L, depObj["listen_port"])

        val list = SubscriptionJson.parseObject(MyServersLogic.buildListPeersRequest(spec))
        assertEquals("list_peers", list["op"]); assertEquals("amnezia-awg2", list["container_name"])

        val create = SubscriptionJson.parseObject(MyServersLogic.buildCreatePeerRequest(spec, "Phone"))
        assertEquals("create_peer", create["op"]); assertEquals("Phone", create["peer_name"])
        assertEquals("203.0.113.10", create["endpoint_host"]); assertEquals(true, create["with_preshared_key"])

        val rename = SubscriptionJson.parseObject(MyServersLogic.buildRenamePeerRequest(spec, "pk1", "Laptop"))
        assertEquals("rename_peer", rename["op"]); assertEquals("pk1", rename["public_key"]); assertEquals("Laptop", rename["new_name"])

        val revoke = SubscriptionJson.parseObject(MyServersLogic.buildRevokePeerRequest(spec, "pk1"))
        assertEquals("revoke_peer", revoke["op"]); assertEquals("pk1", revoke["public_key"])
    }

    @Test
    fun parsesPeersListFormatsTrafficAndHandshake() {
        val raw = """{"ok":true,"peers":[
            {"public_key":"pkA","name":"Phone","allowed_ips":"10.8.1.2/32","rx_bytes":1536,"tx_bytes":2097152,"last_handshake_epoch":1700000000},
            {"clientId":"pkB","clientName":"Tablet","allowedIps":"10.8.1.3/32","rxBytes":0,"txBytes":512,"latestHandshakeEpoch":0}
        ]}"""
        val res = MyServersLogic.parsePeersResponse(raw)
        assertTrue(res.ok); assertEquals(2, res.peers.size)
        assertEquals("pkA", res.peers[0].clientId); assertEquals("Phone", res.peers[0].clientName); assertEquals("10.8.1.2/32", res.peers[0].allowedIps)
        assertEquals("1.5 KB", MyServersLogic.formatBytes(res.peers[0].rxBytes)); assertEquals("2.0 MB", MyServersLogic.formatBytes(res.peers[0].txBytes))
        assertEquals("0 B", MyServersLogic.formatBytes(res.peers[1].rxBytes)); assertEquals("512 B", MyServersLogic.formatBytes(res.peers[1].txBytes))
        assertEquals("45s ago", MyServersLogic.formatHandshake(res.peers[0].latestHandshakeEpoch, 1700000045L))
        assertEquals("2h ago", MyServersLogic.formatHandshake(1700000000L, 1700007200L))
        assertEquals("Never", MyServersLogic.formatHandshake(0L, 1700000045L))
    }

    @Test
    fun parsesCreateDeployAdoptAndErrorResponses() {
        val created = MyServersLogic.parseCreatePeerResponse(
            """{"ok":true,"vpn_uri":"vpn://abc","conf_text":"[Interface]\nAddress=10.8.1.4/32","peer":{"public_key":"pk4","name":"Pixel","allowed_ips":"10.8.1.4/32"}}""",
            spec,
        )
        assertTrue(created.ok); assertEquals("vpn://abc", created.vpnUri); assertTrue(created.rawConf.contains("[Interface]"))
        assertEquals("10.8.1.4/32", created.assignedIp); assertTrue(created.updatedProfileJson.contains("203.0.113.10"))

        val adopted = MyServersLogic.parseDeployOrAdoptResponse(
            """{"ok":true,"primary_container":"amnezia-awg","server_public_key":"srvPk","listen_port":51820,"server_address":"10.8.1.1/24","host_key_sha256":"SHA256:xyz","needs_trust_confirm":true,"client_vpn_uri":"vpn://init"}""",
            spec.copy(pinnedHostKey = ""),
        )
        assertTrue(adopted.ok); assertTrue(adopted.needsTrustConfirm); assertEquals("SHA256:xyz", adopted.sshFingerprint)
        assertEquals("vpn://init", adopted.clientVpnUri); assertEquals("amnezia-awg", adopted.containerName)
        assertTrue(adopted.serverProfileJson.contains("srvPk"))

        val err = MyServersLogic.parseDeployOrAdoptResponse("""{"ok":false,"error":"auth failed","detail":"bad key"}""", spec)
        assertFalse(err.ok); assertEquals("auth failed: bad key", err.error)

        val unpinnedSpec = spec.copy(pinnedHostKey = "")
        val testTofu = MyServersLogic.parseSimpleOpResponse(
            """{"ok":false,"error":"untrusted_host_key","host_key_sha256":"SHA256:tofu1","host_key_changed":false,"needs_trust_confirm":true}""",
        )
        assertFalse(testTofu.ok); assertTrue(testTofu.needsTrustConfirm); assertFalse(testTofu.hostKeyChanged)
        assertEquals("SHA256:tofu1", testTofu.sshFingerprint)

        val testMismatch = MyServersLogic.parseSimpleOpResponse(
            """{"ok":false,"error":"ssh host key mismatch","host_key_sha256":"SHA256:evil2","host_key_changed":true,"needs_trust_confirm":false}""",
        )
        assertFalse(testMismatch.ok); assertFalse(testMismatch.needsTrustConfirm); assertTrue(testMismatch.hostKeyChanged)
        assertEquals("SHA256:evil2", testMismatch.sshFingerprint)

        val depTofu = MyServersLogic.parseDeployOrAdoptResponse(
            """{"ok":false,"error":"untrusted_host_key","host_key_sha256":"SHA256:tofu1","host_key_changed":false,"needs_trust_confirm":true}""",
            unpinnedSpec,
        )
        assertFalse(depTofu.ok); assertTrue(depTofu.needsTrustConfirm); assertFalse(depTofu.hostKeyChanged)
        assertEquals("SHA256:tofu1", depTofu.sshFingerprint)

        val confirmedSpec = unpinnedSpec.copy(pinnedHostKey = depTofu.sshFingerprint)
        val confirmedReq = SubscriptionJson.parseObject(MyServersLogic.buildDeployRequest(confirmedSpec))
        assertEquals("SHA256:tofu1", SubscriptionJson.objectAt(confirmedReq, "ssh")["pinned_host_key"])
        val depOk = MyServersLogic.parseDeployOrAdoptResponse(
            """{"ok":true,"message":"deployed","server_public_key":"srvPk","host_key_sha256":"SHA256:tofu1","host_key_changed":false,"needs_trust_confirm":false}""",
            confirmedSpec,
        )
        assertTrue(depOk.ok); assertFalse(depOk.needsTrustConfirm)
        assertEquals("SHA256:tofu1", MyServersLogic.decodeSpec(depOk.serverProfileJson)?.pinnedHostKey)
    }

    @Test
    fun mapsSavedProfilesIntoImportedAndSelfHostedItems() {
        val catalog = """{"profiles":[{"id":"imp1","label":"Work","protocol":"AWG 3.1","self_hosted":false},{"id":"vps1","label":"My VPS","protocol":"AWG 3.1","self_hosted":true}]}"""
        val vpsSpec = MyServersLogic.encodeSpec(spec)
        val fromCatalog = MyServersLogic.fromCatalogJson(catalog, mapOf("vps1" to vpsSpec), activeId = "vps1")
        assertEquals(2, fromCatalog.size)
        assertEquals(MyServerType.IMPORTED, fromCatalog[0].type); assertFalse(fromCatalog[0].isActive)
        assertEquals(MyServerType.SELF_HOSTED, fromCatalog[1].type); assertTrue(fromCatalog[1].isActive)
        assertEquals("203.0.113.10", fromCatalog[1].endpoint); assertEquals("amnezia-awg2", fromCatalog[1].containerName)

        val meta = listOf(ProfileMetadata("imp1", "Work", "AWG 3.1", false), ProfileMetadata("vps1", "My VPS", "AWG 3.1", true))
        val fromMeta = MyServersLogic.fromProfileMetadata(meta, mapOf("vps1" to vpsSpec), activeId = "imp1")
        assertTrue(fromMeta[0].isActive); assertFalse(fromMeta[1].isActive)
        val serverItem = MyServersLogic.toServerItem(fromMeta[1])
        assertTrue(serverItem.isMyProfile)
        assertEquals("vps1", serverItem.code)
        assertFalse(serverItem.countryName.isBlank())
    }
}
