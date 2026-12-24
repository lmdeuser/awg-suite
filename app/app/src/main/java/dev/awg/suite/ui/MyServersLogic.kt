package dev.awg.suite.ui

import dev.awg.suite.gateway.subscription.ServerItem
import dev.awg.suite.gateway.subscription.SubscriptionJson
import dev.awg.suite.profile.ProfileMetadata
import java.util.Locale

enum class MyServerType { IMPORTED, SELF_HOSTED }

data class MyServerItem(
    val id: String, val label: String, val protocol: String, val type: MyServerType,
    val endpoint: String = "", val containerName: String = "", val isActive: Boolean = false,
)

data class SshServerSpec(
    val host: String, val port: Int = 22, val user: String = "root",
    val password: String = "", val privateKey: String = "", val passphrase: String = "",
    val pinnedHostKey: String = "", val containerName: String = "amnezia-awg2", val timeoutMs: Int = 45000,
    val label: String = "",
)

data class MyPeerItem(
    val clientId: String, val clientName: String, val creationDate: String = "",
    val allowedIps: String = "", val endpoint: String = "",
    val rxBytes: Long = 0L, val txBytes: Long = 0L, val latestHandshakeEpoch: Long = 0L,
)

data class SelfHostedOpResult(
    val ok: Boolean, val error: String = "", val detail: String = "",
    val needsTrustConfirm: Boolean = false, val sshFingerprint: String = "", val hostKeyChanged: Boolean = false,
    val serverProfileJson: String = "", val clientVpnUri: String = "", val serverPublicKey: String = "",
    val containerName: String = "", val osPrettyName: String = "", val listenPort: Int = 0, val serverAddress: String = "",
)

data class CreatePeerResult(
    val ok: Boolean, val error: String = "", val vpnUri: String = "", val rawConf: String = "",
    val assignedIp: String = "", val peer: MyPeerItem? = null, val updatedProfileJson: String = "",
)

data class PeerListResult(val ok: Boolean, val error: String = "", val peers: List<MyPeerItem> = emptyList())

object MyServersLogic {
    private fun sshMap(s: SshServerSpec, timeoutOverrideMs: Int? = null): Map<String, Any?> = buildMap {
        put("host", s.host.trim()); put("port", s.port.coerceIn(1, 65535)); put("user", s.user.trim().ifBlank { "root" })
        if (s.password.isNotEmpty()) put("password", s.password)
        if (s.privateKey.isNotEmpty()) put("private_key", s.privateKey)
        if (s.passphrase.isNotEmpty()) put("passphrase", s.passphrase)
        if (s.pinnedHostKey.isNotBlank()) put("pinned_host_key", s.pinnedHostKey.trim())
        put("timeout_ms", (timeoutOverrideMs ?: s.timeoutMs).coerceIn(1000, 600000))
    }

    private fun opJson(op: String, spec: SshServerSpec, extra: Map<String, Any?> = emptyMap(), timeoutOverrideMs: Int? = null): String =
        SubscriptionJson.stringify(buildMap {
            put("op", op); put("ssh", sshMap(spec, timeoutOverrideMs)); put("container_name", spec.containerName.ifBlank { "amnezia-awg2" }); putAll(extra)
        })

    fun buildPreflightRequest(spec: SshServerSpec, udpPort: Int = 51820) = opJson("preflight", spec, mapOf("udp_port" to udpPort.coerceIn(1, 65535)))
    fun buildAdoptRequest(spec: SshServerSpec) = opJson("adopt", spec)
    fun buildDeployRequest(spec: SshServerSpec, awgVersion: String = "3.1", cpsPreset: String = "quic", listenPort: Int = 51820) =
        opJson("deploy", spec, mapOf("deploy" to mapOf("container_name" to spec.containerName.ifBlank { "amnezia-awg2" }, "awg_version" to awgVersion, "cps_preset" to cpsPreset, "listen_port" to listenPort.coerceIn(1, 65535))), timeoutOverrideMs = 600000)
    fun buildListPeersRequest(spec: SshServerSpec) = opJson("list_peers", spec)
    fun buildCreatePeerRequest(spec: SshServerSpec, peerName: String, endpointHost: String = spec.host, dns1: String = "1.1.1.1", dns2: String = "9.9.9.9", withPresharedKey: Boolean = true) =
        opJson("create_peer", spec, mapOf("peer_name" to peerName.trim(), "endpoint_host" to endpointHost.trim().ifBlank { spec.host.trim() }, "dns1" to dns1, "dns2" to dns2, "with_preshared_key" to withPresharedKey))
    fun buildRenamePeerRequest(spec: SshServerSpec, publicKey: String, newName: String) =
        opJson("rename_peer", spec, mapOf("public_key" to publicKey, "new_name" to newName.trim()))
    fun buildRevokePeerRequest(spec: SshServerSpec, publicKey: String) =
        opJson("revoke_peer", spec, mapOf("public_key" to publicKey))
    fun buildSshExecProbeRequest(spec: SshServerSpec, command: String = "echo awg-ssh-ok") =
        SubscriptionJson.stringify(sshMap(spec) + ("command" to command))

    fun encodeSpec(spec: SshServerSpec, serverPublicKey: String = "", listenPort: Int = 0, serverAddress: String = "", osPrettyName: String = ""): String =
        SubscriptionJson.stringify(buildMap {
            put("host", spec.host.trim()); put("port", spec.port); put("user", spec.user.trim().ifBlank { "root" })
            if (spec.password.isNotEmpty()) put("password", spec.password)
            if (spec.privateKey.isNotEmpty()) put("private_key", spec.privateKey)
            if (spec.passphrase.isNotEmpty()) put("passphrase", spec.passphrase)
            if (spec.pinnedHostKey.isNotBlank()) put("pinned_host_key", spec.pinnedHostKey.trim())
            put("container_name", spec.containerName.ifBlank { "amnezia-awg2" })
            if (serverPublicKey.isNotEmpty()) put("server_public_key", serverPublicKey)
            if (listenPort > 0) put("listen_port", listenPort)
            if (serverAddress.isNotEmpty()) put("server_address", serverAddress)
            if (osPrettyName.isNotEmpty()) put("os_pretty_name", osPrettyName)
            if (spec.label.isNotBlank()) put("label", spec.label.trim())
        })

    fun decodeSpec(specJson: String): SshServerSpec? = runCatching {
        val m = SubscriptionJson.parseObject(specJson)
        val host = SubscriptionJson.string(m, "host").takeIf { it.isNotBlank() } ?: return@runCatching null
        SshServerSpec(
            host, SubscriptionJson.int(m, "port", 22), SubscriptionJson.string(m, "user", "root").ifBlank { "root" },
            SubscriptionJson.string(m, "password"), SubscriptionJson.string(m, "private_key"),
            SubscriptionJson.string(m, "passphrase"), SubscriptionJson.string(m, "pinned_host_key"),
            SubscriptionJson.string(m, "container_name", "amnezia-awg2").ifBlank { "amnezia-awg2" },
            label = SubscriptionJson.string(m, "label"),
        )
    }.getOrNull()

    private fun s(m: Map<String, Any?>, vararg keys: String) = keys.firstNotNullOfOrNull { (m[it] as? String)?.takeIf(String::isNotEmpty) } ?: ""
    private fun lng(m: Map<String, Any?>, vararg keys: String) = keys.firstNotNullOfOrNull { (m[it] as? Number)?.toLong() } ?: 0L
    private fun errMsg(m: Map<String, Any?>): String {
        val e = s(m, "error"); val d = s(m, "detail")
        return when { e.isNotEmpty() && d.isNotEmpty() -> "$e: $d"; e.isNotEmpty() -> e; d.isNotEmpty() -> d; else -> "Operation failed" }
    }

    private fun peerFrom(m: Map<String, Any?>) = MyPeerItem(
        clientId = s(m, "public_key", "clientId", "client_id"),
        clientName = s(m, "name", "clientName", "client_name").ifBlank { s(m, "public_key", "clientId").take(12) },
        creationDate = s(m, "creation_date", "creationDate"), allowedIps = s(m, "allowed_ips", "allowedIps"),
        endpoint = s(m, "endpoint"), rxBytes = lng(m, "rx_bytes", "rxBytes"), txBytes = lng(m, "tx_bytes", "txBytes"),
        latestHandshakeEpoch = lng(m, "last_handshake_epoch", "latestHandshakeEpoch", "latest_handshake_epoch"),
    )

    @Suppress("UNCHECKED_CAST")
    fun parsePeersResponse(json: String): PeerListResult = runCatching {
        val m = SubscriptionJson.parseObject(json)
        if (!SubscriptionJson.boolean(m, "ok", false)) return@runCatching PeerListResult(false, errMsg(m))
        PeerListResult(true, peers = (m["peers"] as? List<*>).orEmpty().mapNotNull { (it as? Map<String, Any?>)?.let(::peerFrom) })
    }.getOrElse { PeerListResult(false, it.message ?: "Invalid response") }

    @Suppress("UNCHECKED_CAST")
    fun parseCreatePeerResponse(json: String, currentSpec: SshServerSpec? = null): CreatePeerResult = runCatching {
        val m = SubscriptionJson.parseObject(json)
        if (!SubscriptionJson.boolean(m, "ok", false)) return@runCatching CreatePeerResult(false, errMsg(m))
        val peer = (m["peer"] as? Map<String, Any?>)?.let(::peerFrom)
        val ip = s(m, "assigned_ip", "assignedIp").ifBlank { peer?.allowedIps.orEmpty() }
        val upd = s(m, "updated_profile_json", "updatedProfileJson").ifBlank { currentSpec?.let { encodeSpec(it) }.orEmpty() }
        CreatePeerResult(true, vpnUri = s(m, "vpn_uri", "vpnUri"), rawConf = s(m, "conf_text", "raw_conf", "rawConf"), assignedIp = ip, peer = peer, updatedProfileJson = upd)
    }.getOrElse { CreatePeerResult(false, it.message ?: "Invalid response") }

    fun parseDeployOrAdoptResponse(json: String, spec: SshServerSpec): SelfHostedOpResult = runCatching {
        val m = SubscriptionJson.parseObject(json)
        val fp = s(m, "host_key_sha256", "ssh_fingerprint", "sshFingerprint")
        val changed = SubscriptionJson.boolean(m, "host_key_changed", false)
        val trust = SubscriptionJson.boolean(m, "needs_trust_confirm", SubscriptionJson.boolean(m, "needsTrustConfirm", spec.pinnedHostKey.isBlank() && fp.isNotEmpty()))
        if (!SubscriptionJson.boolean(m, "ok", false)) return@runCatching SelfHostedOpResult(false, error = errMsg(m), needsTrustConfirm = trust, sshFingerprint = fp, hostKeyChanged = changed)
        val ct = s(m, "primary_container", "container_name").ifBlank { spec.containerName }
        val pk = s(m, "server_public_key", "serverPublicKey"); val port = SubscriptionJson.int(m, "listen_port", 0)
        val addr = s(m, "server_address", "serverAddress"); val os = s(m, "os_pretty_name", "osPrettyName")
        val profJson = s(m, "server_profile_json", "serverProfileJson").ifBlank { encodeSpec(spec.copy(containerName = ct, pinnedHostKey = spec.pinnedHostKey.ifBlank { fp }), pk, port, addr, os) }
        SelfHostedOpResult(true, detail = s(m, "detail", "message"), needsTrustConfirm = trust, sshFingerprint = fp, hostKeyChanged = changed, serverProfileJson = profJson, clientVpnUri = s(m, "client_vpn_uri", "clientVpnUri", "vpn_uri"), serverPublicKey = pk, containerName = ct, osPrettyName = os, listenPort = port, serverAddress = addr)
    }.getOrElse { SelfHostedOpResult(false, it.message ?: "Invalid response") }

    fun parseSimpleOpResponse(json: String): SelfHostedOpResult = runCatching {
        val m = SubscriptionJson.parseObject(json)
        val fp = s(m, "host_key_sha256", "ssh_fingerprint", "sshFingerprint")
        val changed = SubscriptionJson.boolean(m, "host_key_changed", false)
        val trust = SubscriptionJson.boolean(m, "needs_trust_confirm", SubscriptionJson.boolean(m, "needsTrustConfirm", false))
        if (!SubscriptionJson.boolean(m, "ok", false) || SubscriptionJson.int(m, "exit_code", 0) != 0)
            SelfHostedOpResult(false, error = errMsg(m), needsTrustConfirm = trust, sshFingerprint = fp, hostKeyChanged = changed)
        else SelfHostedOpResult(true, detail = s(m, "detail", "os_pretty_name"), needsTrustConfirm = trust, sshFingerprint = fp, hostKeyChanged = changed, osPrettyName = s(m, "os_pretty_name"))
    }.getOrElse { SelfHostedOpResult(false, it.message ?: "Invalid response") }

    fun formatBytes(bytes: Long): String {
        if (bytes <= 0L) return "0 B"
        val units = arrayOf("B", "KB", "MB", "GB", "TB"); var v = bytes.toDouble(); var idx = 0
        while (v >= 1024.0 && idx < units.lastIndex) { v /= 1024.0; idx++ }
        return if (idx == 0) "$bytes B" else String.format(Locale.US, "%.1f %s", v, units[idx])
    }

    fun formatHandshake(epochSec: Long, nowEpochSec: Long): String {
        if (epochSec <= 0L) return "Never"
        val d = (nowEpochSec - epochSec).coerceAtLeast(0L)
        return when { d < 60L -> "${d}s ago"; d < 3600L -> "${d / 60L}m ago"; d < 86400L -> "${d / 3600L}h ago"; else -> "${d / 86400L}d ago" }
    }

    fun fromProfileMetadata(entries: List<ProfileMetadata>, specJsonById: Map<String, String> = emptyMap(), activeId: String = ""): List<MyServerItem> =
        entries.map { m ->
            val sp = specJsonById[m.id]?.let(::decodeSpec)
            MyServerItem(m.id, m.label, m.protocol, if (m.isSelfHosted) MyServerType.SELF_HOSTED else MyServerType.IMPORTED, sp?.host.orEmpty(), sp?.containerName.orEmpty(), activeId.isNotEmpty() && m.id.equals(activeId, true))
        }

    @Suppress("UNCHECKED_CAST")
    fun fromCatalogJson(catalogJson: String, specJsonById: Map<String, String> = emptyMap(), activeId: String = ""): List<MyServerItem> =
        fromProfileMetadata(runCatching {
            SubscriptionJson.arrayAt(SubscriptionJson.parseObject(catalogJson), "profiles").mapNotNull { entry ->
                val m = entry as? Map<String, Any?> ?: return@mapNotNull null
                val id = SubscriptionJson.string(m, "id").takeIf { it.isNotBlank() } ?: return@mapNotNull null
                ProfileMetadata(id, SubscriptionJson.string(m, "label").ifBlank { id }, SubscriptionJson.string(m, "protocol", ProfileMetadata.DEFAULT_PROTOCOL).ifBlank { ProfileMetadata.DEFAULT_PROTOCOL }, SubscriptionJson.boolean(m, "self_hosted", false))
            }
        }.getOrDefault(emptyList()), specJsonById, activeId)

    fun toServerItem(item: MyServerItem) = ServerItem(item.id, item.label, item.endpoint.ifBlank { item.protocol }, null, listOf(item.protocol), true)
}
