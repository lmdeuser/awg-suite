package dev.awg.suite.gateway

import dev.awg.suite.crypto.KeyStoreCipher
import dev.awg.suite.storage.FilesDirIpc

enum class GatewaySecretKind(val fileName: String) {
    API_KEY("gateway-api-key.enc"),
    HEADER_PROTECTION_KEY("gateway-header-protection-key.enc"),
    CACHED_CONFIG("gateway-cached-config.enc"),
    PROXY_STATE("gateway-proxy-state.enc"),
}

class GatewayConfigStore(
    private val storage: FilesDirIpc,
    private val cipher: KeyStoreCipher = KeyStoreCipher(),
) {
    fun importBootstrap(json: String): GatewayConfig {
        val config = GatewayConfig.parse(json)
        synchronized(keyLock) { storage.writeText(BOOTSTRAP_FILE, json) }
        return config
    }

    fun loadBootstrap(): GatewayConfig? = synchronized(keyLock) {
        storage.readText(BOOTSTRAP_FILE)?.let(GatewayConfig::parse)
    }

    fun putSecret(kind: GatewaySecretKind, plaintext: ByteArray) {
        require(plaintext.isNotEmpty()) { "Secret must not be empty" }
        require(plaintext.size <= MAX_SECRET_BYTES) { "Secret exceeds $MAX_SECRET_BYTES bytes" }
        try {
            synchronized(keyLock) {
                val envelope = cipher.encrypt(ALIAS, plaintext, kind.fileName.toByteArray())
                storage.writeBytes(kind.fileName, envelope)
            }
        } finally {
            plaintext.fill(0)
        }
    }

    fun getSecret(kind: GatewaySecretKind): ByteArray? = synchronized(keyLock) {
        val envelope = storage.readBytes(kind.fileName) ?: return@synchronized null
        cipher.decrypt(ALIAS, envelope, kind.fileName.toByteArray())
    }

    fun deleteSecret(kind: GatewaySecretKind): Boolean = synchronized(keyLock) {
        storage.delete(kind.fileName)
    }

    fun hasSecret(kind: GatewaySecretKind): Boolean = synchronized(keyLock) {
        storage.readBytes(kind.fileName)?.isNotEmpty() == true
    }

    fun putSubscriptionVpnKey(raw: String) {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            deleteSubscriptionVpnKey()
            return
        }
        val plaintext = trimmed.toByteArray(Charsets.UTF_8)
        require(plaintext.size <= MAX_SECRET_BYTES) { "Secret exceeds $MAX_SECRET_BYTES bytes" }
        try {
            synchronized(keyLock) {
                val envelope = cipher.encrypt(ALIAS, plaintext, SUB_VPN_KEY_FILE.toByteArray())
                storage.writeBytes(SUB_VPN_KEY_FILE, envelope)
            }
        } finally {
            plaintext.fill(0)
        }
    }

    fun getSubscriptionVpnKey(): String? {
        val bytes = synchronized(keyLock) {
            val envelope = storage.readBytes(SUB_VPN_KEY_FILE) ?: return@synchronized null
            cipher.decrypt(ALIAS, envelope, SUB_VPN_KEY_FILE.toByteArray())
        } ?: return null
        return try {
            bytes.toString(Charsets.UTF_8).trim().takeIf { it.isNotEmpty() }
        } finally {
            bytes.fill(0)
        }
    }

    fun deleteSubscriptionVpnKey(): Boolean = synchronized(keyLock) {
        storage.delete(SUB_VPN_KEY_FILE)
    }

    companion object {
        private const val BOOTSTRAP_FILE = "gateway-config.json"
        private const val SUB_VPN_KEY_FILE = "gateway-sub-vpn-key.enc"
        private const val ALIAS = "awg.gateway.secrets.v1"
        private const val MAX_SECRET_BYTES = FilesDirIpc.MAX_PAYLOAD_BYTES - KeyStoreCipher.MIN_ENVELOPE_BYTES
        private val keyLock = Any()
    }
}
