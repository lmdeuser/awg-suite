package dev.awg.suite.gateway

import android.content.Context
import dev.awg.suite.crypto.KeyStoreCipher
import dev.awg.suite.storage.FilesDirIpc
import java.io.ByteArrayOutputStream

enum class GatewaySecretKind(val fileName: String) {
    API_KEY("gateway-api-key.enc"),
    HEADER_PROTECTION_KEY("gateway-header-protection-key.enc"),
    CACHED_CONFIG("gateway-cached-config.enc"),
    PROXY_STATE("gateway-proxy-state.enc"),
}

class GatewayConfigStore(
    private val storage: FilesDirIpc,
    private val cipher: KeyStoreCipher = KeyStoreCipher(),
    private val bundledBootstrap: (() -> String?)? = null,
) {
    fun importBootstrap(json: String): GatewayConfig {
        val config = GatewayConfig.parse(json)
        synchronized(keyLock) { storage.writeText(BOOTSTRAP_FILE, json) }
        return config
    }

    fun loadBootstrap(): GatewayConfig? = synchronized(keyLock) {
        val local = storage.readText(BOOTSTRAP_FILE)?.let { runCatching { GatewayConfig.parse(it) }.getOrNull() }
        if (local != null) return@synchronized local
        val bundledRaw = bundledBootstrap?.invoke()?.takeIf { it.isNotBlank() } ?: return@synchronized null
        val parsed = runCatching { GatewayConfig.parse(bundledRaw) }.getOrNull() ?: return@synchronized null
        runCatching { storage.writeText(BOOTSTRAP_FILE, bundledRaw.removePrefix("\uFEFF")) }
        parsed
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
        private const val BUNDLED_BOOTSTRAP_ASSET = "gateway-bootstrap.json"
        private const val MAX_BOOTSTRAP_ASSET_BYTES = 64 * 1024
        private const val SUB_VPN_KEY_FILE = "gateway-sub-vpn-key.enc"
        private const val ALIAS = "awg.gateway.secrets.v1"
        private const val MAX_SECRET_BYTES = FilesDirIpc.MAX_PAYLOAD_BYTES - KeyStoreCipher.MIN_ENVELOPE_BYTES
        private val keyLock = Any()

        fun forContext(context: Context, cipher: KeyStoreCipher = KeyStoreCipher()): GatewayConfigStore {
            val appCtx = context.applicationContext ?: context
            return GatewayConfigStore(
                storage = FilesDirIpc.fromFilesDir(appCtx.filesDir),
                cipher = cipher,
                bundledBootstrap = { readBundledBootstrap(appCtx) },
            )
        }

        private fun readBundledBootstrap(context: Context): String? = runCatching {
            context.assets.open(BUNDLED_BOOTSTRAP_ASSET).use { stream ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(4096)
                while (out.size() <= MAX_BOOTSTRAP_ASSET_BYTES) {
                    val n = stream.read(buf, 0, minOf(buf.size, MAX_BOOTSTRAP_ASSET_BYTES + 1 - out.size()))
                    if (n <= 0) break
                    out.write(buf, 0, n)
                }
                if (out.size() > MAX_BOOTSTRAP_ASSET_BYTES) return@use null
                out.toByteArray().toString(Charsets.UTF_8)
            }
        }.getOrNull()
    }
}
