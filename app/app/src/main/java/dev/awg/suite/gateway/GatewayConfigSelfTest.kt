package dev.awg.suite.gateway

import dev.awg.suite.storage.FilesDirIpc
import java.io.File

internal object GatewayConfigSelfTest {
    fun run(filesDir: File): Int {
        val input = File(filesDir, "gateway-bootstrap-input.json")
        val sandboxDir = File(filesDir, "selftest-gateway")
        try {
            require(input.isFile && input.length() <= 64 * 1024) { "Missing or oversized ADB bootstrap" }
            val store = GatewayConfigStore(FilesDirIpc.fromFilesDir(sandboxDir))
            val config = store.importBootstrap(input.readText())
            require(config.gatewayEndpoint == "https://api.example.com")
            require(store.loadBootstrap() == config)
            GatewaySecretKind.entries.forEachIndexed { index, kind ->
                val expected = "synthetic-gateway-secret-$index".encodeToByteArray()
                val plaintext = expected.copyOf()
                store.putSecret(kind, plaintext)
                require(plaintext.all { it == 0.toByte() })
                val decrypted = requireNotNull(store.getSecret(kind))
                try {
                    require(decrypted.contentEquals(expected))
                } finally {
                    decrypted.fill(0)
                    expected.fill(0)
                }
                val raw = File(sandboxDir, "ipc/${kind.fileName}").readBytes()
                require(!raw.decodeToString(throwOnInvalidSequence = false).contains("synthetic-gateway-secret"))
            }
            return GatewaySecretKind.entries.size
        } finally {
            input.delete()
            sandboxDir.deleteRecursively()
        }
    }
}
