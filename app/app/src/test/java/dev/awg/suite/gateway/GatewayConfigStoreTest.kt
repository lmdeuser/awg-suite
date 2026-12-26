package dev.awg.suite.gateway

import dev.awg.suite.crypto.KeyStoreCipher
import dev.awg.suite.storage.FilesDirIpc
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

class GatewayConfigStoreTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private val cipher = KeyStoreCipher(object : KeyStoreCipher.KeyProvider {
        override fun loadKey(alias: String) = SecretKeySpec(ByteArray(32) { 7 }, "AES")
        override fun generateKey(alias: String, strongBox: Boolean): SecretKey = error("unused")
    })
    private val ops = object : FilesDirIpc.FileOps {
        override fun ensureDir0700(dir: File) {
            if (!dir.exists()) assertTrue(dir.mkdirs())
            Files.setPosixFilePermissions(dir.toPath(), PosixFilePermissions.fromString("rwx------"))
        }
        override fun chmod0600(file: File) {
            Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------"))
        }
        override fun atomicRename(src: File, dst: File) {
            Files.move(src.toPath(), dst.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        }
    }

    private fun store() = GatewayConfigStore(FilesDirIpc.fromFilesDir(tempFolder.root, ops), cipher)

    private fun validJson(endpoint: String = "https://api.example.com") = """{
        "gateway_endpoint":"$endpoint",
        "public_key_pem":"-----BEGIN PUBLIC KEY-----\nAQIDBA==\n-----END PUBLIC KEY-----",
        "s3_primary_endpoints":[],
        "s3_fallback_endpoints":[]
    }"""

    @Test
    fun bootstrapIsValidatedBeforeAtomicPersistence() {
        val store = store()
        val config = store.importBootstrap(validJson())
        assertEquals("https://api.example.com", config.gatewayEndpoint)
        assertEquals(config, store.loadBootstrap())
        assertTrue(File(tempFolder.root, "ipc/gateway-config.json").isFile)

        assertTrue(runCatching { store.importBootstrap(validJson("ftp://api.example.com")) }.isFailure)
        assertEquals(config, store.loadBootstrap())
        assertTrue(runCatching { store.importBootstrap("{not-json}") }.isFailure)
        assertEquals(config, store.loadBootstrap())
    }

    @Test
    fun everySecretKindUsesEncryptedBoundStorageAndZeroesInput() {
        val store = store()
        GatewaySecretKind.entries.forEachIndexed { index, kind ->
            val plaintext = "secret-$index-material".encodeToByteArray()
            val expected = plaintext.copyOf()
            store.putSecret(kind, plaintext)
            assertTrue(plaintext.all { it == 0.toByte() })
            assertArrayEquals(expected, store.getSecret(kind))

            val file = File(tempFolder.root, "ipc/${kind.fileName}")
            assertTrue(file.isFile)
            assertFalse(file.readBytes().decodeToString().contains("secret-$index-material"))
            assertEquals(KeyStoreCipher.ENVELOPE_VERSION, file.readBytes()[0])
        }
        assertNull(store.loadBootstrap())
    }

    @Test
    fun rejectsEmptySecretsAndWrongAad() {
        val store = store()
        assertTrue(runCatching { store.putSecret(GatewaySecretKind.API_KEY, byteArrayOf()) }.isFailure)

        val apiKeyBytes = "api-key-value".encodeToByteArray()
        store.putSecret(GatewaySecretKind.API_KEY, apiKeyBytes)
        val envelope = File(tempFolder.root, "ipc/${GatewaySecretKind.API_KEY.fileName}").readBytes()
        val ipc = FilesDirIpc.fromFilesDir(tempFolder.root, ops)
        ipc.writeBytes(GatewaySecretKind.PROXY_STATE.fileName, envelope)
        assertTrue(runCatching { store.getSecret(GatewaySecretKind.PROXY_STATE) }.isFailure)
        assertArrayEquals("api-key-value".encodeToByteArray(), store.getSecret(GatewaySecretKind.API_KEY))
        assertTrue(store.hasSecret(GatewaySecretKind.API_KEY))
        assertTrue(store.deleteSecret(GatewaySecretKind.API_KEY))
        assertFalse(store.hasSecret(GatewaySecretKind.API_KEY))
        assertNull(store.getSecret(GatewaySecretKind.API_KEY))
        assertFalse(store.deleteSecret(GatewaySecretKind.API_KEY))
    }

    @Test
    fun subscriptionVpnKeyUsesEncryptedDedicatedFileWithoutChangingEnumCount() {
        val store = store()
        assertEquals(4, GatewaySecretKind.entries.size)
        assertNull(store.getSubscriptionVpnKey())
        store.putSubscriptionVpnKey("  vpn://premium-sample-key  ")
        assertEquals("vpn://premium-sample-key", store.getSubscriptionVpnKey())

        val file = File(tempFolder.root, "ipc/gateway-sub-vpn-key.enc")
        assertTrue(file.isFile)
        assertFalse(file.readBytes().decodeToString().contains("premium-sample-key"))
        assertEquals(KeyStoreCipher.ENVELOPE_VERSION, file.readBytes()[0])

        assertTrue(store.deleteSubscriptionVpnKey())
        assertNull(store.getSubscriptionVpnKey())
        assertFalse(store.deleteSubscriptionVpnKey())

        store.putSubscriptionVpnKey("vpn://to-clear")
        store.putSubscriptionVpnKey("   ")
        assertNull(store.getSubscriptionVpnKey())
        assertFalse(file.exists())
    }

    @Test
    fun loadBootstrapFallsBackToBundledAssetAndAllowsLocalOverride() {
        val bundledDir = tempFolder.newFolder("bundled-persist")
        val bundled = GatewayConfigStore(
            FilesDirIpc.fromFilesDir(bundledDir, ops),
            cipher,
            bundledBootstrap = { validJson("http://gw.amnezia.org:80/") },
        )
        assertEquals("http://gw.amnezia.org:80/", bundled.loadBootstrap()?.gatewayEndpoint)
        assertTrue(File(bundledDir, "ipc/gateway-config.json").isFile)

        val afterReinstallWithoutAsset = GatewayConfigStore(
            FilesDirIpc.fromFilesDir(bundledDir, ops),
            cipher,
            bundledBootstrap = { null },
        )
        assertEquals("http://gw.amnezia.org:80/", afterReinstallWithoutAsset.loadBootstrap()?.gatewayEndpoint)

        val overrideCfg = bundled.importBootstrap(validJson("https://custom-gw.example.com"))
        assertEquals("https://custom-gw.example.com", overrideCfg.gatewayEndpoint)
        assertEquals("https://custom-gw.example.com", bundled.loadBootstrap()?.gatewayEndpoint)

        val emptyBundled = GatewayConfigStore(
            FilesDirIpc.fromFilesDir(tempFolder.newFolder("empty-bundled"), ops),
            cipher,
            bundledBootstrap = { "   " },
        )
        assertNull(emptyBundled.loadBootstrap())

        val corruptLocalDir = tempFolder.newFolder("corrupt-local")
        val corruptStore = GatewayConfigStore(
            FilesDirIpc.fromFilesDir(corruptLocalDir, ops),
            cipher,
            bundledBootstrap = { "\uFEFF" + validJson("http://gw.amnezia.org:80/") },
        )
        FilesDirIpc.fromFilesDir(corruptLocalDir, ops).writeText("gateway-config.json", "{corrupt")
        assertEquals("http://gw.amnezia.org:80/", corruptStore.loadBootstrap()?.gatewayEndpoint)
        val repaired = GatewayConfigStore(FilesDirIpc.fromFilesDir(corruptLocalDir, ops), cipher, bundledBootstrap = { null })
        assertEquals("http://gw.amnezia.org:80/", repaired.loadBootstrap()?.gatewayEndpoint)
    }

    @Test
    fun socketProtectorAllowsIdleWithoutVpnConsentAndFailsClosedWhenTunnelActive() {
        var tunActive = false
        var osProtectResult = false
        val protector = SocketProtector(
            vpnProtect = { osProtectResult },
            isTunnelOrKillSwitchActive = { tunActive },
        )
        assertFalse(protector.protect(-1))
        assertTrue(protector.protect(42))

        tunActive = true
        assertFalse(protector.protect(42))

        osProtectResult = true
        assertTrue(protector.protect(42))
    }
}
