package dev.awg.suite.dns

import dev.awg.suite.ctrl.VpnPathState
import dev.awg.suite.storage.FilesDirIpc
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions

class ResolverRuntimeTest {
    private lateinit var tempDir: Path

    private val jvmPosixOps = object : FilesDirIpc.FileOps {
        override fun ensureDir0700(dir: File) {
            if (!dir.exists()) assertTrue(dir.mkdirs())
            Files.setPosixFilePermissions(dir.toPath(), PosixFilePermissions.fromString("rwx------"))
        }
        override fun chmod0600(file: File) { Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------")) }
        override fun atomicRename(src: File, dst: File) {
            Files.move(src.toPath(), dst.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        }
    }

    private class FakeResolverBackend : ResolverBackend {
        var protector: Any? = null; var initCount = 0; var shutdownCount = 0
        var lastRootKeyPath = ""; var lastDisableIpv6 = false; var lastCompactCache = false; var lastQuery = ""
        var statusJson = "{\"initialized\":true,\"pinning\":\"system\",\"dnssec\":\"enforcing\",\"compact_cache\":false}"
        var testReplyJson = "{\"ok\":true,\"rcode\":0,\"ancount\":1,\"pinning\":\"pinned\",\"dnssec\":\"enforcing\",\"protected_fds\":1,\"setsocknetwork_skipped\":false}"

        override fun setProtectCallback(protector: Any?) { this.protector = protector }
        override fun resolverInit(stateDir: String, rootKeyPath: String, tlsBundlePath: String, disableIpv6: Boolean, compactCache: Boolean): Int {
            initCount++; lastRootKeyPath = rootKeyPath; lastDisableIpv6 = disableIpv6; lastCompactCache = compactCache; return 0
        }
        override fun resolverResolveWire(queryWire: ByteArray) = ByteArray(0)
        override fun resolverQueryForTest(qname: String, qtype: Int, netHandle: Long, overrideBundle: String, overrideHostPort: String): String {
            lastQuery = "$qname|$qtype|$netHandle|$overrideBundle|$overrideHostPort"; return testReplyJson
        }
        override fun resolverStatusJson() = statusJson
        override fun resolverShutdown() { shutdownCount++ }
    }

    @Before fun setUp() { val b = Paths.get("/var/tmp"); Files.createDirectories(b); tempDir = Files.createTempDirectory(b, "awg-suite-rrtest-") }
    @After fun tearDown() { ResolverRuntime.stop(FakeResolverBackend()); tempDir.toFile().deleteRecursively() }

    @Test
    fun startExportsRootKeyAndSystemBundleAndUpdatesCtrlStatus() {
        val backend = FakeResolverBackend(); val protector = Any()
        val rootBytes = ". IN DS 20326 8 2 DEADBEEF\n".toByteArray(StandardCharsets.UTF_8)
        val rc = ResolverRuntime.start(tempDir.toFile(), rootBytes, "", true, true, 42L, protector, backend, jvmPosixOps, true)
        assertEquals(0, rc); assertEquals(1, backend.initCount); assertEquals(protector, backend.protector)
        assertTrue(backend.lastDisableIpv6); assertTrue(backend.lastCompactCache)

        val stateDir = File(tempDir.toFile(), "state"); val rootKey = File(stateDir, "root.key")
        assertTrue(rootKey.isFile); assertEquals(rootKey.absolutePath, backend.lastRootKeyPath)
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(rootKey.toPath())))
        assertTrue(File(stateDir, SystemCaBundleExporter.BUNDLE_NAME).isFile)
        assertEquals(42L, ResolverRuntime.activeNetHandle())

        val st = ResolverRuntime.currentCtrlStatus()
        assertTrue(st.tunnelActive); assertEquals(VpnPathState.IN_PATH, st.vpnPathState)
        assertEquals("system", st.pinning); assertEquals("enforcing", st.dnssec)

        val caPath = File(tempDir.toFile(), "ca.pem").absolutePath
        backend.testReplyJson = "{\"ok\":true,\"rcode\":0,\"ancount\":1,\"pinning\":\"pinned\",\"dnssec\":\"disabled\",\"protected_fds\":1,\"setsocknetwork_skipped\":false}"
        val probe = ResolverRuntime.queryForTest(
            tempDir.toFile(), rootBytes, "cloudflare.com", 1, 77L, caPath,
            "127.0.0.1@18853#dot-stub.test", backend = backend, fileOps = jvmPosixOps,
        )
        assertEquals("cloudflare.com|1|77|$caPath|127.0.0.1@18853#dot-stub.test", backend.lastQuery)
        assertTrue(probe.contains("\"ok\":true")); assertEquals("pinned", ResolverRuntime.currentCtrlStatus().pinning)
        assertEquals("enforcing", ResolverRuntime.currentCtrlStatus().dnssec)
        assertEquals(protector, backend.protector)

        ResolverRuntime.stop(backend)
        assertEquals(1, backend.shutdownCount)
        assertFalse(ResolverRuntime.currentCtrlStatus().tunnelActive); assertEquals(VpnPathState.DOWN, ResolverRuntime.currentCtrlStatus().vpnPathState)
    }
}
