package dev.awg.suite.horizon

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class HorizonRuntimeTest {
    @Test
    fun loadProfilesBundleSortsConfFilesAndSkipsNonConf() {
        val root = Files.createTempDirectory("awg-horizon-test-").toFile()
        try {
            val hdir = File(root, "horizons.d").apply { mkdirs() }
            File(hdir, "20-office.conf").writeText("gateway = auto\nspki_sha256 = aaa\n")
            File(hdir, "10-home.conf").writeText("gateway = auto\nspki_sha256 = bbb")
            File(hdir, "README.txt").writeText("ignored")

            val bundle = HorizonRuntime.loadProfilesBundle(root)
            val idxHome = bundle.indexOf("===HORIZON:10-home===")
            val idxOffice = bundle.indexOf("===HORIZON:20-office===")
            assertTrue(idxHome >= 0)
            assertTrue(idxOffice > idxHome)
            assertFalse(bundle.contains("README"))
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun formatUplinkLineAndParseEvaluationFlags() {
        val line = HorizonRuntime.formatUplinkLine(
            iface = "wlan0",
            isPrimary = true,
            gw4 = "198.51.100.1",
            gw6 = "",
            localIps = listOf("198.51.100.42/24", "2001:db8::42/64"),
        )
        assertEquals("wlan0|1|198.51.100.1||198.51.100.42/24,2001:db8::42/64", line)
        assertTrue(HorizonRuntime.isTrustedJson("{\"trusted\":true,\"standby_home_gateway\":true}"))
        assertTrue(HorizonRuntime.isStandbyJson("{\"trusted\":true,\"standby_home_gateway\":true}"))
        assertFalse(HorizonRuntime.isStandbyJson("{\"trusted\":true,\"standby_home_gateway\":false}"))
    }
}
