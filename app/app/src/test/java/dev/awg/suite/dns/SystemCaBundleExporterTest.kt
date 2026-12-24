package dev.awg.suite.dns

import dev.awg.suite.storage.FilesDirIpc
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

class SystemCaBundleExporterTest {
    private lateinit var tempDir: Path

    private val jvmPosixOps = object : FilesDirIpc.FileOps {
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

    @Before
    fun setUp() {
        val base = Paths.get("/var/tmp")
        Files.createDirectories(base)
        tempDir = Files.createTempDirectory(base, "awg-suite-sysca-")
    }

    @After
    fun tearDown() {
        tempDir.toFile().deleteRecursively()
    }

    @Test
    fun exportsRealTrustStoreWith0600PermissionsAndParsesAllCerts() {
        val res = SystemCaBundleExporter.exportToStateDir(tempDir.toFile(), jvmPosixOps)
        assertTrue(res.certCount >= 1)
        val stateDir = File(tempDir.toFile(), "state")
        assertEquals(File(stateDir, "system-ca-bundle.pem"), res.bundleFile)
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(stateDir.toPath())))
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(res.bundleFile.toPath())))

        val pem = res.bundleFile.readText(StandardCharsets.UTF_8)
        val certs = CertificateFactory.getInstance("X.509")
            .generateCertificates(ByteArrayInputStream(pem.toByteArray(StandardCharsets.UTF_8)))
        assertEquals(res.certCount, certs.size)
    }

    @Test
    fun deduplicatesRepeatedIssuersAndFailsClosedOnEmptyTrustManagers() {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(null as KeyStore?) }
        val realTm = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
        val firstCert = realTm.acceptedIssuers.first()
        val dupTm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf(firstCert, firstCert)
        }
        val (pem, count) = SystemCaBundleExporter.exportSystemCaBundlePem(arrayOf<TrustManager>(dupTm, dupTm))
        assertEquals(1, count)
        assertTrue(pem.startsWith("-----BEGIN CERTIFICATE-----\n"))
        assertTrue(pem.endsWith("-----END CERTIFICATE-----\n"))

        val emptyTm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        var threw = false
        try {
            SystemCaBundleExporter.exportSystemCaBundlePem(arrayOf<TrustManager>(emptyTm))
        } catch (_: IllegalStateException) {
            threw = true
        }
        assertTrue(threw)
    }
}
