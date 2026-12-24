package dev.awg.suite.profile

import dev.awg.suite.crypto.KeyStoreCipher
import dev.awg.suite.storage.FilesDirIpc
import java.io.*
import java.nio.file.*
import java.nio.file.attribute.PosixFilePermissions
import java.util.Base64
import java.util.zip.DeflaterOutputStream
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ProfileImporterTest {
    @get:Rule val tempFolder = TemporaryFolder()
    private val posixOps = object : FilesDirIpc.FileOps {
        override fun ensureDir0700(dir: File) {
            if (!dir.exists()) assertTrue(dir.mkdirs())
            Files.setPosixFilePermissions(dir.toPath(), PosixFilePermissions.fromString("rwx------"))
        }
        override fun chmod0600(file: File) { Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------")) }
        override fun atomicRename(src: File, dst: File) { Files.move(src.toPath(), dst.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING) }
    }

    private val cipher = KeyStoreCipher(object : KeyStoreCipher.KeyProvider {
        override fun loadKey(alias: String) = SecretKeySpec(ByteArray(32), "AES")
        override fun generateKey(alias: String, strongBox: Boolean): SecretKey = error("unused")
    })

    @Test fun saveOnlyAfterValidationAndBindToName() {
        var stored = byteArrayOf()
        val importer = ProfileImporter(cipher, { _, data -> stored = data }) { text, hint ->
            if (text == "synthetic input" && hint == "demo.vpn") 2 else -1
        }
        assertEquals(2, importer.importText("demo", "synthetic input", "demo.vpn"))
        val previous = stored.copyOf()
        assertFalse(stored.decodeToString().contains("synthetic input"))
        assertEquals("synthetic input", importer.open("demo", stored))
        assertTrue(runCatching { importer.open("other", stored) }.isFailure)
        assertTrue(runCatching { importer.importText("demo", "bad") }.isFailure)
        assertTrue(runCatching { importer.importText("../bad", "synthetic input", "demo.vpn") }.isFailure)
        assertArrayEquals(previous, stored)
    }

    @Test fun qrChecksBoundsAndRejectsUnreadableImages() {
        val decoder = QrBitmapDecoder { data, _, _ -> if (data[0] == 1.toByte()) "sample".toByteArray() else null }
        assertNull(decoder.decode(byteArrayOf(), Int.MAX_VALUE, Int.MAX_VALUE))
        assertNull(decoder.decode(ByteArray(3), 1, 1))
        assertNull(decoder.decode(ByteArray(4), 1, 1))
        assertEquals("sample", decoder.decode(byteArrayOf(1, 2, 3, 4), 1, 1))
    }

    private fun newIpcImporter(validate: (String, String) -> Int = { _, _ -> 1 }): ProfileImporter =
        ProfileImporter(FilesDirIpc.fromFilesDir(tempFolder.root, posixOps), cipher, decodeQr = { _, _, _ -> null }, validate = validate)

    @Test fun catalogListSaveAndDeleteProfileAndSelfHostedSpec() {
        val importer = newIpcImporter()
        assertEquals(1, importer.importText("work", "[Interface]\nPrivateKey = k1\n"))
        assertEquals(1, importer.importText("home", "[Interface]\nPrivateKey = k2\n"))
        importer.saveMetadata(ProfileMetadata("work", "Office", "AWG 3.1", isSelfHosted = true))
        importer.saveMetadata("home", "Home Node")
        assertEquals(listOf("home", "work"), importer.listSavedIds())
        val catalog = importer.loadCatalog()
        assertEquals(2, catalog.size)
        assertEquals("Office", catalog.first { it.id == "work" }.label)
        assertTrue(catalog.first { it.id == "work" }.isSelfHosted)

        val specJson = """{"host":"198.51.100.10","port":22,"user":"root","key":"SECRET_KEY"}"""
        importer.saveSelfHostedSpec("work", specJson)
        val rawEnc = File(File(tempFolder.root, "ipc"), ProfileImporter.selfHostedFileName("work")).readBytes().decodeToString()
        assertFalse(rawEnc.contains("198.51.100.10") || rawEnc.contains("SECRET_KEY"))
        assertEquals(specJson, importer.loadSelfHostedSpec("work"))

        assertTrue(importer.deleteSavedProfile("work"))
        assertFalse(importer.deleteSavedProfile("work"))
        assertEquals(listOf("home"), importer.listSavedIds())
        assertEquals(listOf("home"), importer.loadCatalog().map { it.id })
        assertNull(importer.open("work"))
        assertNull(importer.loadSelfHostedSpec("work"))
    }

    @Test fun importAutoSupportsTextAndBoundedValidation() {
        val importer = newIpcImporter { text, _ -> if (text.startsWith("vpn://") || text.startsWith("[Interface]")) 1 else -1 }
        assertEquals(1, importer.importAuto("auto_ini", "[Interface]\nPrivateKey = k\n"))
        assertEquals(1, importer.importAuto("auto_vpn", "vpn://ZmFrZQ=="))
        assertEquals(1, importer.importAuto("auto_bytes", "[Interface]\nPrivateKey = k2\n".toByteArray()))
        assertTrue(runCatching { importer.importAuto("empty", "") }.isFailure)
        assertTrue(runCatching { importer.importAuto("empty_b", ByteArray(0)) }.isFailure)
        assertTrue(runCatching { importer.importAuto("big", ByteArray(FilesDirIpc.MAX_PAYLOAD_BYTES + 1)) }.isFailure)
        assertTrue(runCatching { importer.importAuto("bin", byteArrayOf(0, 1, 2, 3)) }.isFailure)
        assertTrue(runCatching { ProfileImporter.bitmapToRgbaBounded(ByteArrayInputStream(ByteArray(32)), maxBytes = 16) }.isFailure)
        assertNull(ProfileImporter.bitmapToRgbaBounded(ByteArrayInputStream(ByteArray(0)), maxBytes = 16))
    }

    @Test fun extractDisplayLabelExtractsDescriptionEndpointHostAndVpnUri() {
        assertEquals("Office Berlin", ProfileImporter.extractDisplayLabel("[Interface]\nDescription = Office Berlin\n[Peer]\nEndpoint = 198.51.100.2:51820\n"))
        assertEquals("edge.example.org", ProfileImporter.extractDisplayLabel("[Interface]\nPrivateKey = k\n[Peer]\nEndpoint = edge.example.org:51820\n"))
        assertEquals("2001:db8::1", ProfileImporter.extractDisplayLabel("[Interface]\nPrivateKey = k\n[Peer]\nEndpoint = [2001:db8::1]:51820\n"))
        assertEquals("Home WG", ProfileImporter.extractDisplayLabel("""{"description":"Home WG","hostName":"1.2.3.4"}"""))
        assertEquals("203.0.113.5", ProfileImporter.extractDisplayLabel("""{"hostName":"203.0.113.5"}"""))
        val jsonBytes = """{"description":"URI Node","hostName":"10.0.0.1"}""".toByteArray()
        val buf = ByteArrayOutputStream().also { DataOutputStream(it).apply { writeInt(255); writeInt(jsonBytes.size) } }
        DeflaterOutputStream(buf).use { it.write(jsonBytes) }
        assertEquals("URI Node", ProfileImporter.extractDisplayLabel("vpn://" + Base64.getUrlEncoder().withoutPadding().encodeToString(buf.toByteArray())))
        assertEquals("", ProfileImporter.extractDisplayLabel("   "))
    }
}
