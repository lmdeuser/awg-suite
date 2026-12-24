package dev.awg.suite.storage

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

class FilesDirIpcTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private val jvmPosixOps = object : FilesDirIpc.FileOps {
        override fun ensureDir0700(dir: File) {
            if (!dir.exists()) {
                assertTrue(dir.mkdirs())
            }
            Files.setPosixFilePermissions(dir.toPath(), PosixFilePermissions.fromString("rwx------"))
        }

        override fun chmod0600(file: File) {
            Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------"))
        }

        override fun atomicRename(src: File, dst: File) {
            Files.move(src.toPath(), dst.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        }
    }

    @Test
    fun writesAtomicallyWithStrictPermissionsAndReadsBack() {
        val ipc = FilesDirIpc.fromFilesDir(tempFolder.root, jvmPosixOps)
        ipc.writeText("tile_state", "active")

        val ipcDir = File(tempFolder.root, "ipc")
        val target = File(ipcDir, "tile_state")
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(ipcDir.toPath())))
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(target.toPath())))
        assertEquals("active", ipc.readText("tile_state"))

        ipc.writeText("tile_state", "inactive")
        assertEquals("inactive", ipc.readText("tile_state"))
        assertEquals(listOf("tile_state"), ipcDir.list()?.toList())
    }

    @Test
    fun rejectsTraversalAndInvalidNames() {
        val ipc = FilesDirIpc.fromFilesDir(tempFolder.root, jvmPosixOps)
        val invalidNames = listOf("", ".", "..", "../secret", "a/b", "a\\b", "bad\u0000name", ".hidden")
        for (name in invalidNames) {
            var threw = false
            try {
                ipc.writeBytes(name, byteArrayOf(1, 2, 3))
            } catch (_: IllegalArgumentException) {
                threw = true
            }
            assertTrue("Expected IllegalArgumentException for name='$name'", threw)
        }
    }

    @Test
    fun enforcesFourMibPayloadLimit() {
        val ipc = FilesDirIpc.fromFilesDir(tempFolder.root, jvmPosixOps)
        val exactMax = ByteArray(FilesDirIpc.MAX_PAYLOAD_BYTES) { 0x41 }
        ipc.writeBytes("max_blob", exactMax)
        assertArrayEquals(exactMax, ipc.readBytes("max_blob"))

        val oversized = ByteArray(FilesDirIpc.MAX_PAYLOAD_BYTES + 1) { 0x42 }
        var threw = false
        try {
            ipc.writeBytes("too_big", oversized)
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue("Expected IllegalArgumentException for oversized payload", threw)
        assertNull(ipc.readBytes("too_big"))
        assertFalse(File(File(tempFolder.root, "ipc"), "too_big").exists())
    }
}
