package dev.awg.suite.storage

import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets

class FilesDirIpc(
    private val ipcDir: File,
    private val fileOps: FileOps = AndroidFileOps,
) {
    interface FileOps {
        fun ensureDir0700(dir: File)
        fun chmod0600(file: File)
        fun atomicRename(src: File, dst: File)
    }

    object AndroidFileOps : FileOps {
        override fun ensureDir0700(dir: File) {
            if (!dir.exists() && !dir.mkdirs() && !dir.isDirectory) error("Failed to create ${dir.path}")
            Os.chmod(dir.absolutePath, OsConstants.S_IRWXU)
        }

        override fun chmod0600(file: File) {
            Os.chmod(file.absolutePath, OsConstants.S_IRUSR or OsConstants.S_IWUSR)
        }

        override fun atomicRename(src: File, dst: File) {
            Os.rename(src.absolutePath, dst.absolutePath)
        }
    }

    fun writeBytes(name: String, data: ByteArray) {
        val target = resolveSafe(name)
        require(data.size <= MAX_PAYLOAD_BYTES) { "Payload exceeds $MAX_PAYLOAD_BYTES bytes: ${data.size}" }
        fileOps.ensureDir0700(ipcDir)
        val tmp = File(ipcDir, ".tmp.$name.${System.nanoTime()}")
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(data)
                fos.flush()
                fos.fd.sync()
            }
            fileOps.chmod0600(tmp)
            fileOps.atomicRename(tmp, target)
        } finally {
            if (tmp.exists()) tmp.delete()
        }
    }

    fun readBytes(name: String): ByteArray? {
        val target = resolveSafe(name)
        if (!target.isFile) return null
        val len = target.length()
        require(len <= MAX_PAYLOAD_BYTES) { "Stored payload exceeds $MAX_PAYLOAD_BYTES bytes: $len" }
        return target.readBytes()
    }

    fun writeText(name: String, text: String) = writeBytes(name, text.toByteArray(StandardCharsets.UTF_8))

    fun readText(name: String): String? = readBytes(name)?.toString(StandardCharsets.UTF_8)

    fun delete(name: String): Boolean {
        val target = resolveSafe(name)
        return target.isFile && target.delete()
    }

    private fun resolveSafe(name: String): File {
        require(SAFE_NAME.matches(name) && !name.contains("..")) { "Invalid IPC name" }
        return File(ipcDir, name)
    }

    companion object {
        const val MAX_PAYLOAD_BYTES = 4 * 1024 * 1024
        private val SAFE_NAME = Regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

        fun fromFilesDir(filesDir: File, fileOps: FileOps = AndroidFileOps): FilesDirIpc =
            FilesDirIpc(File(filesDir, "ipc"), fileOps)
    }
}
