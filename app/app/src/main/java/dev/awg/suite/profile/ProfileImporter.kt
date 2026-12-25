package dev.awg.suite.profile

import android.graphics.BitmapFactory
import dev.awg.suite.AwgCoreBridge
import dev.awg.suite.crypto.KeyStoreCipher
import dev.awg.suite.gateway.subscription.SubscriptionJson
import dev.awg.suite.storage.FilesDirIpc
import java.io.*
import java.util.Base64
import java.util.zip.Inflater

data class RgbaBitmap(val rgba: ByteArray, val width: Int, val height: Int)

data class ProfileMetadata(val id: String, val label: String, val protocol: String = DEFAULT_PROTOCOL, val isSelfHosted: Boolean = false) {
    companion object { const val DEFAULT_PROTOCOL = "AWG 3.1" }
}

class QrBitmapDecoder(private val decodeNative: (ByteArray, Int, Int) -> ByteArray? = { r, w, h -> AwgCoreBridge.nativeDecodeQrRgba(r, w, h) }) {
    fun decode(rgba: ByteArray, width: Int, height: Int): String? {
        if (width !in 1..4096 || height !in 1..4096 || rgba.size != width * height * 4) return null
        val payload = decodeNative(rgba, width, height) ?: return null
        return try { payload.decodeToString(throwOnInvalidSequence = true) } finally { payload.fill(0) }
    }
}

class ProfileImporter internal constructor(
    private val cipher: KeyStoreCipher,
    private val write: (String, ByteArray) -> Unit,
    private val read: (String) -> ByteArray? = { null },
    private val delete: (String) -> Boolean = { false },
    private val listNames: () -> List<String> = { emptyList() },
    private val decodeQr: (ByteArray, Int, Int) -> ByteArray? = { r, w, h -> AwgCoreBridge.nativeDecodeQrRgba(r, w, h) },
    private val imageToRgba: (ByteArray) -> RgbaBitmap? = { b -> bitmapToRgbaBounded(ByteArrayInputStream(b), DEFAULT_MAX_QR_BYTES) },
    private val validate: (String, String) -> Int,
) {
    internal constructor(
        storage: FilesDirIpc,
        cipher: KeyStoreCipher,
        decodeQr: (ByteArray, Int, Int) -> ByteArray? = { r, w, h -> AwgCoreBridge.nativeDecodeQrRgba(r, w, h) },
        validate: (String, String) -> Int = { t, h -> AwgCoreBridge.nativeImportProfile(t, h) },
    ) : this(cipher, storage::writeBytes, storage::readBytes, { deleteFromIpc(storage, it) }, { listFromIpc(storage) }, decodeQr, validate = validate)
    constructor(storage: FilesDirIpc) : this(storage, KeyStoreCipher())

    fun importQr(id: String, rgba: ByteArray, width: Int, height: Int): Int {
        val text = requireNotNull(QrBitmapDecoder(decodeQr).decode(rgba, width, height)) { "Unreadable QR" }
        return importText(id, text)
    }

    fun importAuto(id: String, text: String, hint: String = ""): Int {
        val trimmed = text.trim()
        require(trimmed.isNotEmpty() && trimmed.length <= FilesDirIpc.MAX_PAYLOAD_BYTES) { "Invalid profile payload" }
        return importText(id, trimmed, hint)
    }

    fun importAuto(id: String, textOrQrBytes: ByteArray, hint: String = ""): Int {
        require(textOrQrBytes.isNotEmpty() && textOrQrBytes.size <= FilesDirIpc.MAX_PAYLOAD_BYTES) { "Invalid payload size" }
        if (!looksBinaryOrImage(textOrQrBytes)) {
            runCatching { textOrQrBytes.decodeToString(throwOnInvalidSequence = true) }.getOrNull()?.let {
                return importAuto(id, it.removePrefix("\uFEFF"), hint)
            }
        }
        require(textOrQrBytes.size <= DEFAULT_MAX_QR_BYTES) { "QR payload exceeds $DEFAULT_MAX_QR_BYTES bytes" }
        val img = imageToRgba(textOrQrBytes) ?: throw IllegalArgumentException("Unreadable profile or QR image")
        return importQr(id, img.rgba, img.width, img.height)
    }

    // Only the peer count leaves the import path. Store the complete original for lossless reload.
    fun importText(id: String, text: String, hint: String = ""): Int {
        val name = fileName(id)
        require(text.length <= FilesDirIpc.MAX_PAYLOAD_BYTES)
        var peers = -1
        writeEncrypted(name, text) { peers = validate(text, hint); require(peers >= 0) { "Invalid profile" } }
        return peers
    }

    fun open(id: String): String? = synchronized(keyLock) { read(fileName(id)) }?.let { open(id, it) }
    fun open(id: String, envelope: ByteArray): String = decryptString(fileName(id), envelope)
    fun listSavedIds(): List<String> = synchronized(keyLock) {
        listNames().mapNotNull { PROFILE_FILE_RE.matchEntire(it)?.groupValues?.get(1) }.distinct().sorted()
    }
    fun saveMetadata(id: String, label: String, protocol: String = ProfileMetadata.DEFAULT_PROTOCOL, isSelfHosted: Boolean = false) =
        saveMetadata(ProfileMetadata(id, label, protocol, isSelfHosted))
    fun saveMetadata(meta: ProfileMetadata) {
        fileName(meta.id)
        val clean = meta.copy(label = meta.label.trim().ifBlank { meta.id }, protocol = meta.protocol.trim().ifBlank { ProfileMetadata.DEFAULT_PROTOCOL })
        synchronized(keyLock) { writeCatalogUnlocked(loadCatalogUnlocked().filterNot { it.id == clean.id } + clean) }
    }
    fun loadCatalog(): List<ProfileMetadata> = synchronized(keyLock) { loadCatalogUnlocked() }
    fun deleteSavedProfile(id: String): Boolean {
        val profName = fileName(id); val shName = selfHostedFileName(id)
        return synchronized(keyLock) {
            val cur = loadCatalogUnlocked(); val next = cur.filterNot { it.id == id }; val hadCatalog = next.size != cur.size
            if (hadCatalog) writeCatalogUnlocked(next)
            hadCatalog or delete(profName) or delete(shName)
        }
    }
    fun saveSelfHostedSpec(id: String, specJson: String) {
        require(specJson.isNotBlank() && specJson.length <= FilesDirIpc.MAX_PAYLOAD_BYTES) { "Invalid Self-Hosted spec" }
        writeEncrypted(selfHostedFileName(id), specJson)
    }
    fun loadSelfHostedSpec(id: String): String? =
        synchronized(keyLock) { read(selfHostedFileName(id)) }?.let { decryptString(selfHostedFileName(id), it) }

    private fun writeEncrypted(name: String, text: String, preCheck: () -> Unit = {}) {
        val plaintext = text.encodeToByteArray(throwOnInvalidSequence = true)
        try {
            require(plaintext.size <= FilesDirIpc.MAX_PAYLOAD_BYTES - KeyStoreCipher.MIN_ENVELOPE_BYTES)
            preCheck()
            synchronized(keyLock) { write(name, cipher.encrypt(ALIAS, plaintext, name.toByteArray())) }
        } finally { plaintext.fill(0) }
    }

    fun deleteClientConfigOnly(id: String): Boolean {
        val profName = fileName(id)
        return synchronized(keyLock) { delete(profName) }
    }

    private fun decryptString(name: String, envelope: ByteArray): String {
        val bytes = cipher.decrypt(ALIAS, envelope, name.toByteArray())
        return try { bytes.decodeToString(throwOnInvalidSequence = true) } finally { bytes.fill(0) }
    }

    private fun loadCatalogUnlocked(): List<ProfileMetadata> {
        val raw = read(CATALOG_FILE)?.decodeToString() ?: return emptyList()
        return runCatching {
            SubscriptionJson.arrayAt(SubscriptionJson.parseObject(raw), "profiles").mapNotNull { entry ->
                @Suppress("UNCHECKED_CAST")
                val m = entry as? Map<String, Any?> ?: return@mapNotNull null
                val id = SubscriptionJson.string(m, "id").takeIf { ID_RE.matches(it) } ?: return@mapNotNull null
                ProfileMetadata(
                    id, SubscriptionJson.string(m, "label").ifBlank { id },
                    SubscriptionJson.string(m, "protocol").ifBlank { ProfileMetadata.DEFAULT_PROTOCOL },
                    SubscriptionJson.boolean(m, "self_hosted", false),
                )
            }
        }.getOrDefault(emptyList())
    }

    private fun writeCatalogUnlocked(items: List<ProfileMetadata>) {
        val rows = items.map { mapOf("id" to it.id, "label" to it.label, "protocol" to it.protocol, "self_hosted" to it.isSelfHosted) }
        write(CATALOG_FILE, SubscriptionJson.stringify(mapOf("profiles" to rows)).encodeToByteArray())
    }

    companion object {
        private const val ALIAS = "awg.profile.v1"; private const val CATALOG_FILE = "profile-catalog.json"
        const val DEFAULT_MAX_QR_BYTES = 512 * 1024; private const val MAX_QR_DIM = 4096; private const val MAX_QR_PIXELS = 2048 * 2048
        private val ID_RE = Regex("[a-zA-Z0-9_-]{1,96}"); private val PROFILE_FILE_RE = Regex("profile-([a-zA-Z0-9_-]{1,96})\\.enc")
        private val SAFE_FILE_RE = Regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"); private val keyLock = Any()

        fun fileName(id: String): String { require(ID_RE.matches(id)) { "Invalid profile id" }; return "profile-$id.enc" }
        fun selfHostedFileName(id: String): String { require(ID_RE.matches(id)) { "Invalid profile id" }; return "selfhosted-$id.enc" }

        fun bitmapToRgbaBounded(stream: InputStream, maxBytes: Int = DEFAULT_MAX_QR_BYTES): RgbaBitmap? {
            require(maxBytes in 1..FilesDirIpc.MAX_PAYLOAD_BYTES) { "Invalid maxBytes: $maxBytes" }
            val buf = ByteArrayOutputStream(); val chunk = ByteArray(8192); var total = 0
            while (true) {
                val n = stream.read(chunk); if (n < 0) break
                total += n; require(total <= maxBytes) { "QR image exceeds $maxBytes bytes" }; buf.write(chunk, 0, n)
            }
            val bytes = buf.toByteArray(); if (bytes.isEmpty()) return null
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
            val rawW = bounds.outWidth; val rawH = bounds.outHeight
            if (rawW !in 1..MAX_QR_DIM || rawH !in 1..MAX_QR_DIM) return null
            var sample = 1; while ((rawW / sample) * (rawH / sample) > MAX_QR_PIXELS) sample *= 2
            val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, BitmapFactory.Options().apply { inSampleSize = sample }) ?: return null
            return try {
                val w = bmp.width; val h = bmp.height
                if (w !in 1..MAX_QR_DIM || h !in 1..MAX_QR_DIM) return null
                val argb = IntArray(w * h); bmp.getPixels(argb, 0, w, 0, 0, w, h)
                val rgba = ByteArray(w * h * 4)
                for (i in argb.indices) {
                    val px = argb[i]; val o = i * 4
                    rgba[o] = ((px ushr 16) and 0xFF).toByte(); rgba[o + 1] = ((px ushr 8) and 0xFF).toByte()
                    rgba[o + 2] = (px and 0xFF).toByte(); rgba[o + 3] = ((px ushr 24) and 0xFF).toByte()
                }
                RgbaBitmap(rgba, w, h)
            } finally { bmp.recycle() }
        }

        fun extractDisplayLabel(rawText: String): String {
            val trimmed = rawText.trim(); if (trimmed.isEmpty()) return ""
            if (trimmed.startsWith("vpn://", ignoreCase = true)) return decodeVpnUriForLabel(trimmed)?.let(::extractDisplayLabel) ?: "My Profile"
            if (trimmed.startsWith("{")) extractLabelFromJson(trimmed)?.let { return it }
            var endpointHost: String? = null
            for (line in trimmed.lineSequence()) {
                val clean = line.trim(); val eq = clean.indexOf('=')
                if (eq <= 0 || clean.startsWith("#") || clean.startsWith(";")) continue
                val k = clean.substring(0, eq).trim(); val v = clean.substring(eq + 1).trim()
                if (k.equals("Description", ignoreCase = true) && v.isNotEmpty()) return v
                if (k.equals("Endpoint", ignoreCase = true) && endpointHost == null) endpointHost = extractHostFromEndpoint(v)
            }
            return endpointHost ?: "My Profile"
        }

        private fun extractHostFromEndpoint(ep: String): String? {
            val t = ep.trim(); if (t.isEmpty()) return null
            if (t.startsWith("[")) return t.indexOf(']').takeIf { it > 1 }?.let { t.substring(1, it).trim() }?.takeIf { it.isNotEmpty() }
            val c = t.lastIndexOf(':')
            return (if (c > 0 && t.indexOf(':') == c) t.substring(0, c) else t).trim().takeIf { it.isNotEmpty() }
        }

        private fun extractLabelFromJson(json: String): String? {
            val obj = runCatching { SubscriptionJson.parseObject(json) }.getOrNull() ?: return null
            val keys = listOf("description", "name", "server_name", "hostName", "hostname", "host")
            keys.firstNotNullOfOrNull { (obj[it] as? String)?.trim()?.takeIf(String::isNotEmpty) }?.let { return it }
            (obj["config"] as? String)?.trim()?.takeIf(String::isNotEmpty)?.let { return extractDisplayLabel(it) }
            val srv = ((obj["Servers"] as? Map<*, *>)?.get("serversList") as? List<*>)?.firstOrNull() as? Map<*, *> ?: return null
            return keys.firstNotNullOfOrNull { (srv[it] as? String)?.trim()?.takeIf(String::isNotEmpty) }
        }

        internal fun decodeVpnUriForLabel(uri: String): String? = runCatching {
            val cleaned = uri.substring(6).filterNot(Char::isWhitespace)
            val raw = Base64.getUrlDecoder().decode(cleaned); if (raw.size < 8) return null
            fun beInt(o: Int) = ((raw[o].toInt() and 0xFF) shl 24) or ((raw[o + 1].toInt() and 0xFF) shl 16) or ((raw[o + 2].toInt() and 0xFF) shl 8) or (raw[o + 3].toInt() and 0xFF)
            fun inflateAt(off: Int, maxLen: Int): String? {
                if (maxLen !in 1..FilesDirIpc.MAX_PAYLOAD_BYTES || off >= raw.size) return null
                val inf = Inflater()
                return try {
                    inf.setInput(raw, off, raw.size - off)
                    val out = java.io.ByteArrayOutputStream(); val buf = ByteArray(4096)
                    while (!inf.finished() && out.size() <= maxLen) {
                        val n = inf.inflate(buf, 0, minOf(buf.size, maxLen - out.size() + 1))
                        if (n == 0) { if (inf.needsInput() || inf.needsDictionary()) return null; break }
                        out.write(buf, 0, n)
                    }
                    if (out.size() in 1..maxLen && inf.finished()) out.toByteArray().toString(Charsets.UTF_8) else null
                } catch (_: Exception) { null } finally { inf.end() }
            }
            val first = beInt(0)
            if (first == 255) inflateAt(4, FilesDirIpc.MAX_PAYLOAD_BYTES) ?: if (raw.size >= 10) inflateAt(8, beInt(4)) else null
            else inflateAt(4, first)
        }.getOrNull()
        private fun looksBinaryOrImage(b: ByteArray): Boolean {
            if (b.size >= 4) {
                val h = ((b[0].toInt() and 0xFF) shl 24) or ((b[1].toInt() and 0xFF) shl 16) or ((b[2].toInt() and 0xFF) shl 8) or (b[3].toInt() and 0xFF)
                if (h == -1991225785 || (h ushr 8) == 0xFFD8FF || h == 0x47494638 || h == 0x52494646) return true
            }
            return b.any { it == 0.toByte() }
        }
        private fun ipcDirOf(storage: FilesDirIpc): File = FilesDirIpc::class.java.getDeclaredField("ipcDir").apply { isAccessible = true }.get(storage) as File
        private fun listFromIpc(storage: FilesDirIpc): List<String> = runCatching { ipcDirOf(storage).list()?.toList().orEmpty() }.getOrDefault(emptyList())
        private fun deleteFromIpc(storage: FilesDirIpc, name: String): Boolean {
            require(SAFE_FILE_RE.matches(name) && !name.contains("..")) { "Invalid IPC name" }
            return File(ipcDirOf(storage), name).let { it.isFile && it.delete() }
        }
    }
}
