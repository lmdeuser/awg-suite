package dev.awg.suite.ui

import android.content.Context
import android.net.Network
import dev.awg.suite.AwgCoreBridge
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.URL
import java.nio.ByteBuffer
import java.util.Locale
import java.util.zip.GZIPInputStream
import javax.net.ssl.HttpsURLConnection

object FilterFeedUpdater {
    private const val FEEDS_FILE = "adblock-feeds.txt"
    private const val RU_BIN_FILE = "ru-ipv4.bin"
    private const val MAX_FEED_BYTES = 7 * 1024 * 1024
    private const val MIN_RU_INTERVALS = 1000
    private val FEED_URLS = listOf(
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt" to false,
        "https://adaway.org/hosts.txt" to true,
    )
    private const val RU_ZONE_URL = "https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone"

    @Volatile private var lastFilterSig = ""
    @Volatile private var lastRuSig = ""
    @Volatile private var cachedRuDomains: List<String>? = null

    fun loadRuEcosystemDomains(ctx: Context): List<String> = cachedRuDomains ?: runCatching {
        ctx.assets.open("ru-ecosystem-domains.txt").bufferedReader(Charsets.UTF_8).use { rd ->
            rd.lineSequence().map { it.trim().lowercase(Locale.ROOT) }
                .filter { it.isNotEmpty() && !it.startsWith("#") && '.' in it }.distinct().toList()
        }
    }.getOrDefault(emptyList()).also { cachedRuDomains = it }

    @Synchronized
    fun ensureRuCidrsLoaded(ctx: Context, force: Boolean = false): Int {
        val f = File(ctx.filesDir, RU_BIN_FILE)
        val sig = if (f.isFile && f.length() >= MIN_RU_INTERVALS * 8L) "file:${f.length()}:${f.lastModified()}" else "asset"
        if (!force && sig == lastRuSig) return -1
        val bytes = runCatching {
            if (sig.startsWith("file:")) f.readBytes() else ctx.assets.open(RU_BIN_FILE).use { it.readBytes() }
        }.getOrNull() ?: return 0
        val count = runCatching { AwgCoreBridge.nativePolicyLoadRuCidrs(bytes) }.getOrDefault(0)
        if (count >= MIN_RU_INTERVALS) lastRuSig = sig
        return count
    }

    @Synchronized
    fun ensureFilterConfigured(ctx: Context, st: ProtectionState, force: Boolean = false): Boolean {
        val f = File(ctx.filesDir, FEEDS_FILE)
        val feedSig = if (f.isFile && f.length() > 1024L) "file:${f.length()}:${f.lastModified()}" else "asset"
        val userRules = ProtectionStore.combinedUserRules(st)
        val sig = "${st.dnsFilterEnabled}|${st.adblockEnabled}|$feedSig|${userRules.hashCode()}|${st.extraRules.hashCode()}"
        if (!force && sig == lastFilterSig) return true
        val rules = if (st.adblockEnabled) loadEffectiveRules(ctx, f) else ""
        val ok = runCatching {
            AwgCoreBridge.nativeFilterConfigure(st.dnsFilterEnabled, st.adblockEnabled, rules, userRules, st.extraRules)
        }.getOrDefault(false)
        if (ok) lastFilterSig = sig
        return ok
    }

    private fun loadEffectiveRules(ctx: Context, custom: File): String {
        val defText = readAssetText(ctx, "adblock-default.txt")
        val body = if (custom.isFile && custom.length() > 1024L) {
            runCatching { custom.readText(Charsets.UTF_8) }.getOrDefault("")
        } else {
            runCatching {
                GZIPInputStream(ctx.assets.open("adblock-sdns.gz")).bufferedReader(Charsets.UTF_8).use { it.readText() }
            }.getOrDefault("")
        }
        return if (body.isBlank()) defText else defText + "\n" + body
    }

    fun updateAllFeeds(ctx: Context, network: Network?, st: ProtectionState): ProtectionState {
        val defText = readAssetText(ctx, "adblock-default.txt")
        val out = LinkedHashSet<String>()
        for ((url, isHosts) in FEED_URLS) {
            val raw = fetchHttpsText(url, network, MAX_FEED_BYTES)
            if (raw.isBlank()) continue
            for (ln in raw.lineSequence()) {
                val s = ln.trim().lowercase(Locale.ROOT)
                if (s.isEmpty() || s.startsWith("!") || s.startsWith("#") || s.startsWith("[")) continue
                if (isHosts) {
                    val p = s.split(Regex("\\s+"))
                    if (p.size >= 2 && (p[0] == "0.0.0.0" || p[0] == "127.0.0.1")) {
                        val d = p[1].trim('.')
                        if ('.' in d && d != "localhost" && d != "localhost.localdomain" && !isProtectedDomain(d)) out.add("||$d^")
                    }
                } else if (s.startsWith("||") && s.endsWith("^") && '$' !in s && '/' !in s && '*' !in s) {
                    val d = s.substring(2, s.length - 1)
                    if ('.' in d && !isProtectedDomain(d)) out.add(s)
                }
            }
        }
        val mergedBody = if (out.size >= 5000) out.joinToString("\n") + "\n" else loadEffectiveRules(ctx, File(ctx.filesDir, FEEDS_FILE))
        val candidate = defText + "\n" + mergedBody
        val f = File(ctx.filesDir, FEEDS_FILE)
        val prevCount = if (f.isFile) runCatching { f.useLines { ls -> ls.count { it.isNotBlank() && !it.startsWith("#") && !it.startsWith("!") }.toLong() } }.getOrDefault(0L) else 0L
        val obj = SettingsStore.parseObjectSafe(AwgCoreBridge.nativeFeedValidate(candidate, if (prevCount > 0L) prevCount else 100L))
        check(obj["ok"] == true) { (obj["error"] as? String)?.ifBlank { "validation_failed" } ?: "validation_failed" }
        atomicWriteBytes(f, mergedBody.toByteArray(Charsets.UTF_8))
        val ruText = fetchHttpsText(RU_ZONE_URL, network, 1024 * 1024)
        if (ruText.isNotBlank()) {
            val packed = parseIpdenyZoneToPackedIntervals(ruText)
            if (packed.size >= MIN_RU_INTERVALS * 8) {
                atomicWriteBytes(File(ctx.filesDir, RU_BIN_FILE), packed)
                ensureRuCidrsLoaded(ctx, force = true)
            }
        }
        ensureFilterConfigured(ctx, st, force = true)
        return st
    }

    fun parseIpdenyZoneToPackedIntervals(text: String): ByteArray {
        val raw = ArrayList<LongArray>()
        for (ln in text.lineSequence()) {
            val s = ln.trim()
            if (s.isEmpty() || s.startsWith("#")) continue
            val slash = s.indexOf('/'); if (slash <= 0) return ByteArray(0)
            val pfx = s.substring(slash + 1).toIntOrNull() ?: return ByteArray(0)
            if (pfx !in 8..32) return ByteArray(0)
            val parts = s.substring(0, slash).split('.'); if (parts.size != 4) return ByteArray(0)
            var ip = 0L
            for (pt in parts) { val v = pt.toIntOrNull(); if (v == null || v !in 0..255) return ByteArray(0); ip = (ip shl 8) or v.toLong() }
            val mask = (0xFFFFFFFFL shl (32 - pfx)) and 0xFFFFFFFFL
            val lo = ip and mask
            if (lo != ip) return ByteArray(0)
            val hi = lo or (mask.inv() and 0xFFFFFFFFL)
            if (!isPublicV4(lo) || !isPublicV4(hi)) return ByteArray(0)
            raw.add(longArrayOf(lo, hi))
        }
        if (raw.size < MIN_RU_INTERVALS) return ByteArray(0)
        raw.sortWith(compareBy({ it[0] }, { it[1] }))
        val merged = ArrayList<LongArray>(raw.size); merged.add(raw[0])
        for (i in 1 until raw.size) {
            val cur = merged.last(); val nxt = raw[i]
            if (nxt[0] <= cur[1] + 1L) { if (nxt[1] > cur[1]) cur[1] = nxt[1] } else merged.add(nxt)
        }
        if (merged.size < MIN_RU_INTERVALS) return ByteArray(0)
        val bb = ByteBuffer.allocate(merged.size * 8)
        for (iv in merged) { bb.putInt(iv[0].toInt()); bb.putInt(iv[1].toInt()) }
        return bb.array()
    }

    private fun isPublicV4(ip: Long): Boolean {
        val a = (ip ushr 24) and 0xFFL
        if (a == 0L || a == 10L || a == 127L || a >= 224L) return false
        if ((ip and 0xFFC00000L) == 0x64400000L || (ip and 0xFFFF0000L) == 0xA9FE0000L) return false
        return (ip and 0xFFF00000L) != 0xAC100000L && (ip and 0xFFFF0000L) != 0xC0A80000L
    }

    private fun isProtectedDomain(d: String): Boolean =
        d == "ozon.ru" || d.endsWith(".ozon.ru") || d == "ozonusercontent.com" || d.endsWith(".ozonusercontent.com") ||
            d == "gator.volces.com" || d == "www.google.com" || d == "api.rustore.ru" || d == "backapi.rustore.ru"

    private fun fetchHttpsText(urlStr: String, network: Network?, maxBytes: Int): String = runCatching {
        val url = URL(urlStr)
        val conn = ((network?.openConnection(url)) ?: url.openConnection()) as HttpsURLConnection
        conn.connectTimeout = 10_000; conn.readTimeout = 20_000; conn.instanceFollowRedirects = true
        try {
            if (conn.responseCode !in 200..299) return@runCatching ""
            conn.inputStream.use { ins ->
                val out = ByteArrayOutputStream(); val buf = ByteArray(16384)
                while (out.size() < maxBytes) {
                    val n = ins.read(buf, 0, minOf(buf.size, maxBytes - out.size()))
                    if (n <= 0) break; out.write(buf, 0, n)
                }
                if (out.size() == maxBytes && ins.read() != -1) return@runCatching ""
                out.toString(Charsets.UTF_8.name())
            }
        } finally { conn.disconnect() }
    }.getOrDefault("")

    private fun atomicWriteBytes(dest: File, data: ByteArray) {
        val dir = dest.parentFile ?: throw IllegalStateException("missing_parent_dir")
        val bak = File(dir, dest.name + ".bak")
        val tmp = File.createTempFile(dest.name + ".", ".tmp", dir)
        try {
            java.io.FileOutputStream(tmp).use { fos -> fos.write(data); fos.fd.sync() }
            if (dest.isFile) dest.copyTo(bak, overwrite = true)
            check(tmp.renameTo(dest)) { "atomic_rename_failed" }
        } catch (t: Throwable) {
            runCatching { tmp.delete() }
            throw t
        }
    }

    private fun readAssetText(ctx: Context, name: String): String =
        runCatching { ctx.assets.open(name).bufferedReader(Charsets.UTF_8).use { it.readText() } }.getOrDefault("")
}
