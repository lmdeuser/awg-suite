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
    private const val ADBLOCK_STATUS_FILE = "adblock-status.json"
    private const val RU_BIN_FILE = "ru-ipv4.bin"
    private const val MAX_FEED_BYTES = 12 * 1024 * 1024
    private const val MAX_TOTAL_RULES = 400_000
    private const val MAX_RU_BYTES = 16 * 1024 * 1024
    private const val MIN_RU_INTERVALS = 1000
    private const val MAX_REDIRECTS = 5
    private val ALLOWED_RU_HOSTS = setOf("www.ipdeny.com", "ipdeny.com")
    val SPEC_FEED_URLS: List<String> = listOf(
        "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
        "https://filters.adtidy.org/extension/ublock/filters/1.txt",
        "https://filters.adtidy.org/extension/ublock/filters/11.txt",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
    )
    private const val RU_ZONE_URL = "https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone"

    @Volatile private var lastFilterSig = ""
    @Volatile private var lastRuSig = ""
    @Volatile private var lastRuCount = 0
    @Volatile private var cachedRuDomains: List<String>? = null

    fun loadedRuCount(): Int = lastRuCount

    fun loadRuEcosystemDomains(ctx: Context): List<String> = cachedRuDomains ?: runCatching {
        ctx.assets.open("ru-ecosystem-domains.txt").bufferedReader(Charsets.UTF_8).use { rd ->
            rd.lineSequence().map { it.trim().lowercase(Locale.ROOT) }
                .filter { it.isNotEmpty() && !it.startsWith("#") && '.' in it }.distinct().toList()
        }
    }.getOrDefault(emptyList()).also { cachedRuDomains = it }

    @Synchronized
    fun ensureRuCidrsLoaded(ctx: Context, force: Boolean = false): Int {
        val stateBin = File(File(ctx.filesDir, "state"), RU_BIN_FILE)
        val legacyBin = File(ctx.filesDir, RU_BIN_FILE)
        val f = when {
            stateBin.isFile && stateBin.length() >= MIN_RU_INTERVALS * 8L -> stateBin
            legacyBin.isFile && legacyBin.length() >= MIN_RU_INTERVALS * 8L -> legacyBin
            else -> null
        }
        val sig = if (f != null) "file:${f.absolutePath}:${f.length()}:${f.lastModified()}" else "asset"
        if (!force && sig == lastRuSig) return -1
        val bytes = runCatching {
            if (f != null) f.readBytes() else ctx.assets.open(RU_BIN_FILE).use { it.readBytes() }
        }.getOrNull() ?: return 0
        val count = runCatching { AwgCoreBridge.nativePolicyLoadRuCidrs(bytes) }.getOrDefault(0)
        if (count >= MIN_RU_INTERVALS) {
            lastRuSig = sig
            lastRuCount = count
        }
        return count
    }

    fun validateRuFeedUrl(urlStr: String): Boolean {
        if (urlStr.isEmpty() || urlStr.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F }) return false
        val uri = runCatching { java.net.URI(urlStr) }.getOrNull() ?: return false
        if (!"https".equals(uri.scheme, ignoreCase = true)) return false
        if (uri.userInfo != null) return false
        if (uri.port != -1 && uri.port != 443) return false
        val host = uri.host?.lowercase(Locale.ROOT).orEmpty()
        return host in ALLOWED_RU_HOSTS
    }

    fun isPublicHttpsFeedUrl(urlStr: String): Boolean {
        if (urlStr.isEmpty() || urlStr.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F }) return false
        val uri = runCatching { java.net.URI(urlStr) }.getOrNull() ?: return false
        if (!"https".equals(uri.scheme, ignoreCase = true)) return false
        if (uri.userInfo != null) return false
        val host = uri.host?.lowercase(Locale.ROOT)?.trim('[', ']').orEmpty()
        if (host.isEmpty() || host == "localhost" || host.endsWith(".localhost") || host == "::1" || host == "::") return false
        val parts = host.split('.')
        if (parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 }) {
            var ip = 0L
            for (pt in parts) ip = (ip shl 8) or pt.toLong()
            if (!isPublicV4(ip)) return false
        }
        if (host.contains(':')) {
            val addr = runCatching { java.net.InetAddress.getByName("[$host]") }.getOrNull() ?: return false
            if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
                addr.isSiteLocalAddress || addr.isMulticastAddress
            ) {
                return false
            }
            val bytes = addr.address
            if (bytes.size == 4) {
                val ip = ((bytes[0].toLong() and 0xFFL) shl 24) or ((bytes[1].toLong() and 0xFFL) shl 16) or
                    ((bytes[2].toLong() and 0xFFL) shl 8) or (bytes[3].toLong() and 0xFFL)
                if (!isPublicV4(ip)) return false
            } else if (bytes.size == 16) {
                val b0 = bytes[0].toInt() and 0xFF
                val b1 = bytes[1].toInt() and 0xFF
                if ((b0 and 0xFE) == 0xFC) return false
                if (b0 == 0xFE && (b1 and 0xC0) == 0x80) return false
            }
        }
        return true
    }

    fun refreshRuFeed(
        ctx: Context,
        network: Network?,
        url: String = RU_ZONE_URL,
        rawOverride: String? = null,
    ): String {
        val rawText = if (rawOverride != null) {
            rawOverride
        } else {
            if (!validateRuFeedUrl(url)) return "{\"ok\":false,\"error\":\"url_rejected\"}"
            fetchHttpsTextStrict(url, network, MAX_RU_BYTES, ::validateRuFeedUrl)
        }
        if (rawText.isBlank()) return "{\"ok\":false,\"error\":\"fetch_failed\"}"
        val dexcFile = File(ctx.filesDir, "direct-exceptions.conf")
        val dexc = if (dexcFile.isFile) runCatching { dexcFile.readText(Charsets.UTF_8) }.getOrDefault("") else ""
        val stateDir = File(ctx.filesDir, "state").apply { mkdirs() }
        val resJson = AwgCoreBridge.nativeRuFeedPublishJson(rawText, dexc, stateDir.absolutePath)
        val parsed = SettingsStore.parseObjectSafe(resJson)
        if (parsed["ok"] == true) {
            ensureRuCidrsLoaded(ctx, force = true)
        }
        return resJson
    }

    fun rollbackRuFeed(ctx: Context, expectedSha256: String): String {
        val stateDir = File(ctx.filesDir, "state")
        val dexcFile = File(ctx.filesDir, "direct-exceptions.conf")
        val dexc = if (dexcFile.isFile) runCatching { dexcFile.readText(Charsets.UTF_8) }.getOrDefault("") else ""
        val resJson = AwgCoreBridge.nativeRuFeedRollbackJson(stateDir.absolutePath, expectedSha256, dexc)
        val parsed = SettingsStore.parseObjectSafe(resJson)
        if (parsed["ok"] == true) {
            ensureRuCidrsLoaded(ctx, force = true)
        }
        return resJson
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

    fun checkFeedDropGuard(sourcesOk: Int, sourcesTotal: Int, previousSourcesOk: Int): Boolean {
        if (sourcesOk <= 0) return false
        if (previousSourcesOk <= 0) return true
        return sourcesOk >= minOf(previousSourcesOk, sourcesTotal)
    }

    fun parseFilterLines(raw: String, target: LinkedHashSet<String>, maxRules: Int = MAX_TOTAL_RULES): Int {
        var validSeen = 0
        for (ln in raw.lineSequence()) {
            val s = ln.trim().lowercase(Locale.ROOT)
            if (s.isEmpty() || s.startsWith("!") || s.startsWith("#") || s.startsWith("[")) continue
            val normalized = when {
                s.startsWith("@@||") && s.endsWith("^") && '$' !in s && '/' !in s && '*' !in s -> {
                    val d = s.substring(4, s.length - 1)
                    if ('.' in d) s else null
                }
                s.startsWith("||") && s.endsWith("^") && '$' !in s && '/' !in s && '*' !in s -> {
                    val d = s.substring(2, s.length - 1)
                    if ('.' in d) s else null
                }
                s.startsWith("0.0.0.0 ") || s.startsWith("0.0.0.0\t") ||
                    s.startsWith("127.0.0.1 ") || s.startsWith("127.0.0.1\t") -> {
                    val p = s.split(Regex("\\s+"))
                    val d = if (p.size >= 2) p[1].trim('.') else ""
                    if ('.' in d && d != "localhost" && d != "localhost.localdomain") "||$d^" else null
                }
                else -> null
            } ?: continue
            validSeen++
            if (target.size < maxRules) {
                target.add(normalized)
            }
        }
        return validSeen
    }

    fun writeAdblockStatus(
        stateDir: File,
        outcome: String,
        sourcesConfigured: Int,
        sourcesUsed: Int,
        sourcesFailed: List<String>,
        rulesCount: Int,
        reason: String,
        nowEpochS: Long = System.currentTimeMillis() / 1000L,
    ) {
        stateDir.mkdirs()
        val f = File(stateDir, ADBLOCK_STATUS_FILE)
        val prev = if (f.isFile) SettingsStore.parseObjectSafe(runCatching { f.readText(Charsets.UTF_8) }.getOrDefault("")) else emptyMap()
        val prevSuccess = (prev["last_success_at"] as? Number)?.toLong() ?: 0L
        val prevSuccessSources = (prev["last_success_sources_used"] as? Number)?.toInt()
            ?: if (prev["outcome"] == "published") (prev["sources_used"] as? Number)?.toInt() ?: 0 else 0
        val lastSuccess = if (outcome == "published") nowEpochS else prevSuccess
        val lastSuccessSources = if (outcome == "published") sourcesUsed else prevSuccessSources
        val failedStr = sourcesFailed.joinToString(" ").replace("\"", "")
        val safeReason = reason.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ")
        val json = "{\"outcome\":\"$outcome\",\"checked_at\":$nowEpochS,\"last_success_at\":$lastSuccess," +
            "\"last_success_sources_used\":$lastSuccessSources," +
            "\"sources_configured\":$sourcesConfigured,\"sources_used\":$sourcesUsed," +
            "\"sources_skipped\":\"$failedStr\",\"rules\":$rulesCount,\"reason\":\"$safeReason\"}\n"
        atomicWriteBytes(f, json.toByteArray(Charsets.UTF_8))
    }

    fun updateAllFeeds(ctx: Context, network: Network?, st: ProtectionState): ProtectionState {
        val defText = readAssetText(ctx, "adblock-default.txt")
        val defRulesCount = defText.lineSequence().count { ln ->
            val s = ln.trim()
            s.isNotEmpty() && !s.startsWith("#") && !s.startsWith("!") && !s.startsWith("[")
        }
        val dynamicCap = (MAX_TOTAL_RULES - defRulesCount).coerceAtLeast(5000)
        val stateDir = File(ctx.filesDir, "state")
        val statusFile = File(stateDir, ADBLOCK_STATUS_FILE)
        val prevStatus = if (statusFile.isFile) {
            SettingsStore.parseObjectSafe(runCatching { statusFile.readText(Charsets.UTF_8) }.getOrDefault(""))
        } else emptyMap()
        val prevSourcesOk = (prevStatus["last_success_sources_used"] as? Number)?.toInt()
            ?: if (prevStatus["outcome"] == "published") (prevStatus["sources_used"] as? Number)?.toInt() ?: 0 else 0

        val out = LinkedHashSet<String>()
        var sourcesOk = 0
        val sourcesFailed = ArrayList<String>()
        for (url in SPEC_FEED_URLS) {
            val raw = fetchHttpsText(url, network, MAX_FEED_BYTES)
            if (raw.isBlank()) {
                sourcesFailed.add(url)
                continue
            }
            val parsed = parseFilterLines(raw, out, dynamicCap)
            if (parsed > 0) sourcesOk++ else sourcesFailed.add(url)
        }
        if (!checkFeedDropGuard(sourcesOk, SPEC_FEED_URLS.size, prevSourcesOk)) {
            writeAdblockStatus(stateDir, "failed", SPEC_FEED_URLS.size, sourcesOk, sourcesFailed, out.size, "sources_dropped")
            throw IllegalStateException("adblock_sources_dropped:$sourcesOk/${SPEC_FEED_URLS.size}")
        }
        if (out.size < 5000) {
            writeAdblockStatus(stateDir, "failed", SPEC_FEED_URLS.size, sourcesOk, sourcesFailed, out.size, "below_min_rules")
            throw IllegalStateException("adblock_below_min_rules:${out.size}")
        }
        val mergedBody = out.joinToString("\n") + "\n"
        val candidate = defText + "\n" + mergedBody
        val f = File(ctx.filesDir, FEEDS_FILE)
        val prevCount = if (f.isFile) runCatching { f.useLines { ls -> ls.count { it.isNotBlank() && !it.startsWith("#") && !it.startsWith("!") }.toLong() } }.getOrDefault(0L) else 0L
        val obj = SettingsStore.parseObjectSafe(AwgCoreBridge.nativeFeedValidate(candidate, if (prevCount > 0L) prevCount else 100L))
        if (obj["ok"] != true) {
            val err = (obj["error"] as? String)?.ifBlank { "validation_failed" } ?: "validation_failed"
            writeAdblockStatus(stateDir, "failed", SPEC_FEED_URLS.size, sourcesOk, sourcesFailed, out.size, err)
            throw IllegalStateException(err)
        }
        atomicWriteBytes(f, mergedBody.toByteArray(Charsets.UTF_8))
        writeAdblockStatus(stateDir, "published", SPEC_FEED_URLS.size, sourcesOk, sourcesFailed, out.size, "")
        runCatching { refreshRuFeed(ctx, network) }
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

    private fun fetchHttpsTextStrict(
        urlStr: String,
        network: Network?,
        maxBytes: Int,
        urlAllowed: (String) -> Boolean,
    ): String = runCatching {
        var current = urlStr.trim()
        for (hop in 0..MAX_REDIRECTS) {
            if (!urlAllowed(current)) return@runCatching ""
            val url = URL(current)
            val conn = ((network?.openConnection(url)) ?: url.openConnection()) as HttpsURLConnection
            conn.connectTimeout = 10_000
            conn.readTimeout = 20_000
            conn.instanceFollowRedirects = false
            try {
                val code = conn.responseCode
                if (code in 301..303 || code == 307 || code == 308) {
                    val loc = conn.getHeaderField("Location")?.trim().orEmpty()
                    if (loc.isEmpty() || hop == MAX_REDIRECTS) return@runCatching ""
                    current = URL(url, loc).toString()
                    continue
                }
                if (code !in 200..299) return@runCatching ""
                return@runCatching conn.inputStream.use { ins ->
                    val out = ByteArrayOutputStream()
                    val buf = ByteArray(16384)
                    while (out.size() < maxBytes) {
                        val n = ins.read(buf, 0, minOf(buf.size, maxBytes - out.size()))
                        if (n <= 0) break
                        out.write(buf, 0, n)
                    }
                    if (out.size() == maxBytes && ins.read() != -1) return@runCatching ""
                    out.toString(Charsets.UTF_8.name())
                }
            } finally {
                conn.disconnect()
            }
        }
        ""
    }.getOrDefault("")

    private fun fetchHttpsText(urlStr: String, network: Network?, maxBytes: Int): String =
        fetchHttpsTextStrict(urlStr, network, maxBytes, ::isPublicHttpsFeedUrl)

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
