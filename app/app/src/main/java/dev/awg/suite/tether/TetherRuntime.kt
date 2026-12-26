package dev.awg.suite.tether

import android.content.Context
import android.provider.Settings
import dev.awg.suite.AwgCoreBridge
import dev.awg.suite.ui.ProtectionStore
import dev.awg.suite.ui.SettingsStore
import java.io.File
import java.util.Locale
import java.util.concurrent.TimeUnit

object TetherRuntime {
    private const val PREFS_NAME = "awg_tether_ui"
    private const val KEY_MODE = "tether_mode"
    private const val KEY_STATUS_LABEL = "tether_status_label"
    private const val DEFAULT_FWMARK = 0x51820
    private const val DEFAULT_TABLE_ID = 51820
    private const val DEFAULT_MSS_CLAMP = 1240
    private val VALID_MODES = setOf("off", "dns", "full")

    @Volatile private var cachedStatusLabel: String = "off"
    @Volatile private var fullRulesApplied: Boolean = false
    @Volatile private var lastFullIfaces: List<String> = emptyList()

    fun currentStatusLabel(ctx: Context? = null): String {
        if (ctx != null) {
            val p = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val saved = p.getString(KEY_STATUS_LABEL, null)?.takeIf { it.isNotBlank() }
            if (saved != null) {
                cachedStatusLabel = saved
                return saved
            }
            val mode = loadMode(ctx)
            if (mode == "dns") {
                val inferred = if (isOffloadDisabledSetting(ctx) == 1) "degraded" else "offload-risk"
                cachedStatusLabel = inferred
                return inferred
            }
        }
        return cachedStatusLabel
    }

    fun normalizeMode(raw: String): String? {
        val m = raw.trim().lowercase(Locale.ROOT)
        return if (m in VALID_MODES) m else null
    }

    fun loadMode(ctx: Context): String {
        val p = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val saved = p.getString(KEY_MODE, null)?.let(::normalizeMode)
        if (saved != null) return saved
        val pFile = File(ctx.filesDir, "policy.conf")
        if (pFile.isFile && pFile.length() <= 1048576L) {
            runCatching {
                for (ln in pFile.readText(Charsets.UTF_8).lineSequence()) {
                    val s = ln.trim()
                    if (s.startsWith("tether_mode", ignoreCase = true) && '=' in s) {
                        val v = s.substringAfter('=').trim().trim('"', '\'')
                        normalizeMode(v)?.let { return it }
                    }
                }
            }
        }
        return "off"
    }

    fun saveMode(ctx: Context, rawMode: String): String? {
        val norm = normalizeMode(rawMode) ?: return null
        val initialLabel = when (norm) {
            "off" -> "off"
            "dns" -> if (isOffloadDisabledSetting(ctx) == 1) "degraded" else "offload-risk"
            else -> "na"
        }
        cachedStatusLabel = initialLabel
        if (norm != "full") {
            fullRulesApplied = false
            lastFullIfaces = emptyList()
        }
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putString(KEY_MODE, norm)
            .putString(KEY_STATUS_LABEL, initialLabel)
            .apply()
        return norm
    }

    fun defaultDumpsysHint(offloadDisabledSetting: Int): String =
        if (offloadDisabledSetting == 1) "enableBpfOffload: false\n" else "enableBpfOffload: true\n"

    fun isOffloadDisabledSetting(ctx: Context): Int = runCatching {
        Settings.Global.getInt(ctx.contentResolver, "tether_offload_disabled", 0)
    }.getOrDefault(0)

    private fun findSuBinary(): String? {
        val candidates = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su")
        return candidates.firstOrNull { File(it).canExecute() }
    }

    private fun runBoundedProcess(argv: List<String>, timeoutSec: Long, maxBytes: Int): Pair<Boolean, String> = runCatching {
        val proc = ProcessBuilder(argv).redirectErrorStream(true).start()
        val buf = java.io.ByteArrayOutputStream()
        val reader = Thread {
            runCatching {
                proc.inputStream.use { ins ->
                    val chunk = ByteArray(8192)
                    while (true) {
                        val n = ins.read(chunk)
                        if (n <= 0) break
                        val room = maxBytes - buf.size()
                        if (room > 0) {
                            buf.write(chunk, 0, minOf(n, room))
                        }
                    }
                }
            }
        }
        reader.start()
        val finished = proc.waitFor(timeoutSec, TimeUnit.SECONDS)
        if (!finished) {
            proc.destroyForcibly()
            reader.join(500L)
            return@runCatching false to ""
        }
        reader.join(1000L)
        (proc.exitValue() == 0) to buf.toString(Charsets.UTF_8.name())
    }.getOrDefault(false to "")

    fun probeRootAvailable(): Boolean {
        val suBin = findSuBinary() ?: return false
        val (ok, out) = runBoundedProcess(listOf(suBin, "-c", "id"), timeoutSec = 2L, maxBytes = 4096)
        return ok && "uid=0" in out
    }

    private fun runRootCmd(cmd: String, maxBytes: Int = 256 * 1024): Pair<Boolean, String> {
        val suBin = findSuBinary() ?: return false to ""
        return runBoundedProcess(listOf(suBin, "-c", cmd), timeoutSec = 3L, maxBytes = maxBytes)
    }

    fun readBoundedFilesDirSnapshot(ctx: Context, relName: String, maxBytes: Int = 512 * 1024): String {
        if (relName.isBlank() || '/' in relName || '\\' in relName || relName.contains("..")) return ""
        val f = File(ctx.filesDir, relName)
        if (!f.exists() || !f.isFile || f.length() > maxBytes.toLong()) return ""
        val canonParent = runCatching { ctx.filesDir.canonicalPath }.getOrNull() ?: return ""
        val canonFile = runCatching { f.canonicalPath }.getOrNull() ?: return ""
        if (!canonFile.startsWith(canonParent + File.separator)) return ""
        return runCatching { f.readText(Charsets.UTF_8) }.getOrDefault("")
    }

    fun evaluate(
        ctx: Context,
        tunnelActive: Boolean,
        dumpsysOverride: String = "",
        ipJsonOverride: String = "",
        applyFullRoot: Boolean = false,
        killSwitchOverride: Boolean? = null,
    ): String {
        val mode = loadMode(ctx)
        val prot = ProtectionStore.load(ctx)
        val lockdown = ProtectionStore.systemKillSwitchEnabled(ctx)
        val killSwitch = killSwitchOverride ?: prot.killSwitch
        val rootAvail = if (mode == "full") probeRootAvailable() else false
        var dumpsys = dumpsysOverride
        var ipJson = ipJsonOverride
        var fullInstalled = false

        if (mode == "full" && rootAvail) {
            if (dumpsys.isBlank()) dumpsys = runRootCmd("dumpsys tethering", maxBytes = 512 * 1024).second
            if (ipJson.isBlank()) ipJson = runRootCmd("ip -j addr", maxBytes = 256 * 1024).second
            val ipRule = runRootCmd("ip -4 rule show").second
            val mangle = runRootCmd("iptables -w -t mangle -S").second
            val nat = runRootCmd("iptables -w -t nat -S").second
            val filterTbl = runRootCmd("iptables -w -t filter -S").second
            val leftObj = SettingsStore.parseObjectSafe(
                AwgCoreBridge.nativeTetherDetectLeftoversJson(
                    ipRule, mangle, nat, filterTbl, DEFAULT_FWMARK, DEFAULT_TABLE_ID,
                ),
            )
            val leftoverCount = (leftObj["count"] as? Number)?.toInt() ?: 0
            fullInstalled = fullRulesApplied && leftoverCount > 0
            if (applyFullRoot && !fullInstalled) {
                val evalPre = SettingsStore.parseObjectSafe(
                    AwgCoreBridge.nativeTetherEvaluateJson(mode, dumpsys, ipJson, tunnelActive, lockdown, killSwitch, true, false),
                )
                val ifaces = (evalPre["active_ifaces"] as? List<*>)?.mapNotNull { it as? String }.orEmpty()
                if (ifaces.isNotEmpty()) {
                    if (leftoverCount > 0) {
                        val cleanupIfaces = (lastFullIfaces + ifaces).distinct()
                        val rmObj = SettingsStore.parseObjectSafe(
                            AwgCoreBridge.nativeTetherRootPlanJson(
                                "remove", cleanupIfaces.joinToString(","), "tun0", DEFAULT_FWMARK, DEFAULT_TABLE_ID, DEFAULT_MSS_CLAMP,
                            ),
                        )
                        (rmObj["commands"] as? List<*>)?.mapNotNull { it as? String }?.forEach { runRootCmd(it) }
                    }
                    val planObj = SettingsStore.parseObjectSafe(
                        AwgCoreBridge.nativeTetherRootPlanJson(
                            "install", ifaces.joinToString(","), "tun0", DEFAULT_FWMARK, DEFAULT_TABLE_ID, DEFAULT_MSS_CLAMP,
                        ),
                    )
                    if (planObj["ok"] == true) {
                        val cmds = (planObj["commands"] as? List<*>)?.mapNotNull { it as? String }.orEmpty()
                        val allOk = cmds.isNotEmpty() && cmds.all { runRootCmd(it).first }
                        if (allOk) {
                            fullInstalled = true
                            fullRulesApplied = true
                            lastFullIfaces = ifaces
                        } else {
                            val rmObj = SettingsStore.parseObjectSafe(
                                AwgCoreBridge.nativeTetherRootPlanJson(
                                    "remove", ifaces.joinToString(","), "tun0", DEFAULT_FWMARK, DEFAULT_TABLE_ID, DEFAULT_MSS_CLAMP,
                                ),
                            )
                            (rmObj["commands"] as? List<*>)?.mapNotNull { it as? String }?.forEach { runRootCmd(it) }
                            fullInstalled = false
                            fullRulesApplied = false
                        }
                    }
                }
            }
        } else if (dumpsys.isBlank() && mode != "off") {
            dumpsys = defaultDumpsysHint(isOffloadDisabledSetting(ctx))
        }

        val json = AwgCoreBridge.nativeTetherEvaluateJson(
            mode, dumpsys, ipJson, tunnelActive, lockdown, killSwitch, rootAvail, fullInstalled,
        )
        val parsed = SettingsStore.parseObjectSafe(json)
        val label = (parsed["status"] as? String)?.ifBlank { "off" } ?: "off"
        cachedStatusLabel = label
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putString(KEY_STATUS_LABEL, label).apply()
        return json
    }
}
