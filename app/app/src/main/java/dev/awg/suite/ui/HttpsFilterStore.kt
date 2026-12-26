package dev.awg.suite.ui

import android.content.Context
import dev.awg.suite.gateway.subscription.SubscriptionJson
import java.io.File
import java.util.Locale

data class HttpsFilterState(
    val enabled: Boolean = false,
    val optInPackages: List<String> = emptyList(),
    val caFingerprint: String = "",
)

data class HttpsCaStatus(
    val ok: Boolean = false,
    val exists: Boolean = false,
    val fingerprintSha256: String = "",
    val certPath: String = "",
    val error: String = "",
)

object HttpsFilterStore {
    private const val PREFS_NAME = "awg_https_filter"
    private const val KEY_ENABLED = "https_mitm_enabled"
    private const val KEY_OPT_IN_PKGS = "https_opt_in_packages"
    private const val KEY_CA_FP = "https_ca_fingerprint"
    private val PKG_RE = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$")

    private val BUILTIN_BYPASS_EXACT = setOf(
        "dev.awg.suite",
        "ru.sberbankmobile",
        "ru.raiffeisennews",
        "ru.rostel",
        "ru.gosuslugi",
        "org.thoughtcrime.securesms",
        "com.whatsapp",
        "org.telegram.messenger",
        "com.revolut.revolut",
    )

    private val BUILTIN_BYPASS_TOKENS = listOf(
        "bank",
        "fintech",
        "tinkoff",
        "paypal",
        "vending",
    )

    fun caDir(ctx: Context): File = File(ctx.filesDir, "https-ca")

    fun isValidPackageName(pkg: String): Boolean {
        val t = pkg.trim()
        return t.length in 3..128 && PKG_RE.matches(t)
    }

    fun isBuiltinBypassPackage(pkg: String): Boolean {
        val norm = pkg.trim().trim('.').lowercase(Locale.ROOT)
        if (norm.isEmpty()) return true
        if (norm in BUILTIN_BYPASS_EXACT) return true
        if (norm.startsWith("com.google.")) return true
        return BUILTIN_BYPASS_TOKENS.any { norm.contains(it) }
    }

    fun sanitizeOptInPackages(pkgs: Iterable<String>): List<String> = pkgs
        .asSequence()
        .map { it.trim().lowercase(Locale.ROOT) }
        .filter { isValidPackageName(it) && !isBuiltinBypassPackage(it) }
        .distinct()
        .toList()

    fun load(ctx: Context): HttpsFilterState {
        val p = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val rawPkgs = p.getString(KEY_OPT_IN_PKGS, "").orEmpty().lineSequence().asIterable()
        return HttpsFilterState(
            enabled = p.getBoolean(KEY_ENABLED, false),
            optInPackages = sanitizeOptInPackages(rawPkgs),
            caFingerprint = p.getString(KEY_CA_FP, "").orEmpty(),
        )
    }

    fun save(ctx: Context, state: HttpsFilterState) {
        val cleanPkgs = sanitizeOptInPackages(state.optInPackages)
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putBoolean(KEY_ENABLED, state.enabled)
            .putString(KEY_OPT_IN_PKGS, cleanPkgs.joinToString("\n"))
            .putString(KEY_CA_FP, state.caFingerprint)
            .apply()
    }

    fun parseCaStatusJson(raw: String): HttpsCaStatus {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || !trimmed.startsWith("{")) return HttpsCaStatus(error = "empty_response")
        val obj = runCatching { SubscriptionJson.parseObject(trimmed) }.getOrNull()
            ?: return HttpsCaStatus(error = "invalid_json")
        return HttpsCaStatus(
            ok = obj["ok"] == true,
            exists = obj["exists"] == true,
            fingerprintSha256 = (obj["fingerprint_sha256"] as? String).orEmpty(),
            certPath = (obj["cert_path"] as? String).orEmpty(),
            error = (obj["error"] as? String).orEmpty(),
        )
    }
}
