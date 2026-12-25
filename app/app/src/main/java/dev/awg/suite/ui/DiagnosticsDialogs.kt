package dev.awg.suite.ui

import android.app.AlertDialog
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Space
import android.widget.TextView
import dev.awg.suite.R

object DiagnosticsDialogs {
    private val main = Handler(Looper.getMainLooper())
    private val mp = ViewGroup.LayoutParams.MATCH_PARENT; private val wc = ViewGroup.LayoutParams.WRAP_CONTENT
    private fun dp(c: Context, v: Float) = AmoledTheme.dp(c, v)

    fun showProtocolDialog(ctx: Context, statusJson: String) {
        val m = SettingsStore.parseObjectSafe(statusJson)
        val details = "${ctx.getString(R.string.settings_protocol_title)}: ${ctx.getString(R.string.settings_protocol_value)}\n" +
            "watchdog_active=${m["active"] ?: false} path=${m["vpn_path_state"] ?: "down"}\n" +
            "tx_bytes=${m["tx_bytes"] ?: 0} rx_bytes=${m["rx_bytes"] ?: 0}\n" +
            "last_handshake_s=${m["last_handshake_epoch_s"] ?: 0} carrier_ru=${m["carrier_ru_allowlist"] ?: false}"
        amoledDialog(ctx, ctx.getString(R.string.settings_protocol_title), LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL; addView(monoCard(ctx, details)) })
    }
    fun showDiagnosticsDialog(ctx: Context, onExplain: (String) -> String, fetchStatusJson: () -> Triple<String, String, String>, onOpenAudit: (() -> Unit)? = null) {
        val lp8 = LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 8f) }
        val targetIn = EditText(ctx).apply {
            hint = ctx.getString(R.string.diag_target_hint); setHintTextColor(AmoledTheme.TEXT_SECONDARY)
            setTextColor(AmoledTheme.TEXT_PRIMARY); textSize = 13.5f; isSingleLine = true; inputType = InputType.TYPE_CLASS_TEXT
            background = AmoledTheme.cardDrawable(ctx, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f); setPadding(dp(ctx, 10f), dp(ctx, 10f), dp(ctx, 10f), dp(ctx, 10f))
        }
        val explainTv = monoCard(ctx, "").apply { visibility = View.GONE }
        val resTv = monoCard(ctx, ""); val netTv = monoCard(ctx, ""); val fltTv = monoCard(ctx, "")
        fun reloadStatuses(explainJson: String? = null) = Thread {
            val (r, n, f) = runCatching { fetchStatusJson() }.getOrDefault(Triple("{}", "{}", "{}"))
            val lines = SettingsStore.formatDiagnosticsReport(explainJson.orEmpty(), r, n, f).lines()
            fun sec(pfx: String, takeN: Int) = lines.dropWhile { !it.startsWith(pfx) }.drop(1).take(takeN).joinToString("\n")
            val ex = lines.dropWhile { !it.startsWith("[Policy Explain") }.drop(1).takeWhile { !it.startsWith("[") }.joinToString("\n")
            main.post {
                resTv.text = sec("[Resolver", 1); netTv.text = sec("[Netstack", 2); fltTv.text = sec("[DNS Filter", 1)
                if (explainJson != null) { explainTv.text = ex; explainTv.visibility = View.VISIBLE }
            }
        }.start()
        val explainBtn = Button(ctx).apply {
            text = ctx.getString(R.string.diag_explain_btn); isAllCaps = false; textSize = 13f; setTextColor(Color.BLACK)
            minimumHeight = dp(ctx, AmoledTheme.MIN_TOUCH_DP); minHeight = dp(ctx, AmoledTheme.MIN_TOUCH_DP)
            background = AmoledTheme.cardDrawable(ctx, AmoledTheme.MINT, Color.TRANSPARENT, 10f, 0f)
            setOnClickListener {
                val query = targetIn.text.toString().trim()
                Thread { reloadStatuses(runCatching { onExplain(query) }.getOrDefault("{}")) }.start()
            }
        }
        val body = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            if (onOpenAudit != null) addView(Button(ctx).apply {
                text = ctx.getString(R.string.audit_title); isAllCaps = false; textSize = 13f; setTextColor(Color.BLACK)
                minimumHeight = dp(ctx, AmoledTheme.MIN_TOUCH_DP); minHeight = dp(ctx, AmoledTheme.MIN_TOUCH_DP)
                background = AmoledTheme.cardDrawable(ctx, AmoledTheme.MINT, Color.TRANSPARENT, 10f, 0f)
                setOnClickListener { onOpenAudit() }
            }, LinearLayout.LayoutParams(mp, wc).apply { bottomMargin = dp(ctx, 10f) })
            addView(targetIn); addView(explainBtn, lp8); addView(explainTv, lp8)
            listOf(R.string.diag_resolver_label to resTv, R.string.diag_netstack_label to netTv, R.string.diag_filter_label to fltTv)
                .forEach { (resId, tv) -> addView(sectionLabel(ctx, resId)); addView(tv) }
        }
        amoledDialog(ctx, ctx.getString(R.string.settings_diagnostics_title), body); reloadStatuses()
    }
    fun showAboutDialog(ctx: Context) = amoledDialog(ctx, ctx.getString(R.string.settings_about_title), LinearLayout(ctx).apply {
        orientation = LinearLayout.VERTICAL
        addView(TextView(ctx).apply { text = ctx.getString(R.string.settings_about_summary); textSize = 14.5f; setTextColor(AmoledTheme.TEXT_PRIMARY); typeface = Typeface.DEFAULT_BOLD })
        addView(TextView(ctx).apply { text = ctx.getString(R.string.settings_about_zero_telemetry); textSize = 13f; setTextColor(AmoledTheme.MINT) }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 8f) })
    })
    private fun sectionLabel(c: Context, resId: Int) = TextView(c).apply {
        text = c.getString(resId); textSize = 12.5f; typeface = Typeface.DEFAULT_BOLD; setTextColor(AmoledTheme.TEXT_SECONDARY)
        layoutParams = LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(c, 8f); bottomMargin = dp(c, 3f) }
    }
    private fun monoCard(c: Context, value: String) = TextView(c).apply {
        text = value; textSize = 12f; setTextColor(AmoledTheme.TEXT_PRIMARY); setTextIsSelectable(true)
        background = AmoledTheme.cardDrawable(c, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f); setPadding(dp(c, 10f), dp(c, 8f), dp(c, 10f), dp(c, 8f))
    }
    private fun amoledDialog(c: Context, title: String, content: View) {
        lateinit var dlg: AlertDialog
        val closeBtn = Button(c).apply {
            text = c.getString(R.string.common_close); isAllCaps = false; textSize = 13f; setTextColor(AmoledTheme.TEXT_PRIMARY)
            minimumHeight = dp(c, AmoledTheme.MIN_TOUCH_DP); minHeight = dp(c, AmoledTheme.MIN_TOUCH_DP)
            background = AmoledTheme.cardDrawable(c, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f); setOnClickListener { dlg.dismiss() }
        }
        val wrap = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(c, 16f), dp(c, 16f), dp(c, 16f), dp(c, 12f))
            background = AmoledTheme.cardDrawable(c, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER)
            addView(TextView(c).apply { text = title; textSize = 18f; setTextColor(AmoledTheme.TEXT_PRIMARY); typeface = Typeface.DEFAULT_BOLD })
            addView(Space(c), LinearLayout.LayoutParams(1, dp(c, 8f)))
            addView(ScrollView(c).apply { addView(content, LinearLayout.LayoutParams(mp, wc)) }, LinearLayout.LayoutParams(mp, wc))
            addView(closeBtn, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(c, 10f) })
        }
        dlg = AlertDialog.Builder(c).setView(wrap).create().apply { show(); AmoledTheme.disableForceDark(this); window?.setBackgroundDrawable(AmoledTheme.cardDrawable(c, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER)) }
    }
}
