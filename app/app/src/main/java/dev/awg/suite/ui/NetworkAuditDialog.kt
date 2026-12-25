package dev.awg.suite.ui

import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.Space
import android.widget.TextView
import android.widget.Toast
import dev.awg.suite.R

object NetworkAuditDialog {
    private val main = Handler(Looper.getMainLooper())
    private val mp = ViewGroup.LayoutParams.MATCH_PARENT
    private val wc = ViewGroup.LayoutParams.WRAP_CONTENT
    private fun dp(c: Context, v: Float) = AmoledTheme.dp(c, v)

    fun show(ctx: Context, runAudit: ((String) -> Unit, (() -> Unit) -> Unit) -> AuditReport, onSaveFile: ((String, String) -> Unit)? = null) {
        val prog = ProgressBar(ctx)
        val progTv = TextView(ctx).apply { text = ctx.getString(R.string.audit_running); textSize = 13f; setTextColor(AmoledTheme.TEXT_SECONDARY) }
        val progRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            addView(prog); addView(Space(ctx), LinearLayout.LayoutParams(dp(ctx, 10f), 1)); addView(progTv, LinearLayout.LayoutParams(0, wc, 1f))
        }
        val scoreTitle = TextView(ctx).apply { textSize = 14f; typeface = Typeface.DEFAULT_BOLD; setTextColor(AmoledTheme.TEXT_PRIMARY) }
        val scoreSub = TextView(ctx).apply { textSize = 12.5f; setTextColor(AmoledTheme.TEXT_SECONDARY) }
        val scoreCard = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL; visibility = View.GONE
            setPadding(dp(ctx, 12f), dp(ctx, 10f), dp(ctx, 12f), dp(ctx, 10f))
            background = AmoledTheme.cardDrawable(ctx, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
            addView(scoreTitle); addView(scoreSub, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 3f) })
        }
        val resultsBox = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        var lastReport: AuditReport? = null
        var runSeq = 0
        var running = false
        var cancelCurrent: (() -> Unit)? = null
        lateinit var dlg: AlertDialog
        lateinit var rerunBtn: Button
        lateinit var copyBtn: Button
        var saveBtn: Button? = null

        fun statusColor(st: AuditStatus) = when (st) {
            AuditStatus.PASS -> AmoledTheme.MINT
            AuditStatus.WARN -> AmoledTheme.AMBER
            AuditStatus.FAIL -> AmoledTheme.RED_ERROR
            AuditStatus.INFO -> AmoledTheme.LAVENDER
        }

        fun renderReport(rep: AuditReport) {
            lastReport = rep
            progRow.visibility = View.GONE
            scoreCard.visibility = View.VISIBLE
            val cc = statusColor(rep.claude.status)
            scoreCard.background = AmoledTheme.cardDrawable(ctx, AmoledTheme.BG_BLACK, cc, 10f, 1.2f)
            scoreTitle.setTextColor(cc)
            scoreTitle.text = ctx.getString(R.string.audit_claude_score_fmt, rep.claude.score, rep.claude.status.name)
            scoreSub.text = buildString {
                append(rep.claude.summary)
                rep.claude.tips.forEach { append("\n- ").append(it) }
            }
            resultsBox.removeAllViews()
            rep.sections.forEach { sec ->
                resultsBox.addView(TextView(ctx).apply {
                    text = sec.title; textSize = 13f; typeface = Typeface.DEFAULT_BOLD; setTextColor(AmoledTheme.TEXT_SECONDARY)
                }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 10f); bottomMargin = dp(ctx, 4f) })
                sec.items.forEach { item ->
                    val col = statusColor(item.status)
                    val row = LinearLayout(ctx).apply {
                        orientation = LinearLayout.VERTICAL; setPadding(dp(ctx, 10f), dp(ctx, 8f), dp(ctx, 10f), dp(ctx, 8f))
                        background = AmoledTheme.cardDrawable(ctx, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 8f)
                        addView(TextView(ctx).apply { text = "[${item.status.name}] ${item.label}"; textSize = 13f; typeface = Typeface.DEFAULT_BOLD; setTextColor(col) })
                        addView(TextView(ctx).apply { text = item.detail; textSize = 12f; setTextColor(AmoledTheme.TEXT_PRIMARY); setTextIsSelectable(true) })
                    }
                    resultsBox.addView(row, LinearLayout.LayoutParams(mp, wc).apply { bottomMargin = dp(ctx, 5f) })
                }
            }
        }

        fun execute() {
            if (running) return
            running = true; lastReport = null; cancelCurrent = null; val seq = ++runSeq
            rerunBtn.isEnabled = false; copyBtn.isEnabled = false; saveBtn?.isEnabled = false
            progRow.visibility = View.VISIBLE; prog.visibility = View.VISIBLE; scoreCard.visibility = View.GONE; resultsBox.removeAllViews()
            progTv.setTextColor(AmoledTheme.TEXT_SECONDARY); progTv.text = ctx.getString(R.string.audit_running)
            Thread {
                val rep = runCatching {
                    runAudit(
                        { msg -> main.post { if (seq == runSeq && dlg.isShowing) progTv.text = msg } },
                        { cancelFn -> main.post { if (seq == runSeq && dlg.isShowing) cancelCurrent = cancelFn else cancelFn() } },
                    )
                }.getOrNull()
                main.post {
                    if (seq != runSeq || !dlg.isShowing) return@post
                    running = false; cancelCurrent = null; rerunBtn.isEnabled = true
                    if (rep != null) { renderReport(rep); copyBtn.isEnabled = true; saveBtn?.isEnabled = true }
                    else { progRow.visibility = View.VISIBLE; prog.visibility = View.GONE; progTv.setTextColor(AmoledTheme.RED_ERROR); progTv.text = "Audit failed" }
                }
            }.start()
        }

        fun mkBtn(res: Int, accent: Boolean = false, onClick: () -> Unit) = Button(ctx).apply {
            text = ctx.getString(res); isAllCaps = false; textSize = 13f; minimumHeight = dp(ctx, AmoledTheme.MIN_TOUCH_DP)
            setTextColor(if (accent) Color.BLACK else AmoledTheme.TEXT_PRIMARY)
            background = if (accent) AmoledTheme.cardDrawable(ctx, AmoledTheme.MINT, Color.TRANSPARENT, 10f, 0f)
            else AmoledTheme.cardDrawable(ctx, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
            setOnClickListener { onClick() }
        }

        rerunBtn = mkBtn(R.string.audit_rerun, accent = true) { execute() }
        copyBtn = mkBtn(R.string.audit_copy) {
            val text = lastReport?.plainTextReport() ?: return@mkBtn
            (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager)?.setPrimaryClip(ClipData.newPlainText("awg-audit", text))
            Toast.makeText(ctx, R.string.peers_copied, Toast.LENGTH_SHORT).show()
        }.apply { isEnabled = false }
        if (onSaveFile != null) saveBtn = mkBtn(R.string.audit_save) {
            lastReport?.let { onSaveFile("awg-audit-report.txt", it.plainTextReport()) }
        }.apply { isEnabled = false }

        val body = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            addView(progRow)
            addView(scoreCard, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(resultsBox)
            addView(rerunBtn, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 10f) })
            addView(copyBtn, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            saveBtn?.let { addView(it, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) }) }
            addView(mkBtn(R.string.common_close) { dlg.dismiss() }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
        }

        val wrap = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(ctx, 16f), dp(ctx, 16f), dp(ctx, 16f), dp(ctx, 12f))
            background = AmoledTheme.cardDrawable(ctx, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER)
            addView(TextView(ctx).apply { text = ctx.getString(R.string.audit_title); textSize = 18f; typeface = Typeface.DEFAULT_BOLD; setTextColor(AmoledTheme.TEXT_PRIMARY) })
            addView(Space(ctx), LinearLayout.LayoutParams(1, dp(ctx, 8f)))
            addView(ScrollView(ctx).apply { addView(body, LinearLayout.LayoutParams(mp, wc)) }, LinearLayout.LayoutParams(mp, wc))
        }
        dlg = AlertDialog.Builder(ctx).setView(wrap).create().apply {
            setOnDismissListener { runSeq++; running = false; cancelCurrent?.invoke(); cancelCurrent = null }
            show(); AmoledTheme.disableForceDark(this); window?.setBackgroundDrawable(AmoledTheme.cardDrawable(ctx, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER))
        }
        execute()
    }
}
