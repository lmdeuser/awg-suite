package dev.awg.suite.ui

import android.app.AlertDialog
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.text.Editable
import android.text.TextUtils
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Space
import android.widget.TextView
import android.widget.Toast
import dev.awg.suite.R

object DnsLogDialog {
    private val mp = ViewGroup.LayoutParams.MATCH_PARENT
    private val wc = ViewGroup.LayoutParams.WRAP_CONTENT
    private fun dp(c: Context, v: Float) = AmoledTheme.dp(c, v)

    fun show(
        ctx: Context,
        fetchEntries: () -> List<DnsLogEntry>,
        onClearLog: () -> Unit,
        onApplyOneTapRule: (domain: String, allow: Boolean) -> Unit,
    ) {
        var entries = fetchEntries()
        var activeFilter = DnsLogFilter.ALL
        var query = ""

        val listBox = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val pillViews = LinkedHashMap<DnsLogFilter, Button>()

        fun stylePill(btn: Button, selected: Boolean) {
            btn.setTextColor(if (selected) Color.BLACK else AmoledTheme.TEXT_SECONDARY)
            btn.typeface = if (selected) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
            btn.background = if (selected) AmoledTheme.cardDrawable(ctx, AmoledTheme.MINT, Color.TRANSPARENT, 10f, 0f)
            else AmoledTheme.cardDrawable(ctx, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
        }

        fun renderList() {
            listBox.removeAllViews()
            pillViews.forEach { (f, b) -> stylePill(b, f == activeFilter) }
            val shown = ProtectionStore.filterEntries(entries, query, activeFilter)
            if (shown.isEmpty()) {
                listBox.addView(TextView(ctx).apply {
                    text = ctx.getString(R.string.dns_log_empty)
                    textSize = 13f; setTextColor(AmoledTheme.TEXT_SECONDARY)
                    gravity = Gravity.CENTER; setPadding(dp(ctx, 8f), dp(ctx, 20f), dp(ctx, 8f), dp(ctx, 20f))
                }, LinearLayout.LayoutParams(mp, wc))
                return
            }
            shown.take(120).forEach { entry ->
                listBox.addView(entryRow(ctx, entry) { allow ->
                    onApplyOneTapRule(entry.qname, allow)
                    val norm = ProtectionStore.normalizeDomain(entry.qname).ifEmpty { entry.qname }
                    Toast.makeText(ctx, ctx.getString(R.string.dns_log_rule_added, norm), Toast.LENGTH_SHORT).show()
                    entries = fetchEntries()
                    renderList()
                }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            }
        }

        val header = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            addView(TextView(ctx).apply {
                text = ctx.getString(R.string.protection_dns_log_title)
                textSize = 18f; setTextColor(AmoledTheme.TEXT_PRIMARY); typeface = Typeface.DEFAULT_BOLD
            }, LinearLayout.LayoutParams(0, wc, 1f))
            addView(TextView(ctx).apply {
                text = ctx.getString(R.string.dns_log_ram_only)
                textSize = 11f; setTextColor(AmoledTheme.MINT); typeface = Typeface.DEFAULT_BOLD
                setPadding(dp(ctx, 8f), dp(ctx, 3f), dp(ctx, 8f), dp(ctx, 3f))
                background = AmoledTheme.cardDrawable(ctx, AmoledTheme.MINT_DARK_FILL, AmoledTheme.MINT, 8f, 1f)
            })
        }

        val searchInput = EditText(ctx).apply {
            hint = ctx.getString(R.string.dns_log_search_hint); setHintTextColor(AmoledTheme.TEXT_SECONDARY)
            setTextColor(AmoledTheme.TEXT_PRIMARY); textSize = 14f; isSingleLine = true
            background = AmoledTheme.cardDrawable(ctx, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
            setPadding(dp(ctx, 10f), dp(ctx, 8f), dp(ctx, 10f), dp(ctx, 8f))
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, st: Int, c: Int, a: Int) = Unit
                override fun onTextChanged(s: CharSequence?, st: Int, b: Int, c: Int) = Unit
                override fun afterTextChanged(s: Editable?) { query = s?.toString()?.trim().orEmpty(); renderList() }
            })
        }
        val pillsRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            listOf(DnsLogFilter.ALL to R.string.dns_log_filter_all, DnsLogFilter.BLOCKED to R.string.dns_log_filter_blocked,
                DnsLogFilter.ALLOWED to R.string.dns_log_filter_allowed).forEachIndexed { idx, (filter, labelRes) ->
                if (idx > 0) addView(Space(ctx), LinearLayout.LayoutParams(dp(ctx, 6f), 1))
                actionBtn(ctx, labelRes, false) { activeFilter = filter; renderList() }.also { b ->
                    b.isSingleLine = true; b.maxLines = 1; b.ellipsize = TextUtils.TruncateAt.END
                    b.textSize = 11f; b.setPadding(dp(ctx, 4f), 0, dp(ctx, 4f), 0)
                    pillViews[filter] = b; addView(b, LinearLayout.LayoutParams(0, wc, 1f))
                }
            }
        }
        lateinit var dlg: AlertDialog
        val footer = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(actionBtn(ctx, R.string.dns_log_clear, false) { onClearLog(); entries = fetchEntries(); renderList() }, LinearLayout.LayoutParams(0, wc, 1f))
            addView(Space(ctx), LinearLayout.LayoutParams(dp(ctx, 8f), 1))
            addView(actionBtn(ctx, R.string.common_close, true) { dlg.dismiss() }, LinearLayout.LayoutParams(0, wc, 1f))
        }
        renderList()
        val body = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(ctx, 16f), dp(ctx, 16f), dp(ctx, 16f), dp(ctx, 14f))
            background = AmoledTheme.cardDrawable(ctx, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER)
            addView(header); addView(searchInput, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 10f) })
            addView(pillsRow, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 8f) })
            addView(ScrollView(ctx).apply { addView(listBox, LinearLayout.LayoutParams(mp, wc)) }, LinearLayout.LayoutParams(mp, dp(ctx, 280f)).apply { topMargin = dp(ctx, 8f) })
            addView(footer, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 10f) })
        }
        dlg = AlertDialog.Builder(ctx).setView(body).create().apply {
            show(); AmoledTheme.disableForceDark(this); window?.setBackgroundDrawable(AmoledTheme.cardDrawable(ctx, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER))
        }
    }

    private fun entryRow(ctx: Context, entry: DnsLogEntry, onTap: (allow: Boolean) -> Unit): View {
        val isBlocked = entry.action == DnsAction.BLOCK
        val statusColor = when (entry.action) {
            DnsAction.BLOCK -> AmoledTheme.RED_ERROR; DnsAction.REWRITE -> AmoledTheme.LAVENDER; DnsAction.ALLOW -> AmoledTheme.MINT
        }
        val qtypeStr = ProtectionStore.qtypeLabel(entry.qtype)
        val detail = if (entry.ruleText.isNotEmpty()) "$qtypeStr - ${entry.ruleText}" else "$qtypeStr - ${entry.source}"
        val tapLabel = if (isBlocked) R.string.dns_log_allow_tap else R.string.dns_log_block_tap
        val tapBg = if (isBlocked) AmoledTheme.MINT_DARK_FILL else AmoledTheme.BG_BLACK
        val tapTint = if (isBlocked) AmoledTheme.MINT else AmoledTheme.RED_ERROR

        return LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            background = AmoledTheme.cardDrawable(ctx, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
            setPadding(dp(ctx, 10f), dp(ctx, 8f), dp(ctx, 10f), dp(ctx, 8f))
            addView(LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                addView(TextView(ctx).apply {
                    text = entry.qname; textSize = 13.5f; setTextColor(AmoledTheme.TEXT_PRIMARY)
                    typeface = Typeface.DEFAULT_BOLD; maxLines = 1; ellipsize = TextUtils.TruncateAt.END
                })
                addView(TextView(ctx).apply {
                    text = detail; textSize = 11.5f; setTextColor(statusColor); maxLines = 1; ellipsize = TextUtils.TruncateAt.END
                })
            }, LinearLayout.LayoutParams(0, wc, 1f))
            addView(Space(ctx), LinearLayout.LayoutParams(dp(ctx, 8f), 1))
            addView(Button(ctx).apply {
                text = ctx.getString(tapLabel); isAllCaps = false; textSize = 12f
                setTextColor(tapTint); minimumHeight = dp(ctx, 48f); minHeight = dp(ctx, 48f)
                setPadding(dp(ctx, 10f), 0, dp(ctx, 10f), 0)
                background = AmoledTheme.cardDrawable(ctx, tapBg, tapTint, 9f, 1f)
                setOnClickListener { onTap(isBlocked) }
            })
        }
    }

    private fun actionBtn(ctx: Context, labelRes: Int, accent: Boolean, onClick: () -> Unit) = Button(ctx).apply {
        text = ctx.getString(labelRes); isAllCaps = false; textSize = 12.5f
        setTextColor(if (accent) Color.BLACK else AmoledTheme.TEXT_PRIMARY)
        minimumHeight = dp(ctx, 48f); minHeight = dp(ctx, 48f)
        background = if (accent) AmoledTheme.cardDrawable(ctx, AmoledTheme.MINT, Color.TRANSPARENT, 10f, 0f)
        else AmoledTheme.cardDrawable(ctx, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
        setOnClickListener { onClick() }
    }
}
