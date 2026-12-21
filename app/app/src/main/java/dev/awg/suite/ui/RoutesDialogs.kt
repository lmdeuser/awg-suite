package dev.awg.suite.ui

import android.app.AlertDialog
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.Space
import android.widget.Switch
import android.widget.TextView
import dev.awg.suite.R

object RoutesDialogs {
    private val mp = ViewGroup.LayoutParams.MATCH_PARENT
    private val wc = ViewGroup.LayoutParams.WRAP_CONTENT
    private fun dp(c: Context, v: Float) = AmoledTheme.dp(c, v)

    private fun amoledDialog(c: Context, titleRes: Int, body: View): AlertDialog {
        val wrap = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(c, 18f), dp(c, 16f), dp(c, 18f), dp(c, 14f))
            background = AmoledTheme.cardDrawable(c, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER)
            addView(TextView(c).apply { text = c.getString(titleRes); textSize = 18f; setTextColor(AmoledTheme.TEXT_PRIMARY); typeface = Typeface.DEFAULT_BOLD })
            addView(Space(c), LinearLayout.LayoutParams(1, dp(c, 10f)))
            addView(body, LinearLayout.LayoutParams(mp, wc))
        }
        return AlertDialog.Builder(c).setView(wrap).create().apply { show(); window?.setBackgroundDrawable(AmoledTheme.cardDrawable(c, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER)) }
    }
    private fun btn(c: Context, labelRes: Int, accent: Boolean = false, onClick: () -> Unit) = Button(c).apply {
        text = c.getString(labelRes); isAllCaps = false; textSize = 13f; setTextColor(if (accent) Color.BLACK else AmoledTheme.TEXT_PRIMARY)
        minimumHeight = dp(c, 48f); minHeight = dp(c, 48f)
        background = if (accent) AmoledTheme.cardDrawable(c, AmoledTheme.MINT, Color.TRANSPARENT, 10f, 0f) else AmoledTheme.cardDrawable(c, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
        setOnClickListener { onClick() }
    }
    private fun btnRow(c: Context, saveRes: Int, onCancel: () -> Unit, onSave: () -> Unit) = LinearLayout(c).apply {
        orientation = LinearLayout.HORIZONTAL; addView(btn(c, R.string.common_cancel, false, onCancel), LinearLayout.LayoutParams(0, wc, 1f))
        addView(Space(c), LinearLayout.LayoutParams(dp(c, 8f), 1)); addView(btn(c, saveRes, true, onSave), LinearLayout.LayoutParams(0, wc, 1f))
    }
    private fun radio(c: Context, labelRes: Int, checked: Boolean) = RadioButton(c).apply {
        id = View.generateViewId(); text = c.getString(labelRes); setTextColor(AmoledTheme.TEXT_PRIMARY)
        textSize = 14f; buttonTintList = ColorStateList.valueOf(AmoledTheme.MINT); isChecked = checked
    }
    private fun dirRadioGroup(c: Context, initial: RuleDirection, onChanged: (RuleDirection) -> Unit): RadioGroup {
        val rbDir = radio(c, R.string.routes_domains_mode_direct, initial == RuleDirection.DIRECT)
        val rbVpn = radio(c, R.string.routes_domains_mode_vpn, initial == RuleDirection.VPN)
        return RadioGroup(c).apply { addView(rbDir); addView(rbVpn); setOnCheckedChangeListener { _, id -> onChanged(if (id == rbVpn.id) RuleDirection.VPN else RuleDirection.DIRECT) } }
    }

    private fun multiEdit(c: Context, hintRes: Int, initial: List<String>) = EditText(c).apply {
        hint = c.getString(hintRes); setHintTextColor(AmoledTheme.TEXT_SECONDARY); setTextColor(AmoledTheme.TEXT_PRIMARY)
        setText(initial.joinToString("\n")); textSize = 13.5f; gravity = Gravity.TOP or Gravity.START
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        minLines = 5; maxLines = 8; background = AmoledTheme.cardDrawable(c, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
        setPadding(dp(c, 10f), dp(c, 10f), dp(c, 10f), dp(c, 10f))
    }

    fun showAppsDialog(ctx: Context, state: RoutesState, onApply: (AppRouteMode, Set<String>) -> Unit) {
        val apps = RoutesStore.resolveInstalledApps(ctx); val chosen = state.selectedApps.toMutableSet()
        var mode = state.appMode; var query = ""
        val rbAll = radio(ctx, R.string.routes_apps_mode_vpn, mode == AppRouteMode.ALL_VPN)
        val rbByp = radio(ctx, R.string.routes_apps_mode_direct, mode == AppRouteMode.BYPASS_SELECTED)
        val rbOnly = radio(ctx, R.string.routes_apps_mode_only, mode == AppRouteMode.ONLY_SELECTED)
        val grp = RadioGroup(ctx).apply {
            addView(rbAll); addView(rbByp); addView(rbOnly)
            setOnCheckedChangeListener { _, id -> mode = when (id) { rbByp.id -> AppRouteMode.BYPASS_SELECTED; rbOnly.id -> AppRouteMode.ONLY_SELECTED; else -> AppRouteMode.ALL_VPN } }
        }
        val searchIn = EditText(ctx).apply {
            hint = ctx.getString(R.string.routes_apps_search_hint); setHintTextColor(AmoledTheme.TEXT_SECONDARY)
            setTextColor(AmoledTheme.TEXT_PRIMARY); textSize = 14f; isSingleLine = true
            background = AmoledTheme.cardDrawable(ctx, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
            setPadding(dp(ctx, 10f), dp(ctx, 8f), dp(ctx, 10f), dp(ctx, 8f))
        }
        val listBox = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        fun filtered() = apps.filter { query.isEmpty() || it.label.contains(query, true) || it.packageName.contains(query, true) }
        fun renderList() {
            listBox.removeAllViews()
            filtered().forEach { app ->
                listBox.addView(CheckBox(ctx).apply {
                    text = "${app.label} (UID ${app.uid})"; setTextColor(AmoledTheme.TEXT_PRIMARY); textSize = 13.5f
                    buttonTintList = ColorStateList.valueOf(AmoledTheme.MINT); isChecked = app.packageName in chosen; minimumHeight = dp(ctx, 44f)
                    setOnCheckedChangeListener { _, ck -> if (ck) chosen.add(app.packageName) else chosen.remove(app.packageName) }
                }, LinearLayout.LayoutParams(mp, wc))
            }
        }
        searchIn.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, st: Int, c: Int, a: Int) = Unit
            override fun onTextChanged(s: CharSequence?, st: Int, b: Int, c: Int) = Unit
            override fun afterTextChanged(s: Editable?) { query = s?.toString()?.trim().orEmpty(); renderList() }
        })
        renderList(); lateinit var dlg: AlertDialog
        val body = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL; addView(grp)
            addView(searchIn, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                addView(btn(ctx, R.string.routes_apps_select_all) { filtered().forEach { chosen.add(it.packageName) }; renderList() }, LinearLayout.LayoutParams(0, wc, 1f))
                addView(Space(ctx), LinearLayout.LayoutParams(dp(ctx, 8f), 1))
                addView(btn(ctx, R.string.routes_apps_clear) { chosen.clear(); renderList() }, LinearLayout.LayoutParams(0, wc, 1f))
            }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(ScrollView(ctx).apply { addView(listBox, LinearLayout.LayoutParams(mp, wc)) }, LinearLayout.LayoutParams(mp, dp(ctx, 220f)).apply { topMargin = dp(ctx, 6f) })
            addView(btnRow(ctx, R.string.routes_apps_save, { dlg.dismiss() }, { dlg.dismiss(); onApply(mode, chosen.toSet()) }), LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 10f) })
        }
        dlg = amoledDialog(ctx, R.string.routes_apps_title, body)
    }

    private fun switchTint(checkedColor: Int, uncheckedColor: Int) = ColorStateList(
        arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf()),
        intArrayOf(checkedColor, uncheckedColor),
    )

    fun showDomainsDialog(ctx: Context, state: RoutesState, onApply: (RuleDirection, List<String>, Boolean) -> Unit) {
        var dir = state.domainRuleMode
        val ruSw = Switch(ctx).apply {
            isChecked = state.ruBypass
            thumbTintList = switchTint(AmoledTheme.MINT, AmoledTheme.TEXT_SECONDARY)
            trackTintList = switchTint(AmoledTheme.MINT_DARK_FILL, AmoledTheme.CARD_BORDER)
        }
        val ruRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            addView(LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                addView(TextView(ctx).apply { text = ctx.getString(R.string.routes_domains_ru_bypass); textSize = 14f; setTextColor(AmoledTheme.TEXT_PRIMARY); typeface = Typeface.DEFAULT_BOLD })
                addView(TextView(ctx).apply { text = ctx.getString(R.string.routes_domains_ru_bypass_desc); textSize = 12f; setTextColor(AmoledTheme.TEXT_SECONDARY) })
            }, LinearLayout.LayoutParams(0, wc, 1f)); addView(ruSw)
        }
        val ed = multiEdit(ctx, R.string.routes_domains_hint, state.domainRules); lateinit var dlg: AlertDialog
        val body = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL; addView(dirRadioGroup(ctx, dir) { dir = it })
            addView(ruRow, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(ed, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 8f) })
            addView(btnRow(ctx, R.string.common_save, { dlg.dismiss() }, { dlg.dismiss(); onApply(dir, RoutesStore.parseLines(ed.text.toString()), ruSw.isChecked) }), LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 10f) })
        }
        dlg = amoledDialog(ctx, R.string.routes_domains_title, body)
    }

    fun showIpsDialog(ctx: Context, state: RoutesState, onApply: (RuleDirection, List<String>) -> Unit) {
        var dir = state.ipRuleMode
        val ed = multiEdit(ctx, R.string.routes_ips_hint, state.ipRules)
        val errTv = TextView(ctx).apply { textSize = 12.5f; setTextColor(AmoledTheme.RED_ERROR); visibility = View.GONE }
        lateinit var dlg: AlertDialog
        val body = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL; addView(dirRadioGroup(ctx, dir) { dir = it })
            addView(ed, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 8f) })
            addView(errTv, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(btnRow(ctx, R.string.common_save, { dlg.dismiss() }, {
                val raw = ed.text.toString()
                raw.lines().forEachIndexed { i, ln ->
                    val t = ln.trim()
                    if (t.isNotEmpty() && !RoutesStore.isValidCidr(t)) {
                        errTv.text = ctx.getString(R.string.routes_ips_invalid, i + 1, t); errTv.visibility = View.VISIBLE; return@btnRow
                    }
                }
                errTv.visibility = View.GONE; dlg.dismiss(); onApply(dir, RoutesStore.parseLines(raw))
            }), LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 10f) })
        }
        dlg = amoledDialog(ctx, R.string.routes_ips_title, body)
    }
}
