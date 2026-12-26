package dev.awg.suite.ui

import android.content.Context
import android.graphics.Typeface
import android.text.TextUtils
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Space
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import dev.awg.suite.R

class ProtectionPanelView(context: Context) : ScrollView(context) {
    var onApplyFilter: ((ProtectionState) -> Unit)? = null
    var onApplyKillSwitch: ((Boolean) -> Unit)? = null
    var onApplyHttpsFilter: ((Boolean) -> Unit)? = null
    var onFetchStats: (() -> String)? = null
    var onFetchDnsLog: (() -> String)? = null
    var onClearDnsLog: (() -> Unit)? = null
    var onUpdateFilters: ((ProtectionState) -> ProtectionState?)? = null
    var onOpenAudit: (() -> Unit)? = null

    private var state = ProtectionState()
    private var updatingUi = false
    private val mp = ViewGroup.LayoutParams.MATCH_PARENT
    private val wc = ViewGroup.LayoutParams.WRAP_CONTENT
    private fun dp(v: Float) = AmoledTheme.dp(context, v)
    private fun txt(size: Float, color: Int, bold: Boolean = false) = TextView(context).apply {
        textSize = size; setTextColor(color); maxLines = 1; ellipsize = TextUtils.TruncateAt.END
        if (bold) typeface = Typeface.DEFAULT_BOLD
    }

    private val statusBadgeTv = txt(11.5f, AmoledTheme.MINT, true).apply {
        setPadding(dp(10f), dp(4f), dp(10f), dp(4f))
    }
    private val blockedCountTv = txt(34f, AmoledTheme.MINT, true).apply { fontFeatureSettings = "tnum" }
    private val queriesCountTv = txt(13f, AmoledTheme.TEXT_SECONDARY).apply { fontFeatureSettings = "tnum" }
    private val chartView = HourlyBlockChartView(context)

    private val dnsSwitch = makeSwitch { checked ->
        state = state.copy(dnsFilterEnabled = checked)
        persistAndApplyFilter()
    }
    private val adblockSwitch = makeSwitch { checked ->
        state = state.copy(adblockEnabled = checked)
        persistAndApplyFilter()
    }
    private val killSwitch = makeSwitch { checked ->
        state = state.copy(killSwitch = checked)
        ProtectionStore.save(context, state)
        onApplyKillSwitch?.invoke(checked)
    }
    private val httpsSwitch = makeSwitch { checked ->
        val cur = HttpsFilterStore.load(context)
        HttpsFilterStore.save(context, cur.copy(enabled = checked))
        onApplyHttpsFilter?.invoke(checked)
    }

    private val updateFiltersBtn = Button(context).apply {
        text = context.getString(R.string.protection_update_filters)
        isAllCaps = false; textSize = 14f; typeface = Typeface.DEFAULT_BOLD
        setTextColor(AmoledTheme.TEXT_PRIMARY)
        minimumHeight = dp(AmoledTheme.MIN_TOUCH_DP); minHeight = dp(AmoledTheme.MIN_TOUCH_DP)
        background = AmoledTheme.cardDrawable(context, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER)
        setOnClickListener { triggerFilterUpdate() }
    }

    init {
        setBackgroundColor(AmoledTheme.BG_BLACK); isFillViewport = true
        val inset = dp(AmoledTheme.SIDE_INSET_DP)
        val isLand = context.resources.displayMetrics.widthPixels > context.resources.displayMetrics.heightPixels
        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL; setBackgroundColor(AmoledTheme.BG_BLACK)
            setPadding(inset, if (isLand) dp(6f) else dp(18f), inset, dp(16f))
        }

        val header = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            addView(ImageView(context).apply {
                setImageDrawable(VectorIconDrawable(AwgIcon.SHIELD_MARK, AmoledTheme.MINT, dp(24f)))
            })
            addView(Space(context), LinearLayout.LayoutParams(dp(10f), 1))
            addView(txt(24f, AmoledTheme.TEXT_PRIMARY, true).apply {
                text = context.getString(R.string.protection_title)
            }, LinearLayout.LayoutParams(0, wc, 1f))
            addView(statusBadgeTv)
        }
        root.addView(header)

        val heroCard = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL; background = AmoledTheme.cardDrawable(context)
            setPadding(dp(14f), dp(14f), dp(14f), dp(12f))
            addView(txt(13f, AmoledTheme.TEXT_SECONDARY).apply { text = context.getString(R.string.protection_blocked_today) })
            addView(blockedCountTv, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(2f) })
            addView(queriesCountTv, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(2f) })
            addView(txt(12f, AmoledTheme.TEXT_SECONDARY).apply {
                text = context.getString(R.string.protection_activity_24h)
            }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(12f) })
            addView(chartView, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(6f) })
        }
        root.addView(heroCard, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(12f) })

        root.addView(toggleCard(R.string.protection_toggle_dns, R.string.protection_toggle_dns_desc, dnsSwitch),
            LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(12f) })
        root.addView(toggleCard(R.string.protection_toggle_adblock, R.string.protection_toggle_adblock_desc, adblockSwitch),
            LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(8f) })
        root.addView(toggleCard(R.string.protection_toggle_kill_switch, R.string.protection_toggle_kill_switch_desc, killSwitch),
            LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(8f) })
        root.addView(toggleCard(R.string.protection_toggle_https, R.string.protection_toggle_https_desc, httpsSwitch),
            LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(8f) })

        root.addView(updateFiltersBtn, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(12f) })
        root.addView(buildDnsLogCard(), LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(8f) })
        root.addView(buildNavCard(R.string.audit_card_title, R.string.audit_card_subtitle) { onOpenAudit?.invoke() }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(8f) })

        addView(root, LayoutParams(mp, wc))
        refresh()
    }

    private fun makeSwitch(onChanged: (Boolean) -> Unit) = AmoledTheme.makeSwitch(context) { checked ->
        if (!updatingUi) onChanged(checked)
    }

    private fun toggleCard(titleRes: Int, descRes: Int, sw: Switch) = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
        minimumHeight = dp(AmoledTheme.ROW_HEIGHT_DP)
        background = AmoledTheme.cardDrawable(context); setPadding(dp(14f), dp(10f), dp(14f), dp(10f))
        addView(LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            addView(txt(15f, AmoledTheme.TEXT_PRIMARY, true).apply { text = context.getString(titleRes) })
            addView(TextView(context).apply {
                text = context.getString(descRes); textSize = 12f; setTextColor(AmoledTheme.TEXT_SECONDARY)
            })
        }, LinearLayout.LayoutParams(0, wc, 1f))
        addView(Space(context), LinearLayout.LayoutParams(dp(10f), 1))
        addView(sw)
    }

    private fun buildDnsLogCard() = buildNavCard(R.string.protection_dns_log_title, R.string.protection_dns_log_subtitle) { openDnsLog() }

    private fun buildNavCard(titleRes: Int, subRes: Int, onClick: () -> Unit) = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
        isClickable = true; isFocusable = true; minimumHeight = dp(AmoledTheme.ROW_HEIGHT_DP)
        background = AmoledTheme.cardDrawable(context); setPadding(dp(14f), dp(10f), dp(14f), dp(10f))
        setOnClickListener { onClick() }
        addView(LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            addView(txt(15f, AmoledTheme.TEXT_PRIMARY, true).apply { text = context.getString(titleRes) })
            addView(TextView(context).apply { text = context.getString(subRes); textSize = 12f; setTextColor(AmoledTheme.TEXT_SECONDARY) })
        }, LinearLayout.LayoutParams(0, wc, 1f))
        addView(Space(context), LinearLayout.LayoutParams(dp(8f), 1))
        addView(ImageView(context).apply { setImageDrawable(VectorIconDrawable(AwgIcon.CHEVRON_RIGHT, AmoledTheme.TEXT_SECONDARY, dp(18f))) })
    }

    private fun openDnsLog() {
        DnsLogDialog.show(
            ctx = context,
            fetchEntries = { ProtectionStore.parseDnsLogJson(onFetchDnsLog?.invoke().orEmpty()) },
            onClearLog = { onClearDnsLog?.invoke(); refresh() },
            onApplyOneTapRule = { domain, allow ->
                state = ProtectionStore.applyOneTapRule(state, domain, allow)
                persistAndApplyFilter()
            },
        )
    }

    private fun triggerFilterUpdate() {
        updateFiltersBtn.isEnabled = false
        val snapshot = state
        Thread {
            val result = runCatching { onUpdateFilters?.invoke(snapshot) }
            post {
                updateFiltersBtn.isEnabled = true
                result.onSuccess { updated ->
                    if (updated != null) {
                        state = updated
                        ProtectionStore.save(context, state)
                        onApplyFilter?.invoke(state)
                    }
                    refresh()
                    Toast.makeText(context, R.string.protection_filters_updated, Toast.LENGTH_SHORT).show()
                }.onFailure { err ->
                    val msg = err.message ?: err.javaClass.simpleName
                    Toast.makeText(context, context.getString(R.string.protection_filters_update_failed, msg), Toast.LENGTH_SHORT).show()
                }
            }
        }.start()
    }

    private fun persistAndApplyFilter() {
        ProtectionStore.save(context, state)
        renderStatusBadge()
        onApplyFilter?.invoke(state)
        refreshStatsOnly()
    }

    private fun renderStatusBadge() {
        val active = state.dnsFilterEnabled
        statusBadgeTv.text = context.getString(if (active) R.string.protection_status_protected else R.string.protection_status_paused)
        statusBadgeTv.setTextColor(if (active) AmoledTheme.MINT else AmoledTheme.TEXT_SECONDARY)
        statusBadgeTv.background = if (active) {
            AmoledTheme.cardDrawable(context, AmoledTheme.MINT_DARK_FILL, AmoledTheme.MINT, 10f, 1f)
        } else {
            AmoledTheme.cardDrawable(context, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER, 10f, 1f)
        }
    }

    private fun renderStats(stats: FilterStatsSnapshot) {
        blockedCountTv.text = stats.blockedToday.toString()
        queriesCountTv.text = context.getString(R.string.protection_queries_fmt, stats.totalQueries)
        chartView.setHourlyBlocked(stats.hourlyBlocked)
        renderStatusBadge()
    }

    fun refreshStatsOnly() {
        renderStats(ProtectionStore.parseFilterStatsJson(onFetchStats?.invoke().orEmpty()))
    }

    fun renderPreview(stats: FilterStatsSnapshot) {
        state = ProtectionState(dnsFilterEnabled = stats.dnsFilterEnabled, adblockEnabled = stats.adblockEnabled, killSwitch = false)
        updatingUi = true
        dnsSwitch.isChecked = state.dnsFilterEnabled
        adblockSwitch.isChecked = state.adblockEnabled
        killSwitch.isChecked = state.killSwitch
        httpsSwitch.isChecked = false
        updatingUi = false
        renderStats(stats)
    }

    fun refresh() {
        state = ProtectionStore.load(context)
        val httpsState = HttpsFilterStore.load(context)
        updatingUi = true
        dnsSwitch.isChecked = state.dnsFilterEnabled
        adblockSwitch.isChecked = state.adblockEnabled
        killSwitch.isChecked = state.killSwitch
        httpsSwitch.isChecked = httpsState.enabled
        updatingUi = false
        refreshStatsOnly()
    }
}
