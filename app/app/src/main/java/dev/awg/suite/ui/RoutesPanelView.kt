package dev.awg.suite.ui

import android.content.Context
import android.content.res.ColorStateList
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
import dev.awg.suite.VpnConnectionState
import dev.awg.suite.VpnUiState

class RoutesPanelView(context: Context) : ScrollView(context) {
    var onApplyPolicy: ((String) -> Unit)? = null
    var onProbeHorizon: (() -> Boolean)? = null

    private var state = RoutesState()
    private var updatingUi = false
    private val mp = ViewGroup.LayoutParams.MATCH_PARENT
    private val wc = ViewGroup.LayoutParams.WRAP_CONTENT
    private fun dp(v: Float) = AmoledTheme.dp(context, v)
    private fun txt(size: Float, color: Int, bold: Boolean = false) = TextView(context).apply {
        textSize = size; setTextColor(color); maxLines = 1; ellipsize = TextUtils.TruncateAt.END
        if (bold) typeface = Typeface.DEFAULT_BOLD
    }

    private val flowView = RoutesFlowDiagramView(context)
    private val appsCountTv = txt(13f, AmoledTheme.TEXT_SECONDARY)
    private val domainsCountTv = txt(13f, AmoledTheme.TEXT_SECONDARY)
    private val ipsCountTv = txt(13f, AmoledTheme.TEXT_SECONDARY)
    private val horizonStatusTv = TextView(context).apply { textSize = 12.5f; setTextColor(AmoledTheme.TEXT_SECONDARY) }
    private fun switchTint(checkedColor: Int, uncheckedColor: Int) = ColorStateList(
        arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf()),
        intArrayOf(checkedColor, uncheckedColor),
    )

    private val homeSwitch = Switch(context).apply {
        thumbTintList = switchTint(AmoledTheme.MINT, AmoledTheme.TEXT_SECONDARY)
        trackTintList = switchTint(AmoledTheme.MINT_DARK_FILL, AmoledTheme.CARD_BORDER)
        minimumWidth = dp(AmoledTheme.MIN_TOUCH_DP); minimumHeight = dp(AmoledTheme.MIN_TOUCH_DP)
        setOnCheckedChangeListener { _, checked ->
            if (updatingUi) return@setOnCheckedChangeListener
            updateState(state.copy(homeBypass = checked), notifySaved = false)
        }
    }

    private val autoSwitch = Switch(context).apply {
        thumbTintList = switchTint(AmoledTheme.MINT, AmoledTheme.TEXT_SECONDARY)
        trackTintList = switchTint(AmoledTheme.MINT_DARK_FILL, AmoledTheme.CARD_BORDER)
        minimumWidth = dp(AmoledTheme.MIN_TOUCH_DP); minimumHeight = dp(AmoledTheme.MIN_TOUCH_DP)
        setOnCheckedChangeListener { _, checked ->
            if (updatingUi) return@setOnCheckedChangeListener
            val nextMode = if (checked && state.appMode == AppRouteMode.ALL_VPN) AppRouteMode.BYPASS_SELECTED else state.appMode
            val merged = if (checked) SmartAppClassifier.mergeAutoApps(nextMode, state.manualSelectedApps, state.manualExcludedApps, RoutesStore.resolveInstalledApps(context).map { it.packageName }, true) else state.manualSelectedApps
            updateState(state.copy(autoClassifyApps = checked, appMode = nextMode, selectedApps = merged), notifySaved = true)
        }
    }

    init {
        setBackgroundColor(AmoledTheme.BG_BLACK); isFillViewport = true
        val inset = dp(AmoledTheme.SIDE_INSET_DP)
        val isLand = context.resources.displayMetrics.widthPixels > context.resources.displayMetrics.heightPixels
        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL; setBackgroundColor(AmoledTheme.BG_BLACK)
            setPadding(inset, if (isLand) dp(6f) else dp(18f), inset, dp(16f))
        }
        root.addView(txt(24f, AmoledTheme.TEXT_PRIMARY, true).apply { text = context.getString(R.string.routes_title) })

        val flowCard = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL; background = AmoledTheme.cardDrawable(context)
            setPadding(dp(8f), dp(10f), dp(8f), dp(10f))
            addView(flowView, LinearLayout.LayoutParams(mp, wc))
        }
        root.addView(flowCard, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(12f) })

        root.addView(ruleRow(AwgIcon.SHIELD_MARK, AmoledTheme.MINT, R.string.routes_card_apps, appsCountTv) {
            RoutesDialogs.showAppsDialog(context, state) { mode, apps ->
                val sameMode = mode == state.appMode
                val removed = if (sameMode) state.selectedApps - apps else emptySet()
                val nextExcl = if (sameMode) {
                    (state.manualExcludedApps + removed) - apps
                } else {
                    val autoNew = SmartAppClassifier.mergeAutoApps(
                        mode, emptySet(), emptySet(), RoutesStore.resolveInstalledApps(context).map { it.packageName }, state.autoClassifyApps,
                    )
                    autoNew - apps
                }
                val nextManual = if (sameMode) (state.manualSelectedApps - removed) + (apps - state.selectedApps) else apps
                updateState(state.copy(appMode = mode, selectedApps = apps, manualSelectedApps = nextManual, manualExcludedApps = nextExcl), notifySaved = true)
            }
        }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(12f) })

        root.addView(ruleRow(AwgIcon.NAV_SERVERS, AmoledTheme.LAVENDER, R.string.routes_card_domains, domainsCountTv) {
            RoutesDialogs.showDomainsDialog(context, state) { dir, rules, ru ->
                updateState(state.copy(domainRuleMode = dir, domainRules = rules, ruBypass = ru), notifySaved = true)
            }
        }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(8f) })

        root.addView(ruleRow(AwgIcon.NAV_ROUTES, AmoledTheme.MINT, R.string.routes_card_ips, ipsCountTv) {
            RoutesDialogs.showIpsDialog(context, state) { dir, rules ->
                updateState(state.copy(ipRuleMode = dir, ipRules = rules), notifySaved = true)
            }
        }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(8f) })

        root.addView(buildAutoCard(), LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(12f) })
        root.addView(buildHomeCard(), LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(10f) })
        addView(root, LayoutParams(mp, wc))
        render(RoutesState())
    }

    private fun ruleRow(icon: AwgIcon, tint: Int, titleRes: Int, countView: TextView, onClick: () -> Unit) = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
        isClickable = true; isFocusable = true; minimumHeight = dp(AmoledTheme.ROW_HEIGHT_DP)
        background = AmoledTheme.cardDrawable(context); setPadding(dp(14f), dp(10f), dp(14f), dp(10f))
        setOnClickListener { onClick() }
        addView(ImageView(context).apply { setImageDrawable(VectorIconDrawable(icon, tint, dp(20f))) })
        addView(Space(context), LinearLayout.LayoutParams(dp(12f), 1))
        addView(txt(15f, AmoledTheme.TEXT_PRIMARY, true).apply { text = context.getString(titleRes) }, LinearLayout.LayoutParams(0, wc, 1f))
        addView(countView); addView(Space(context), LinearLayout.LayoutParams(dp(8f), 1))
        addView(ImageView(context).apply { setImageDrawable(VectorIconDrawable(AwgIcon.CHEVRON_RIGHT, AmoledTheme.TEXT_SECONDARY, dp(18f))) })
    }

    private fun buildAutoCard() = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL; background = AmoledTheme.cardDrawable(context)
        setPadding(dp(14f), dp(10f), dp(14f), dp(10f))
        addView(LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            addView(txt(14.5f, AmoledTheme.TEXT_PRIMARY, true).apply { text = context.getString(R.string.routes_auto_title) }, LinearLayout.LayoutParams(0, wc, 1f))
            addView(autoSwitch)
        })
        addView(TextView(context).apply {
            text = context.getString(R.string.routes_auto_desc); textSize = 12f; setTextColor(AmoledTheme.TEXT_SECONDARY)
        })
    }

    private fun buildHomeCard(): LinearLayout {
        val badge = txt(11.5f, AmoledTheme.MINT, true).apply {
            text = context.getString(R.string.routes_home_net_badge)
            setPadding(dp(8f), dp(3f), dp(8f), dp(3f))
            background = AmoledTheme.cardDrawable(context, AmoledTheme.MINT_DARK_FILL, AmoledTheme.MINT, 8f, 1f)
        }
        val probeBtn = Button(context).apply {
            text = context.getString(R.string.routes_horizon_recheck); isAllCaps = false; textSize = 13f
            setTextColor(AmoledTheme.TEXT_PRIMARY); minimumHeight = dp(AmoledTheme.MIN_TOUCH_DP); minHeight = dp(AmoledTheme.MIN_TOUCH_DP)
            background = AmoledTheme.cardDrawable(context, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
            setOnClickListener { onProbeHorizon?.invoke()?.let { setHorizonTrusted(it) } }
        }
        return LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL; background = AmoledTheme.cardDrawable(context)
            setPadding(dp(14f), dp(12f), dp(14f), dp(12f))
            addView(LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
                minimumHeight = dp(AmoledTheme.MIN_TOUCH_DP)
                addView(ImageView(context).apply { setImageDrawable(VectorIconDrawable(AwgIcon.NAV_HOME, AmoledTheme.MINT, dp(20f))) })
                addView(Space(context), LinearLayout.LayoutParams(dp(10f), 1))
                addView(txt(15f, AmoledTheme.TEXT_PRIMARY, true).apply { text = context.getString(R.string.routes_home_net_title) })
                addView(Space(context), LinearLayout.LayoutParams(dp(8f), 1))
                addView(badge); addView(Space(context), LinearLayout.LayoutParams(0, 1, 1f))
                addView(homeSwitch)
            })
            addView(TextView(context).apply {
                text = context.getString(R.string.routes_home_net_desc); textSize = 12.5f; setTextColor(AmoledTheme.TEXT_SECONDARY)
            }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(4f) })
            addView(horizonStatusTv, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(8f) })
            addView(probeBtn, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(8f) })
        }
    }

    private fun updateState(next: RoutesState, notifySaved: Boolean) {
        state = next
        RoutesStore.save(context, state)
        render(state)
        applyPolicy()
        if (notifySaved) Toast.makeText(context, R.string.routes_saved, Toast.LENGTH_SHORT).show()
    }

    fun setHorizonTrusted(trusted: Boolean) {
        state = state.copy(horizonTrusted = trusted)
        RoutesStore.save(context, state)
        render(state)
        applyPolicy()
    }

    fun refresh() {
        state = RoutesStore.load(context)
        render(state)
        applyPolicy()
    }

    fun applyPolicy() {
        val st = VpnUiState.snapshot().state
        val active = st == VpnConnectionState.CONNECTED || st == VpnConnectionState.CONNECTING
        val json = RoutesStore.buildPolicyJson(state, RoutesStore.loadKillSwitch(context), RoutesStore.buildUidMap(context, state), active, FilterFeedUpdater.loadRuEcosystemDomains(context))
        RoutesStore.savePolicyJson(context, json, state.ruBypass)
        onApplyPolicy?.invoke(json)
    }

    fun render(newState: RoutesState) {
        state = newState
        updatingUi = true
        homeSwitch.isChecked = state.homeBypass
        autoSwitch.isChecked = state.autoClassifyApps
        updatingUi = false
        flowView.render(state)
        appsCountTv.text = context.getString(R.string.routes_count_selected, state.appsCount())
        domainsCountTv.text = context.getString(R.string.routes_count_rules, state.domainsCount())
        ipsCountTv.text = context.getString(R.string.routes_count_rules, state.ipsCount())
        horizonStatusTv.text = context.getString(if (state.horizonTrusted) R.string.routes_horizon_trusted else R.string.routes_horizon_untrusted)
        horizonStatusTv.setTextColor(if (state.horizonTrusted) AmoledTheme.MINT else AmoledTheme.TEXT_SECONDARY)
    }
}
