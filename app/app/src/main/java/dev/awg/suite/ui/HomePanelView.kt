package dev.awg.suite.ui

import android.app.AlertDialog
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Space
import android.widget.TextView
import dev.awg.suite.R
import dev.awg.suite.VpnConnectionState
import dev.awg.suite.VpnStateSnapshot
import dev.awg.suite.VpnUiState
import dev.awg.suite.gateway.subscription.ServerItem

data class HomeUiState(
    val state: VpnConnectionState = VpnConnectionState.DISCONNECTED, val elapsedText: String = "00:00:00",
    val dlText: String = "0", val ulText: String = "0", val dlSeries: List<Float> = emptyList(),
    val ulSeries: List<Float> = emptyList(), val countryCode: String = "", val countryName: String = "",
    val cityName: String = "", val latencyMs: Int? = null, val freezeMotion: Boolean = false,
)

object HomeBindingLogic {
    fun fromLive(snapshot: VpnStateSnapshot, server: ServerItem?, nowMs: Long = System.currentTimeMillis(), freezeMotion: Boolean = false): HomeUiState {
        val elapsed = if (snapshot.state == VpnConnectionState.CONNECTED && snapshot.connectedSinceMs > 0L) {
            VpnUiState.formatDuration(((nowMs - snapshot.connectedSinceMs).coerceAtLeast(0L)) / 1000L)
        } else "00:00:00"
        return HomeUiState(
            state = snapshot.state, elapsedText = elapsed,
            dlText = VpnUiState.formatThroughput(snapshot.rxMbps), ulText = VpnUiState.formatThroughput(snapshot.txMbps),
            dlSeries = snapshot.rxHistory, ulSeries = snapshot.txHistory,
            countryCode = server?.code ?: snapshot.activeCountryCode, countryName = server?.countryName ?: "",
            cityName = server?.cityName ?: "", latencyMs = server?.latencyMs, freezeMotion = freezeMotion,
        )
    }

    fun previewFixture(): HomeUiState = HomeUiState(
        state = VpnConnectionState.CONNECTED, elapsedText = "01:24:36", dlText = "84", ulText = "12",
        dlSeries = ThroughputChartMath.previewDlSeries(), ulSeries = ThroughputChartMath.previewUlSeries(),
        countryCode = "NL", countryName = "Netherlands", cityName = "Amsterdam", latencyMs = 34, freezeMotion = true,
    )
}

class HomePanelView(context: Context) : ScrollView(context) {
    var onPowerClick: (() -> Unit)? = null
    var onOpenServers: (() -> Unit)? = null
    var onRefreshSubscription: (() -> Unit)? = null
    var onRevokeConfig: (() -> Unit)? = null
    var onMenuImport: (() -> Unit)? = null
    var onMenuAddSsh: (() -> Unit)? = null
    var onMenuDiagnostics: (() -> Unit)? = null
    var onMenuAudit: (() -> Unit)? = null

    private val mp = ViewGroup.LayoutParams.MATCH_PARENT; private val wc = ViewGroup.LayoutParams.WRAP_CONTENT
    private fun dp(v: Float): Int = AmoledTheme.dp(context, v)
    private fun txt(size: Float, color: Int, bold: Boolean = false) = TextView(context).apply {
        textSize = size; setTextColor(color); maxLines = 1; ellipsize = TextUtils.TruncateAt.END
        if (bold) typeface = Typeface.DEFAULT_BOLD
    }

    private val powerView = PowerContourView(context)
    private val statusView = txt(16f, AmoledTheme.GRAY_IDLE, true).apply { gravity = Gravity.CENTER }
    private val timerView = txt(15f, AmoledTheme.TEXT_SECONDARY).apply { gravity = Gravity.CENTER; fontFeatureSettings = "tnum" }
    private val flagView = ImageView(context)
    private val countryView = txt(15f, AmoledTheme.TEXT_PRIMARY, true)
    private val cityView = txt(13f, AmoledTheme.TEXT_SECONDARY)
    private val latencyView = txt(13f, AmoledTheme.LAVENDER)
    private val dlView = txt(15f, AmoledTheme.TEXT_PRIMARY, true); private val ulView = txt(15f, AmoledTheme.TEXT_PRIMARY, true)
    private val chartView = ThroughputChartView(context)
    private fun icon(ic: AwgIcon, tint: Int, sz: Float) = ImageView(context).apply { setImageDrawable(VectorIconDrawable(ic, tint, dp(sz))) }

    init {
        setBackgroundColor(AmoledTheme.BG_BLACK); isFillViewport = true
        val dm = context.resources.displayMetrics; val isLand = dm.widthPixels > dm.heightPixels; val inset = dp(AmoledTheme.SIDE_INSET_DP)
        val root = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL; gravity = Gravity.CENTER_HORIZONTAL; setBackgroundColor(AmoledTheme.BG_BLACK); setPadding(0, 0, 0, dp(10f)) }
        val topBar = FrameLayout(context).apply { setPadding(inset, if (isLand) dp(6f) else dp(18f), inset, dp(4f)) }
        val brand = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER; addView(icon(AwgIcon.LOGO_A, AmoledTheme.MINT, 22f))
            addView(Space(context), LinearLayout.LayoutParams(dp(8f), 1)); addView(txt(19f, AmoledTheme.TEXT_PRIMARY, true).apply { text = context.getString(R.string.app_name) })
        }
        topBar.addView(brand, FrameLayout.LayoutParams(wc, wc, Gravity.CENTER))
        val overflowBtn = icon(AwgIcon.OVERFLOW_DOTS, AmoledTheme.TEXT_SECONDARY, 20f).apply {
            scaleType = ImageView.ScaleType.CENTER; contentDescription = context.getString(R.string.home_overflow_cd)
            setOnClickListener { anchor -> showOverflowMenu(anchor) }
        }
        topBar.addView(overflowBtn, FrameLayout.LayoutParams(dp(48f), dp(48f), Gravity.END or Gravity.CENTER_VERTICAL))
        root.addView(topBar, LinearLayout.LayoutParams(mp, wc))
        val powerH = if (isLand) (dm.heightPixels * 0.36f).toInt().coerceAtLeast(dp(120f)) else (dm.widthPixels * 0.62f).toInt().coerceAtLeast(dp(180f))
        powerView.setOnClickListener { onPowerClick?.invoke() }
        root.addView(powerView, LinearLayout.LayoutParams(mp, powerH)); root.addView(statusView); root.addView(timerView)
        fun rowMargins(topDp: Float) = LinearLayout.LayoutParams(mp, wc).apply { setMargins(inset, dp(topDp), inset, 0) }
        val card = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; isClickable = true; isFocusable = true
            contentDescription = context.getString(R.string.home_server_cd); background = AmoledTheme.cardDrawable(context)
            minimumHeight = dp(AmoledTheme.ROW_HEIGHT_DP); setPadding(dp(14f), dp(10f), dp(14f), dp(10f)); setOnClickListener { onOpenServers?.invoke() }
            addView(flagView, LinearLayout.LayoutParams(dp(28f), dp(28f))); addView(Space(context), LinearLayout.LayoutParams(dp(12f), 1))
            addView(LinearLayout(context).apply { orientation = LinearLayout.VERTICAL; addView(countryView); addView(cityView) }, LinearLayout.LayoutParams(0, wc, 1f))
            addView(latencyView); addView(Space(context), LinearLayout.LayoutParams(dp(8f), 1)); addView(icon(AwgIcon.CHEVRON_RIGHT, AmoledTheme.TEXT_SECONDARY, 18f))
        }
        fun speedCell(ic: AwgIcon, tint: Int, label: TextView) = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; addView(icon(ic, tint, 16f)); addView(Space(context), LinearLayout.LayoutParams(dp(6f), 1)); addView(label)
        }
        val speedRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            addView(speedCell(AwgIcon.ARROW_DOWN, AmoledTheme.MINT, dlView), LinearLayout.LayoutParams(0, wc, 1f))
            addView(speedCell(AwgIcon.ARROW_UP, AmoledTheme.LAVENDER, ulView))
        }
        root.addView(card, rowMargins(14f)); root.addView(speedRow, rowMargins(14f))
        root.addView(chartView, LinearLayout.LayoutParams(mp, if (isLand) dp(64f) else dp(84f)).apply { setMargins(inset, dp(6f), inset, 0) })
        addView(root, LayoutParams(mp, wc)); render(HomeUiState())
    }

    fun render(state: HomeUiState) {
        powerView.setState(state.state); powerView.setFreezeMotion(state.freezeMotion); statusView.setTextColor(AmoledTheme.stateColor(state.state))
        statusView.text = context.getString(when (state.state) {
            VpnConnectionState.CONNECTED -> R.string.status_connected; VpnConnectionState.CONNECTING -> R.string.status_connecting
            VpnConnectionState.RECONNECTING -> R.string.status_reconnecting; VpnConnectionState.ERROR -> R.string.status_error; VpnConnectionState.DISCONNECTED -> R.string.status_disconnected
        })
        timerView.text = state.elapsedText; val code = state.countryCode.trim()
        flagView.visibility = if (code.isNotEmpty()) View.VISIBLE else View.GONE
        if (code.isNotEmpty()) flagView.setImageDrawable(CircularFlagDrawable(code, dp(28f)))
        val cRes = ServersBindingLogic.countryStringRes(code); val cityRes = ServersBindingLogic.cityStringRes(code)
        countryView.text = if (cRes != 0) context.getString(cRes) else state.countryName.ifBlank { context.getString(R.string.home_select_server) }
        cityView.text = if (cityRes != 0) context.getString(cityRes) else state.cityName.ifBlank { context.getString(R.string.home_no_server_city) }
        latencyView.text = state.latencyMs?.let { "$it ${context.getString(R.string.unit_ms)}" } ?: context.getString(R.string.home_latency_unknown)
        val mbps = context.getString(R.string.unit_mbps); dlView.text = "${state.dlText} $mbps"; ulView.text = "${state.ulText} $mbps"
        chartView.setSeries(state.dlSeries, state.ulSeries)
    }

    private fun showOverflowMenu(@Suppress("UNUSED_PARAMETER") anchor: View) {
        val items = listOf(
            R.string.home_menu_refresh to { onRefreshSubscription?.invoke() },
            R.string.home_menu_revoke to { onRevokeConfig?.invoke() },
            R.string.home_menu_import to { onMenuImport?.invoke() },
            R.string.home_menu_add_ssh to { onMenuAddSsh?.invoke() },
            R.string.home_menu_diagnostics to { onMenuDiagnostics?.invoke() },
            R.string.audit_menu_item to { onMenuAudit?.invoke() },
        )
        val panel = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            background = AmoledTheme.cardDrawable(context, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER, 16f, 1f)
            setPadding(dp(8f), dp(10f), dp(8f), dp(10f))
        }
        val dlg = AlertDialog.Builder(context).setView(panel).create()
        dlg.window?.setBackgroundDrawable(android.graphics.drawable.GradientDrawable().apply { setColor(Color.TRANSPARENT) })
        items.forEachIndexed { idx, (labelRes, action) ->
            panel.addView(TextView(context).apply {
                text = context.getString(labelRes)
                textSize = 15f
                setTextColor(if (idx == 0) AmoledTheme.MINT else AmoledTheme.TEXT_PRIMARY)
                gravity = Gravity.CENTER_VERTICAL
                minimumHeight = dp(48f)
                setPadding(dp(16f), dp(8f), dp(16f), dp(8f))
                setOnClickListener { dlg.dismiss(); action() }
            }, LinearLayout.LayoutParams(mp, wc))
        }
        dlg.show()
        AmoledTheme.disableForceDark(dlg)
    }
}
