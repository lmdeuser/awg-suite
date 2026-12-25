package dev.awg.suite.ui

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.text.Editable
import android.text.InputType
import android.text.TextUtils
import android.text.TextWatcher
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Space
import android.widget.TextView
import dev.awg.suite.R
import dev.awg.suite.gateway.subscription.ServerFilterTab
import dev.awg.suite.gateway.subscription.ServerItem
import java.util.Locale
import java.util.concurrent.Executors

object ServersBindingLogic {
    fun iso2FromCode(code: String, codeL10n: String = ""): String {
        val l = codeL10n.trim().uppercase(Locale.ROOT)
        if (l.length == 2 && l[0] in 'A'..'Z' && l[1] in 'A'..'Z') return l
        val head = code.trim().uppercase(Locale.ROOT).substringBefore('-').substringBefore('_')
        return if (head.length == 2 && head[0] in 'A'..'Z' && head[1] in 'A'..'Z') head else ""
    }
    fun localizedCountryName(code: String, fallbackName: String, codeL10n: String = "", locale: Locale = Locale.getDefault()): String {
        val iso = iso2FromCode(code, codeL10n)
        if (iso.isNotEmpty()) {
            val disp = Locale("", iso).getDisplayCountry(locale)
            if (disp.isNotBlank() && !disp.equals(iso, true)) {
                val suffix = code.trim().substringAfter('-', "")
                return if (suffix.isNotEmpty() && code.contains('-')) "$disp ($suffix)" else disp
            }
        }
        return fallbackName.ifBlank { code }
    }
    fun countryStringRes(code: String): Int = when (iso2FromCode(code)) {
        "NL" -> R.string.country_nl; "DE" -> R.string.country_de; "FI" -> R.string.country_fi; "SE" -> R.string.country_se
        "PL" -> R.string.country_pl; "FR" -> R.string.country_fr; "CH" -> R.string.country_ch; "US" -> R.string.country_us; else -> 0
    }
    fun cityStringRes(code: String): Int = when (iso2FromCode(code)) {
        "NL" -> R.string.city_nl; "DE" -> R.string.city_de; "FI" -> R.string.city_fi; "SE" -> R.string.city_se
        "PL" -> R.string.city_pl; "FR" -> R.string.city_fr; "CH" -> R.string.city_ch; "US" -> R.string.city_us
        "AZ" -> R.string.city_az; "TR" -> R.string.city_tr; "KZ" -> R.string.city_kz; "AE" -> R.string.city_ae
        "GB" -> R.string.city_gb; "SG" -> R.string.city_sg; "JP" -> R.string.city_jp; "CA" -> R.string.city_ca
        "AT" -> R.string.city_at; "BE" -> R.string.city_be; "BG" -> R.string.city_bg; "CZ" -> R.string.city_cz
        "DK" -> R.string.city_dk; "EE" -> R.string.city_ee; "ES" -> R.string.city_es; "HK" -> R.string.city_hk
        "HR" -> R.string.city_hr; "HU" -> R.string.city_hu; "IE" -> R.string.city_ie; "IL" -> R.string.city_il
        "IN" -> R.string.city_in; "IT" -> R.string.city_it; "KR" -> R.string.city_kr; "LT" -> R.string.city_lt
        "LU" -> R.string.city_lu; "LV" -> R.string.city_lv; "MD" -> R.string.city_md; "NO" -> R.string.city_no
        "PT" -> R.string.city_pt; "RO" -> R.string.city_ro; "RS" -> R.string.city_rs; "SK" -> R.string.city_sk
        "UA" -> R.string.city_ua; "AM" -> R.string.city_am; "GE" -> R.string.city_ge; "CY" -> R.string.city_cy
        else -> 0
    }
    fun filterAndSort(items: List<ServerItem>, query: String, tab: ServerFilterTab, favorites: Set<String>, localizedLabels: (ServerItem) -> Pair<String, String> = { "" to "" }): List<ServerItem> {
        val favNorm = favorites.map { it.trim().uppercase(Locale.ROOT) }.toSet(); val q = query.trim()
        return items.filter { item ->
            val tabOk = when (tab) { ServerFilterTab.ALL -> true; ServerFilterTab.FAVORITES -> item.code.trim().uppercase(Locale.ROOT) in favNorm; ServerFilterTab.MINE -> item.isMyProfile }
            val (locC, locCity) = localizedLabels(item)
            tabOk && (q.isEmpty() || item.code.contains(q, true) || item.countryName.contains(q, true) || item.cityName.contains(q, true) || locC.contains(q, true) || locCity.contains(q, true))
        }
    }
}

class ServersPanelView(context: Context) : LinearLayout(context) {
    interface MyActions {
        fun onImportRaw(raw: String) = Unit
        fun onPickFile() = Unit
        fun onPickQr() = Unit
        fun onScanCameraQr() = Unit
        fun onSelfHostedSaved(result: SelfHostedOpResult, spec: SshServerSpec) = Unit
        fun onRunSelfHostedOp(reqJson: String): String = """{"ok":false,"error":"Not configured"}"""
        fun onSelectMyServer(item: MyServerItem) = Unit
        fun onDeleteMyServer(item: MyServerItem) = Unit
        fun onProfileUpdated(id: String, profileJson: String) = Unit
        fun onConnectClientConf(rawConfOrUri: String) = Unit
        fun onSavePeerFile(suggestedName: String, content: String) = Unit
        fun onPickSshKeyFile(onLoaded: (String) -> Unit) = Unit
        fun loadSshSpec(id: String): SshServerSpec? = null
    }
    var onBackClick: (() -> Unit)? = null; var onRefreshClick: (() -> Unit)? = null
    var onSelectServer: ((ServerItem) -> Unit)? = null; var onToggleFavorite: ((String) -> Unit)? = null
    var onFilterChanged: ((String, ServerFilterTab) -> Unit)? = null
    var onManagePremiumClick: (() -> Unit)? = null
    var myActions: MyActions? = null

    private var allServers: List<ServerItem> = emptyList(); private var activeCode: String = ""
    private var favCodes: Set<String> = emptySet(); private var currentTab: ServerFilterTab = ServerFilterTab.ALL
    private var myServers: List<MyServerItem> = emptyList(); private var activeMyId: String = ""
    private var hasSubscription: Boolean = false; private var subLabel: String = ""
    private val bgExec by lazy { Executors.newSingleThreadExecutor() }
    private var currentQuery: String = ""; private var updatingQuery: Boolean = false
    private var lastRenderKey: Any? = null

    fun shutdown() { bgExec.shutdownNow() }
    private val mp = ViewGroup.LayoutParams.MATCH_PARENT; private val wc = ViewGroup.LayoutParams.WRAP_CONTENT
    private fun dp(v: Float): Int = AmoledTheme.dp(context, v)
    private fun txt(size: Float, color: Int, bold: Boolean = false) = TextView(context).apply {
        textSize = size; setTextColor(color); maxLines = 1; ellipsize = TextUtils.TruncateAt.END; if (bold) typeface = Typeface.DEFAULT_BOLD
    }
    private val searchInput = EditText(context).apply {
        hint = context.getString(R.string.servers_search_hint); setHintTextColor(AmoledTheme.TEXT_SECONDARY)
        setTextColor(AmoledTheme.TEXT_PRIMARY); background = null; textSize = 15f; isSingleLine = true; inputType = InputType.TYPE_CLASS_TEXT; imeOptions = 3
    }
    private val tabButtons = ServerFilterTab.values().associateWith { tab ->
        Button(context).apply {
            text = context.getString(when (tab) { ServerFilterTab.ALL -> R.string.servers_filter_all; ServerFilterTab.FAVORITES -> R.string.servers_filter_favorites; ServerFilterTab.MINE -> R.string.servers_filter_mine })
            isAllCaps = false; textSize = 14f; minimumHeight = dp(48f); minHeight = dp(48f); setPadding(0, 0, 0, 0)
            setOnClickListener { if (currentTab != tab) { currentTab = tab; updateTabs(); onFilterChanged?.invoke(currentQuery, currentTab); renderRows() } }
        }
    }
    private val listContainer = LinearLayout(context).apply { orientation = VERTICAL; setBackgroundColor(AmoledTheme.BG_BLACK) }

    init {
        orientation = VERTICAL; setBackgroundColor(AmoledTheme.BG_BLACK); val inset = dp(AmoledTheme.SIDE_INSET_DP)
        val isLand = context.resources.displayMetrics.widthPixels > context.resources.displayMetrics.heightPixels
        val header = LinearLayout(context).apply {
            orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; setPadding(inset, if (isLand) dp(6f) else dp(20f), dp(4f), dp(4f))
            addView(txt(24f, AmoledTheme.TEXT_PRIMARY, true).apply { text = context.getString(R.string.servers_title) }, LayoutParams(0, wc, 1f))
            addView(iconBtn(AwgIcon.REFRESH, AmoledTheme.TEXT_SECONDARY, R.string.servers_refresh_cd) { onRefreshClick?.invoke() }, LayoutParams(dp(48f), dp(48f)))
        }
        val searchBox = LinearLayout(context).apply {
            orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; minimumHeight = dp(48f)
            background = AmoledTheme.cardDrawable(context); setPadding(dp(12f), 0, dp(12f), 0)
            addView(ImageView(context).apply { setImageDrawable(VectorIconDrawable(AwgIcon.SEARCH, AmoledTheme.TEXT_SECONDARY, dp(18f))) })
            addView(Space(context), LayoutParams(dp(10f), 1)); addView(searchInput, LayoutParams(0, wc, 1f))
        }
        val segBar = LinearLayout(context).apply {
            orientation = HORIZONTAL; background = AmoledTheme.cardDrawable(context); setPadding(dp(4f), dp(4f), dp(4f), dp(4f))
            ServerFilterTab.values().forEach { addView(tabButtons.getValue(it), LayoutParams(0, wc, 1f)) }
        }
        searchInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) { if (!updatingQuery) { currentQuery = s?.toString() ?: ""; onFilterChanged?.invoke(currentQuery, currentTab); renderRows() } }
        })
        addView(header, LayoutParams(mp, wc))
        addView(searchBox, LayoutParams(mp, wc).apply { setMargins(inset, dp(4f), inset, 0) })
        addView(segBar, LayoutParams(mp, wc).apply { setMargins(inset, dp(8f), inset, dp(8f)) })
        listContainer.setPadding(inset, 0, inset, dp(8f))
        addView(ScrollView(context).apply { isFillViewport = true; setBackgroundColor(AmoledTheme.BG_BLACK); addView(listContainer, LayoutParams(mp, wc)) }, LayoutParams(mp, 0, 1f))
        updateTabs()
    }

    private fun iconBtn(icon: AwgIcon, tint: Int, cdRes: Int, onClick: () -> Unit) = ImageView(context).apply {
        scaleType = ImageView.ScaleType.CENTER; contentDescription = context.getString(cdRes); setImageDrawable(VectorIconDrawable(icon, tint, dp(20f))); setOnClickListener { onClick() }
    }
    private fun labelsFor(item: ServerItem): Pair<String, String> {
        val cRes = ServersBindingLogic.countryStringRes(item.code)
        val cityRes = ServersBindingLogic.cityStringRes(item.code)
        val cName = if (cRes != 0 && !item.code.contains('-')) context.getString(cRes)
        else ServersBindingLogic.localizedCountryName(item.code, item.countryName, item.countryCodeL10n, context.resources.configuration.locales[0] ?: Locale.getDefault())
        return cName to (if (cityRes != 0) context.getString(cityRes) else item.cityName)
    }
    private fun updateTabs(): Unit = tabButtons.forEach { (tab, btn) ->
        val active = tab == currentTab; btn.background = if (active) AmoledTheme.cardDrawable(context, AmoledTheme.MINT, Color.TRANSPARENT, 10f, 0f) else null
        btn.setTextColor(if (active) Color.BLACK else AmoledTheme.TEXT_SECONDARY); btn.typeface = if (active) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
    }
    fun render(servers: List<ServerItem>, activeCountryCode: String, favorites: Set<String>, selectedTab: ServerFilterTab = currentTab, query: String = currentQuery) {
        allServers = servers; activeCode = activeCountryCode.trim(); favCodes = favorites.map { it.trim().uppercase(Locale.ROOT) }.toSet(); currentTab = selectedTab; updateTabs()
        if (query != currentQuery) { currentQuery = query; updatingQuery = true; searchInput.setText(query); searchInput.setSelection(query.length); updatingQuery = false }
        renderRows()
    }
    fun setMyServers(items: List<MyServerItem>, activeId: String = "") {
        myServers = items; activeMyId = activeId.trim(); renderRows()
    }
    fun setSubscriptionInfo(hasSub: Boolean, label: String = "") {
        hasSubscription = hasSub; subLabel = label; renderRows()
    }
    private fun renderRows() {
        val key = listOf(currentTab, currentQuery, activeCode, activeMyId, hasSubscription, subLabel, favCodes, allServers, myServers)
        if (key == lastRenderKey && listContainer.childCount > 0) return
        lastRenderKey = key
        listContainer.removeAllViews()
        if (currentTab == ServerFilterTab.MINE) { renderMyRows(); return }
        if (hasSubscription && currentTab == ServerFilterTab.ALL) {
            listContainer.addView(LinearLayout(context).apply {
                orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; isClickable = true; isFocusable = true
                minimumHeight = dp(48f); setPadding(dp(12f), dp(8f), dp(12f), dp(8f))
                background = AmoledTheme.cardDrawable(context, AmoledTheme.MINT_DARK_FILL, 0xFF1D4B3E.toInt(), 10f, 1f)
                setOnClickListener { onManagePremiumClick?.invoke() }
                addView(txt(14f, AmoledTheme.MINT, true).apply { text = subLabel.ifBlank { context.getString(R.string.settings_premium_title) } }, LayoutParams(0, wc, 1f))
                addView(txt(12.5f, AmoledTheme.TEXT_SECONDARY).apply { text = context.getString(R.string.settings_premium_manage) })
            }, LayoutParams(mp, wc).apply { bottomMargin = dp(8f) })
        }
        val rows = ServersBindingLogic.filterAndSort(allServers, currentQuery, currentTab, favCodes, ::labelsFor)
        if (rows.isEmpty()) {
            if (currentTab == ServerFilterTab.ALL && !hasSubscription && myServers.isEmpty() && currentQuery.isBlank()) {
                val act = myActions
                listContainer.addView(txt(14f, AmoledTheme.TEXT_SECONDARY).apply { text = context.getString(R.string.onboarding_empty); maxLines = 4; gravity = Gravity.CENTER; setPadding(0, dp(24f), 0, dp(12f)) })
                listContainer.addView(actionBtn(R.string.servers_my_import_btn, accent = true) {
                    SelfHostedDialogs.showImportDialog(context, { act?.onImportRaw(it) }, { act?.onPickFile() }, { act?.onPickQr() }, act?.let { a -> { a.onScanCameraQr() } })
                }, LayoutParams(mp, wc).apply { bottomMargin = dp(8f) })
                listContainer.addView(actionBtn(R.string.servers_my_ssh_btn) {
                    SelfHostedDialogs.showSshDialog(context, bgExec, { req -> act?.onRunSelfHostedOp(req) ?: """{"ok":false,"error":"Not configured"}""" }, { res, sp -> act?.onSelfHostedSaved(res, sp) }, act?.let { a -> { cb -> a.onPickSshKeyFile(cb) } })
                }, LayoutParams(mp, wc))
            } else {
                listContainer.addView(txt(15f, AmoledTheme.TEXT_SECONDARY).apply { text = context.getString(R.string.servers_empty); gravity = Gravity.CENTER; setPadding(0, dp(32f), 0, 0) })
            }
            return
        }
        val msUnit = context.getString(R.string.unit_ms); val gap = dp(AmoledTheme.ROW_GAP_DP)
        rows.forEachIndexed { idx, item ->
            val codeUpper = item.code.trim().uppercase(Locale.ROOT); val isActive = codeUpper.isNotEmpty() && codeUpper.equals(activeCode, true); val isFav = codeUpper in favCodes
            val (country, city) = labelsFor(item)
            val trailing = if (isActive) iconBtn(AwgIcon.CHECK_CIRCLE, AmoledTheme.MINT, R.string.servers_active_cd) {}
            else iconBtn(if (isFav) AwgIcon.STAR_FILLED else AwgIcon.STAR_OUTLINE, if (isFav) AmoledTheme.MINT else AmoledTheme.TEXT_SECONDARY, if (isFav) R.string.servers_favorite_remove_cd else R.string.servers_favorite_add_cd) { onToggleFavorite?.invoke(item.code) }
            val row = LinearLayout(context).apply {
                orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; minimumHeight = dp(AmoledTheme.ROW_HEIGHT_DP); isClickable = true; isFocusable = true; setPadding(dp(12f), dp(6f), dp(4f), dp(6f))
                background = if (isActive) AmoledTheme.cardDrawable(context, AmoledTheme.MINT_DARK_FILL, AmoledTheme.MINT, strokeDp = 1.5f) else AmoledTheme.cardDrawable(context)
                setOnClickListener { onSelectServer?.invoke(item) }; addView(ImageView(context).apply { setImageDrawable(CircularFlagDrawable(ServersBindingLogic.iso2FromCode(item.code, item.countryCodeL10n).ifBlank { item.code }, dp(28f))) }, LayoutParams(dp(28f), dp(28f)))
                addView(Space(context), LayoutParams(dp(12f), 1)); addView(LinearLayout(context).apply { orientation = VERTICAL; addView(txt(15f, AmoledTheme.TEXT_PRIMARY, true).apply { text = country }); addView(txt(13f, AmoledTheme.TEXT_SECONDARY).apply { text = city }) }, LayoutParams(0, wc, 1f))
                addView(txt(13f, AmoledTheme.LAVENDER).apply { text = item.latencyMs?.let { "$it $msUnit" } ?: context.getString(R.string.home_latency_unknown) }); addView(trailing, LayoutParams(dp(48f), dp(48f)))
            }
            listContainer.addView(row, LayoutParams(mp, wc).apply { if (idx < rows.lastIndex) bottomMargin = gap })
        }
    }
    private fun actionBtn(resId: Int, accent: Boolean = false, fg: Int = if (accent) Color.BLACK else AmoledTheme.TEXT_PRIMARY, onClick: () -> Unit) = Button(context).apply {
        text = context.getString(resId); isAllCaps = false; textSize = 13f; setTextColor(fg); minimumHeight = dp(48f); minHeight = dp(48f)
        background = if (accent) AmoledTheme.cardDrawable(context, AmoledTheme.MINT, Color.TRANSPARENT, 10f, 0f) else AmoledTheme.cardDrawable(context)
        setOnClickListener { onClick() }
    }
    private fun renderMyRows() {
        val gap = dp(AmoledTheme.ROW_GAP_DP); val act = myActions
        val bar = LinearLayout(context).apply {
            orientation = HORIZONTAL
            addView(actionBtn(R.string.servers_my_import_btn, accent = true) {
                SelfHostedDialogs.showImportDialog(context, { act?.onImportRaw(it) }, { act?.onPickFile() }, { act?.onPickQr() }, act?.let { a -> { a.onScanCameraQr() } })
            }, LayoutParams(0, wc, 1f))
            addView(Space(context), LayoutParams(dp(8f), 1))
            addView(actionBtn(R.string.servers_my_ssh_btn) {
                SelfHostedDialogs.showSshDialog(context, bgExec, { req -> act?.onRunSelfHostedOp(req) ?: """{"ok":false,"error":"Not configured"}""" }, { res, sp -> act?.onSelfHostedSaved(res, sp) }, act?.let { a -> { cb -> a.onPickSshKeyFile(cb) } })
            }, LayoutParams(0, wc, 1f))
        }
        listContainer.addView(bar, LayoutParams(mp, wc).apply { bottomMargin = dp(8f) })
        val q = currentQuery.trim()
        val rows = myServers.filter { q.isEmpty() || it.label.contains(q, true) || it.endpoint.contains(q, true) || it.protocol.contains(q, true) }
        if (rows.isEmpty()) { listContainer.addView(txt(15f, AmoledTheme.TEXT_SECONDARY).apply { text = context.getString(R.string.servers_my_empty); maxLines = 3; gravity = Gravity.CENTER; setPadding(0, dp(24f), 0, 0) }); return }
        rows.forEachIndexed { idx, item ->
            val isActive = item.isActive || (activeMyId.isNotEmpty() && item.id.equals(activeMyId, true))
            val typeStr = context.getString(if (item.type == MyServerType.SELF_HOSTED) R.string.servers_my_type_ssh else R.string.servers_my_type_imported)
            val card = LinearLayout(context).apply {
                orientation = VERTICAL; setPadding(dp(12f), dp(8f), dp(12f), dp(8f))
                background = if (isActive) AmoledTheme.cardDrawable(context, AmoledTheme.MINT_DARK_FILL, AmoledTheme.MINT, strokeDp = 1.5f) else AmoledTheme.cardDrawable(context)
                addView(LinearLayout(context).apply {
                    orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; isClickable = true; isFocusable = true
                    setOnClickListener { act?.onSelectMyServer(item) ?: onSelectServer?.invoke(MyServersLogic.toServerItem(item)) }
                    addView(LinearLayout(context).apply { orientation = VERTICAL; addView(txt(15f, AmoledTheme.TEXT_PRIMARY, true).apply { text = item.label }); addView(txt(13f, AmoledTheme.TEXT_SECONDARY).apply { text = "$typeStr - ${item.endpoint.ifBlank { item.protocol }}" }) }, LayoutParams(0, wc, 1f))
                    val lat = allServers.firstOrNull { it.code.equals(item.id, true) }?.latencyMs
                    addView(txt(13f, AmoledTheme.LAVENDER).apply { text = lat?.let { "$it ${context.getString(R.string.unit_ms)}" } ?: context.getString(R.string.home_latency_unknown) })
                    if (isActive) addView(iconBtn(AwgIcon.CHECK_CIRCLE, AmoledTheme.MINT, R.string.servers_active_cd) {}, LayoutParams(dp(48f), dp(48f)))
                })
                addView(LinearLayout(context).apply {
                    orientation = HORIZONTAL
                    if (item.type == MyServerType.SELF_HOSTED) {
                        addView(actionBtn(R.string.servers_my_manage_peers) {
                            SelfHostedDialogs.showPeersDialog(context, item, bgExec, { req -> act?.onRunSelfHostedOp(req) ?: """{"ok":false,"error":"Not configured"}""" }, { prof -> act?.onProfileUpdated(item.id, prof) }, { conf -> act?.onConnectClientConf(conf) }, { id -> act?.loadSshSpec(id) }, { n, c -> act?.onSavePeerFile(n, c) })
                        }, LayoutParams(0, wc, 1f))
                        addView(Space(context), LayoutParams(dp(8f), 1))
                    }
                    addView(actionBtn(R.string.servers_my_delete, fg = AmoledTheme.RED_ERROR) {
                        AmoledTheme.disableForceDark(android.app.AlertDialog.Builder(context).setMessage(context.getString(R.string.servers_my_delete_confirm, item.label))
                            .setPositiveButton(R.string.servers_my_delete) { _, _ -> act?.onDeleteMyServer(item) }
                            .setNegativeButton(R.string.common_close, null).show())
                    }, LayoutParams(0, wc, 1f))
                }, LayoutParams(mp, wc).apply { topMargin = dp(6f) })
            }
            listContainer.addView(card, LayoutParams(mp, wc).apply { if (idx < rows.lastIndex) bottomMargin = gap })
        }
    }
}
