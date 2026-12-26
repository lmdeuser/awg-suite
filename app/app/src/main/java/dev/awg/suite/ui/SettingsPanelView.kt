package dev.awg.suite.ui

import android.app.AlertDialog
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.Space
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import dev.awg.suite.R

class SettingsPanelView(context: Context) : ScrollView(context) {
    var premiumActions: PremiumKeySheet.Actions? = null
    var onPremiumUpdated: ((PremiumSummary) -> Unit)? = null
    var onProtocolClick: (() -> Unit)? = null
    var onAutostartToggle: ((Boolean) -> Unit)? = null
    var onFakeGpsToggle: ((Boolean) -> Unit)? = null
    var onLanguageSelect: ((String) -> Unit)? = null
    var onDiagnosticsClick: (() -> Unit)? = null
    var onAboutClick: (() -> Unit)? = null

    private var summary = PremiumSummary()
    private var prefs = SettingsPrefs()
    private var fakeGpsOn = false
    private var fakeGpsBind = ""
    private var fakeGpsDenied = false
    private var updatingUi = false
    private val mp = ViewGroup.LayoutParams.MATCH_PARENT
    private val wc = ViewGroup.LayoutParams.WRAP_CONTENT
    private fun dp(v: Float) = AmoledTheme.dp(context, v)
    private fun txt(size: Float, color: Int, bold: Boolean = false) = TextView(context).apply {
        textSize = size; setTextColor(color); maxLines = 1; ellipsize = TextUtils.TruncateAt.END
        if (bold) typeface = Typeface.DEFAULT_BOLD
    }

    private val premiumBadgeTv = txt(11.5f, AmoledTheme.MINT, true).apply { setPadding(dp(8f), dp(3f), dp(8f), dp(3f)) }
    private val premiumDevicesTv = txt(13.5f, AmoledTheme.TEXT_SECONDARY)
    private val protocolValTv = txt(13.5f, AmoledTheme.MINT, true)
    private val themeValTv = txt(13.5f, AmoledTheme.LAVENDER)
    private val langValTv = txt(13.5f, AmoledTheme.LAVENDER)
    private val fakeGpsSubTv = TextView(context).apply { textSize = 12f; setTextColor(AmoledTheme.TEXT_SECONDARY) }

    private val autostartSwitch = makeSwitch { checked ->
        prefs = prefs.copy(autostartEnabled = checked)
        SettingsStore.save(context, prefs)
        onAutostartToggle?.invoke(checked)
    }
    private val fakeGpsSwitch = makeSwitch { checked ->
        fakeGpsOn = checked
        onFakeGpsToggle?.invoke(checked)
    }

    init {
        setBackgroundColor(AmoledTheme.BG_BLACK); isFillViewport = true
        val inset = dp(AmoledTheme.SIDE_INSET_DP)
        val isLand = context.resources.displayMetrics.widthPixels > context.resources.displayMetrics.heightPixels
        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL; setBackgroundColor(AmoledTheme.BG_BLACK)
            setPadding(inset, if (isLand) dp(6f) else dp(18f), inset, dp(16f))
        }
        root.addView(txt(24f, AmoledTheme.TEXT_PRIMARY, true).apply { text = context.getString(R.string.settings_title) })
        root.addView(buildPremiumCard(), LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(12f) })
        root.addView(txt(13f, AmoledTheme.TEXT_SECONDARY, true).apply { text = context.getString(R.string.settings_section_general) },
            LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(16f); bottomMargin = dp(6f) })

        val gap = LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(8f) }
        root.addView(navRow(R.string.settings_protocol_title, null, protocolValTv) { onProtocolClick?.invoke() })
        root.addView(switchRow(R.string.settings_autostart_title, TextView(context).apply {
            text = context.getString(R.string.settings_autostart_desc); textSize = 12f; setTextColor(AmoledTheme.TEXT_SECONDARY)
        }, autostartSwitch), gap)
        root.addView(switchRow(R.string.settings_fake_gps_title, fakeGpsSubTv, fakeGpsSwitch).apply {
            setOnClickListener { showCoordinatePickerDialog() }
        }, gap)
        root.addView(navRow(R.string.settings_theme_title, null, themeValTv) {
            Toast.makeText(context, "${context.getString(R.string.settings_theme_amoled)} (#000000)", Toast.LENGTH_SHORT).show()
        }, gap)
        root.addView(navRow(R.string.settings_language_title, null, langValTv) { showLanguageDialog() }, gap)
        root.addView(navRow(R.string.settings_diagnostics_title, R.string.settings_diagnostics_desc, null) { onDiagnosticsClick?.invoke() }, gap)
        root.addView(navRow(R.string.settings_about_title, R.string.settings_about_summary, null) { onAboutClick?.invoke() }, gap)

        addView(root, LayoutParams(mp, wc))
        render(summary, SettingsStore.load(context), fakeGpsEnabled = false)
    }

    private fun buildPremiumCard() = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL; isClickable = true; isFocusable = true
        minimumHeight = dp(AmoledTheme.MIN_TOUCH_DP); setPadding(dp(14f), dp(14f), dp(14f), dp(14f))
        background = AmoledTheme.cardDrawable(context, AmoledTheme.MINT_DARK_FILL, 0xFF1D4B3E.toInt(), AmoledTheme.CORNER_RADIUS_DP, 1.2f)
        setOnClickListener { openPremiumSheet() }
        addView(LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            addView(txt(16f, AmoledTheme.TEXT_PRIMARY, true).apply { text = context.getString(R.string.settings_premium_title) }, LinearLayout.LayoutParams(0, wc, 1f))
            addView(premiumBadgeTv)
        })
        addView(premiumDevicesTv, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(6f) })
        addView(LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            addView(txt(13.5f, AmoledTheme.MINT, true).apply { text = context.getString(R.string.settings_premium_manage) }, LinearLayout.LayoutParams(0, wc, 1f))
            addView(ImageView(context).apply { setImageDrawable(VectorIconDrawable(AwgIcon.CHEVRON_RIGHT, AmoledTheme.MINT, dp(18f))) })
        }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(10f) })
    }

    private fun navRow(titleRes: Int, descRes: Int?, valueTv: TextView?, showChevron: Boolean = true, onClick: () -> Unit) = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; minimumHeight = dp(AmoledTheme.ROW_HEIGHT_DP)
        background = AmoledTheme.cardDrawable(context); setPadding(dp(14f), dp(10f), dp(14f), dp(10f))
        if (showChevron) { isClickable = true; isFocusable = true; setOnClickListener { onClick() } }
        addView(LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            addView(txt(15f, AmoledTheme.TEXT_PRIMARY, true).apply { text = context.getString(titleRes) })
            if (descRes != null) addView(TextView(context).apply { text = context.getString(descRes); textSize = 12f; setTextColor(AmoledTheme.TEXT_SECONDARY) })
        }, LinearLayout.LayoutParams(0, wc, 1f))
        if (valueTv != null) { addView(Space(context), LinearLayout.LayoutParams(dp(8f), 1)); addView(valueTv) }
        if (showChevron) {
            addView(Space(context), LinearLayout.LayoutParams(dp(6f), 1))
            addView(ImageView(context).apply { setImageDrawable(VectorIconDrawable(AwgIcon.CHEVRON_RIGHT, AmoledTheme.TEXT_SECONDARY, dp(18f))) })
        }
    }

    private fun switchRow(titleRes: Int, subTv: TextView, sw: Switch) = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; minimumHeight = dp(AmoledTheme.ROW_HEIGHT_DP)
        background = AmoledTheme.cardDrawable(context); setPadding(dp(14f), dp(10f), dp(14f), dp(10f))
        addView(LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            addView(txt(15f, AmoledTheme.TEXT_PRIMARY, true).apply { text = context.getString(titleRes) })
            addView(subTv)
        }, LinearLayout.LayoutParams(0, wc, 1f))
        addView(Space(context), LinearLayout.LayoutParams(dp(10f), 1)); addView(sw)
    }

    private fun makeSwitch(onChanged: (Boolean) -> Unit) = AmoledTheme.makeSwitch(context) { checked ->
        if (!updatingUi) onChanged(checked)
    }

    fun openPremiumSheet(prefillKey: String = "") {
        val actions = premiumActions ?: object : PremiumKeySheet.Actions {
            override fun onImportKey(raw: String, callback: (Boolean, String) -> Unit) = callback(false, "gateway_not_configured")
            override fun onRefreshInfo(callback: (Boolean, PremiumSummary?, String) -> Unit) = callback(false, null, "gateway_not_configured")
            override fun onRenewalLink(callback: (Boolean, String) -> Unit) = callback(false, "gateway_not_configured")
            override fun onExportV2Key(callback: (Boolean, String) -> Unit) = callback(false, "gateway_not_configured")
            override fun onExportNativeConf(callback: (Boolean, String) -> Unit) = callback(false, "gateway_not_configured")
            override fun onRevokeNativeConf(callback: (Boolean, String) -> Unit) = callback(false, "gateway_not_configured")
            override fun onRevokeThisDevice(callback: (Boolean, String) -> Unit) = callback(false, "gateway_not_configured")
            override fun onRevokeUuid(uuid: String, callback: (Boolean, String) -> Unit) = callback(false, "gateway_not_configured")
        }
        PremiumKeySheet.show(context, summary, actions, prefillKey = prefillKey) { updated ->
            render(updated, prefs, fakeGpsOn, fakeGpsBind, fakeGpsDenied)
            onPremiumUpdated?.invoke(updated)
        }
    }

    private fun showCoordinatePickerDialog() {
        val favs = dev.awg.suite.geo.FavoritePlacesStore.load(context.filesDir)
        val coordsEt = android.widget.EditText(context).apply {
            hint = context.getString(R.string.settings_fake_gps_coords_hint)
            setTextColor(AmoledTheme.TEXT_PRIMARY); setHintTextColor(AmoledTheme.TEXT_SECONDARY)
        }
        val labelEt = android.widget.EditText(context).apply {
            hint = context.getString(R.string.settings_fake_gps_label_hint)
            setTextColor(AmoledTheme.TEXT_PRIMARY); setHintTextColor(AmoledTheme.TEXT_SECONDARY)
        }
        val ccEt = android.widget.EditText(context).apply {
            hint = context.getString(R.string.settings_fake_gps_country_hint)
            setTextColor(AmoledTheme.TEXT_PRIMARY); setHintTextColor(AmoledTheme.TEXT_SECONDARY)
        }
        lateinit var dlg: AlertDialog
        val wrap = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(16f), dp(16f), dp(16f), dp(12f))
            background = AmoledTheme.cardDrawable(context, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER)
            addView(txt(18f, AmoledTheme.TEXT_PRIMARY, true).apply { text = context.getString(R.string.settings_fake_gps_title) })
            addView(coordsEt); addView(labelEt); addView(ccEt)
            if (favs.isNotEmpty()) {
                val joined = favs.take(5).joinToString(", ") { "${it.label} (${it.country})" }
                addView(txt(12f, AmoledTheme.TEXT_SECONDARY, false).apply {
                    text = context.getString(R.string.settings_fake_gps_saved_prefix, favs.size, joined)
                })
            }
            addView(Button(context).apply {
                text = context.getString(R.string.common_save); isAllCaps = false; textSize = 13.5f; setTextColor(Color.BLACK)
                minimumHeight = dp(AmoledTheme.MIN_TOUCH_DP); minHeight = dp(AmoledTheme.MIN_TOUCH_DP)
                background = AmoledTheme.cardDrawable(context, AmoledTheme.MINT, Color.TRANSPARENT, 10f, 0f)
                setOnClickListener {
                    val pair = dev.awg.suite.geo.FavoritePlacesStore.parseCoordinateInput(coordsEt.text.toString())
                    val cc = ccEt.text.toString().trim().uppercase(java.util.Locale.ROOT).ifEmpty { "NL" }
                    val label = labelEt.text.toString().trim().ifEmpty { context.getString(R.string.settings_fake_gps_custom_label) }
                    val ccValid = cc.length == 2 && cc.all { it in 'A'..'Z' }
                    if (pair == null || !ccValid) {
                        Toast.makeText(context, context.getString(R.string.settings_fake_gps_invalid_input), Toast.LENGTH_SHORT).show()
                    } else {
                        val place = dev.awg.suite.geo.GeoPlace("fav-" + System.currentTimeMillis(), label, pair.first, pair.second, 15.0, 10.0, cc)
                        runCatching { dev.awg.suite.geo.FavoritePlacesStore.upsert(context.filesDir, place) }
                        val res = dev.awg.suite.ctrl.SubCtrlHandler.sharedGeoBinder(context)
                            .bindForPlace(place, dev.awg.suite.ctrl.SubCtrlHandler.loadGeoConfig(context))
                        if (res.applied) {
                            runCatching { dev.awg.suite.ctrl.SubCtrlHandler.sharedUiStore(context).setFakeGpsEnabled(true) }
                            render(summary, prefs, fakeGpsEnabled = true, fakeGpsBinding = "$label (${place.country})", mockDenied = false)
                        }
                        Toast.makeText(context, if (res.applied) "$label (${place.country})" else res.reason, Toast.LENGTH_SHORT).show()
                        dlg.dismiss()
                    }
                }
            }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(10f) })
        }
        dlg = AlertDialog.Builder(context).setView(wrap).create().apply {
            show(); AmoledTheme.disableForceDark(this); window?.setBackgroundDrawable(AmoledTheme.cardDrawable(context, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER))
        }
    }

    private fun showLanguageDialog() {
        val options = listOf("system" to R.string.settings_language_system, "ru" to R.string.settings_language_ru, "en" to R.string.settings_language_en)
        var picked = SettingsStore.normalizeLanguage(prefs.languageCode)
        val grp = RadioGroup(context).apply { orientation = RadioGroup.VERTICAL }
        options.forEach { (code, resId) ->
            grp.addView(RadioButton(context).apply {
                id = View.generateViewId(); text = context.getString(resId); textSize = 15f; setTextColor(AmoledTheme.TEXT_PRIMARY)
                buttonTintList = ColorStateList.valueOf(AmoledTheme.MINT); minimumHeight = dp(AmoledTheme.MIN_TOUCH_DP); isChecked = code == picked
                setOnClickListener { picked = code }
            })
        }
        lateinit var dlg: AlertDialog
        val wrap = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(16f), dp(16f), dp(16f), dp(12f))
            background = AmoledTheme.cardDrawable(context, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER)
            addView(txt(18f, AmoledTheme.TEXT_PRIMARY, true).apply { text = context.getString(R.string.settings_language_title) })
            addView(grp, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(8f) })
            addView(Button(context).apply {
                text = context.getString(R.string.common_save); isAllCaps = false; textSize = 13.5f; setTextColor(Color.BLACK)
                minimumHeight = dp(AmoledTheme.MIN_TOUCH_DP); minHeight = dp(AmoledTheme.MIN_TOUCH_DP)
                background = AmoledTheme.cardDrawable(context, AmoledTheme.MINT, Color.TRANSPARENT, 10f, 0f)
                setOnClickListener {
                    prefs = prefs.copy(languageCode = picked); SettingsStore.save(context, prefs)
                    render(summary, prefs, fakeGpsOn, fakeGpsBind, fakeGpsDenied); onLanguageSelect?.invoke(picked); dlg.dismiss()
                }
            }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(10f) })
        }
        dlg = AlertDialog.Builder(context).setView(wrap).create().apply {
            show(); AmoledTheme.disableForceDark(this); window?.setBackgroundDrawable(AmoledTheme.cardDrawable(context, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER))
        }
    }

    fun render(
        newSummary: PremiumSummary,
        newPrefs: SettingsPrefs = SettingsStore.load(context),
        fakeGpsEnabled: Boolean = fakeGpsOn,
        fakeGpsBinding: String = fakeGpsBind,
        mockDenied: Boolean = false,
    ) {
        summary = newSummary; prefs = newPrefs; fakeGpsOn = fakeGpsEnabled; fakeGpsBind = fakeGpsBinding; fakeGpsDenied = mockDenied
        val (badgeRes, badgeFg, badgeBorder) = when (summary.status) {
            PremiumStatus.ACTIVE -> Triple(R.string.settings_premium_active, AmoledTheme.MINT, AmoledTheme.MINT)
            PremiumStatus.EXPIRING -> Triple(R.string.settings_premium_expiring, AmoledTheme.AMBER, AmoledTheme.AMBER)
            PremiumStatus.EXPIRED -> Triple(R.string.settings_premium_expired, AmoledTheme.RED_ERROR, AmoledTheme.RED_ERROR)
            PremiumStatus.NONE -> Triple(R.string.settings_premium_none, AmoledTheme.TEXT_SECONDARY, 0xFF1D4B3E.toInt())
        }
        premiumBadgeTv.text = context.getString(badgeRes); premiumBadgeTv.setTextColor(badgeFg)
        premiumBadgeTv.background = AmoledTheme.cardDrawable(context, AmoledTheme.BG_BLACK, badgeBorder, 8f, 1f)
        premiumDevicesTv.text = if (summary.hasKey) context.getString(R.string.settings_premium_devices_fmt, summary.activeDevices, summary.maxDevices)
        else context.getString(R.string.premium_mgr_not_connected)
        protocolValTv.text = prefs.protocol.ifBlank { context.getString(R.string.settings_protocol_value) }
        themeValTv.text = prefs.theme.ifBlank { context.getString(R.string.settings_theme_amoled) }
        langValTv.text = context.getString(when (SettingsStore.normalizeLanguage(prefs.languageCode)) {
            "ru" -> R.string.settings_language_ru; "en" -> R.string.settings_language_en; else -> R.string.settings_language_system
        })
        updatingUi = true
        autostartSwitch.isChecked = prefs.autostartEnabled; fakeGpsSwitch.isChecked = fakeGpsOn
        updatingUi = false
        when {
            fakeGpsDenied -> { fakeGpsSubTv.text = context.getString(R.string.settings_fake_gps_denied); fakeGpsSubTv.setTextColor(AmoledTheme.RED_ERROR) }
            fakeGpsOn && fakeGpsBind.isNotBlank() -> { fakeGpsSubTv.text = context.getString(R.string.settings_geo_status, fakeGpsBind); fakeGpsSubTv.setTextColor(AmoledTheme.MINT) }
            fakeGpsOn -> { fakeGpsSubTv.text = context.getString(R.string.settings_fake_gps_desc); fakeGpsSubTv.setTextColor(AmoledTheme.TEXT_SECONDARY) }
            else -> { fakeGpsSubTv.text = context.getString(R.string.settings_fake_gps_hint); fakeGpsSubTv.setTextColor(AmoledTheme.TEXT_SECONDARY) }
        }
    }
}
