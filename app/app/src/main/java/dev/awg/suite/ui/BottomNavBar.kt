package dev.awg.suite.ui

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.Space
import android.widget.TextView
import dev.awg.suite.R

enum class MainTab(val icon: AwgIcon, val labelRes: Int) {
    HOME(AwgIcon.NAV_HOME, R.string.nav_home),
    SERVERS(AwgIcon.NAV_SERVERS, R.string.nav_servers),
    ROUTES(AwgIcon.NAV_ROUTES, R.string.nav_routes),
    PROTECTION(AwgIcon.NAV_PROTECTION, R.string.nav_protection),
    SETTINGS(AwgIcon.NAV_SETTINGS, R.string.nav_settings),
}

class BottomNavState {
    var selectedTab: MainTab = MainTab.HOME
        private set
    private val scrollOffsets = LinkedHashMap<MainTab, Int>()

    fun select(tab: MainTab) { selectedTab = tab }
    fun isActive(tab: MainTab): Boolean = selectedTab == tab
    fun saveScroll(tab: MainTab, y: Int) { scrollOffsets[tab] = y.coerceAtLeast(0) }
    fun scrollFor(tab: MainTab): Int = scrollOffsets[tab] ?: 0

    companion object {
        fun milestoneCitation(@Suppress("UNUSED_PARAMETER") tab: MainTab): String = ""
    }
}

class BottomNavBar(context: Context) : LinearLayout(context) {
    var onSelectTab: ((MainTab) -> Unit)? = null
    private var selected: MainTab = MainTab.HOME
    private val itemViews = LinkedHashMap<MainTab, Triple<LinearLayout, ImageView, TextView>>()
    private fun dp(v: Float): Int = AmoledTheme.dp(context, v)

    init {
        orientation = VERTICAL; setBackgroundColor(AmoledTheme.BG_BLACK); minimumHeight = dp(AmoledTheme.NAV_HEIGHT_DP)
        val mp = ViewGroup.LayoutParams.MATCH_PARENT; val wc = ViewGroup.LayoutParams.WRAP_CONTENT
        addView(View(context).apply { setBackgroundColor(AmoledTheme.DIVIDER) }, LayoutParams(mp, dp(1f).coerceAtLeast(1)))
        val row = LinearLayout(context).apply {
            orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; setBackgroundColor(AmoledTheme.BG_BLACK); setPadding(dp(4f), dp(4f), dp(4f), dp(4f))
        }
        MainTab.values().forEach { tab ->
            val iconView = ImageView(context)
            val labelView = TextView(context).apply {
                text = context.getString(tab.labelRes); textSize = 10.5f; maxLines = 1; ellipsize = TextUtils.TruncateAt.END; gravity = Gravity.CENTER
            }
            val item = LinearLayout(context).apply {
                orientation = VERTICAL; gravity = Gravity.CENTER; minimumHeight = dp(48f); isClickable = true; isFocusable = true
                contentDescription = context.getString(tab.labelRes); setPadding(dp(4f), dp(4f), dp(4f), dp(4f)); setOnClickListener { onSelectTab?.invoke(tab) }
                addView(iconView, LayoutParams(dp(20f), dp(20f))); addView(Space(context), LayoutParams(1, dp(3f))); addView(labelView, LayoutParams(wc, wc))
            }
            itemViews[tab] = Triple(item, iconView, labelView); row.addView(item, LayoutParams(0, mp, 1f))
        }
        addView(row, LayoutParams(mp, dp(AmoledTheme.NAV_HEIGHT_DP - 1f))); setSelectedTab(MainTab.HOME)
    }

    fun setSelectedTab(tab: MainTab) {
        selected = tab
        itemViews.forEach { (entryTab, triple) ->
            val (container, iconView, labelView) = triple; val active = entryTab == selected
            val tint = if (active) AmoledTheme.MINT else AmoledTheme.TEXT_SECONDARY
            container.isSelected = active
            container.background = if (active) AmoledTheme.cardDrawable(context, AmoledTheme.MINT_DARK_FILL, Color.TRANSPARENT, 12f, 0f) else null
            iconView.setImageDrawable(VectorIconDrawable(entryTab.icon, tint, dp(20f)))
            labelView.setTextColor(tint); labelView.typeface = if (active) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
        }
    }
}
