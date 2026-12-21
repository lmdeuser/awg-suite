package dev.awg.suite.ui

import android.content.Context
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import dev.awg.suite.VpnConnectionState
import kotlin.math.roundToInt

object AmoledTheme {
    const val BG_BLACK = 0xFF000000.toInt()
    const val CARD_SURFACE = 0xFF141517.toInt()
    const val CARD_BORDER = 0xFF23262B.toInt()
    const val DIVIDER = 0xFF1E2024.toInt()
    const val MINT = 0xFF47F7BE.toInt()
    const val MINT_DARK_FILL = 0xFF0E2B23.toInt()
    const val MINT_GLOW = 0x3347F7BE
    const val LAVENDER = 0xFFC5B3FF.toInt()
    const val TEXT_PRIMARY = 0xFFFFFFFF.toInt()
    const val TEXT_SECONDARY = 0xFF9AA0A6.toInt()
    const val AMBER = 0xFFFFB74D.toInt()
    const val RED_ERROR = 0xFFFF5A5F.toInt()
    const val GRAY_IDLE = 0xFF6B7280.toInt()

    const val SIDE_INSET_DP = 14f
    const val TITLE_TOP_DP = 50f
    const val ROW_HEIGHT_DP = 54f
    const val ROW_GAP_DP = 4f
    const val CORNER_RADIUS_DP = 13f
    const val MIN_TOUCH_DP = 48f
    const val NAV_HEIGHT_DP = 64f

    fun dp(context: Context, dpValue: Float): Int = dpF(context, dpValue).roundToInt()

    fun dpF(context: Context, dpValue: Float): Float =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, dpValue, context.resources.displayMetrics)

    fun stateColor(state: VpnConnectionState): Int = when (state) {
        VpnConnectionState.CONNECTED -> MINT
        VpnConnectionState.CONNECTING,
        VpnConnectionState.RECONNECTING,
        -> AMBER
        VpnConnectionState.ERROR -> RED_ERROR
        VpnConnectionState.DISCONNECTED -> GRAY_IDLE
    }

    fun cardDrawable(
        context: Context,
        bgColor: Int = CARD_SURFACE,
        borderColor: Int = CARD_BORDER,
        cornerDp: Float = CORNER_RADIUS_DP,
        strokeDp: Float = 1f,
    ): GradientDrawable = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        setColor(bgColor)
        cornerRadius = dpF(context, cornerDp)
        val strokePx = if (strokeDp > 0f) dp(context, strokeDp).coerceAtLeast(1) else 0
        if (strokePx > 0 && borderColor != Color.TRANSPARENT) {
            setStroke(strokePx, borderColor)
        }
    }
}
