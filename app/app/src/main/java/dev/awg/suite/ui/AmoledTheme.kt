package dev.awg.suite.ui

import android.app.AlertDialog
import android.content.Context
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ColorFilter
import android.graphics.Paint
import android.graphics.PixelFormat
import android.graphics.RectF
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.os.LocaleList
import android.util.TypedValue
import android.view.Gravity
import android.widget.Switch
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

    fun wrapLocale(newBase: Context): Context {
        val lang = SettingsStore.load(newBase).languageCode
        if (lang != "ru" && lang != "en") return newBase
        val cfg = Configuration(newBase.resources.configuration).apply { setLocales(LocaleList.forLanguageTags(lang)) }
        return newBase.createConfigurationContext(cfg)
    }

    fun disableForceDark(dlg: AlertDialog): AlertDialog = dlg.apply {
        window?.decorView?.isForceDarkAllowed = false
    }

    fun makeSwitch(context: Context, onChanged: ((Boolean) -> Unit)? = null): Switch = Switch(context).apply {
        trackDrawable = SwitchTrackDrawable(context)
        thumbDrawable = SwitchThumbDrawable(context)
        thumbTintList = null
        trackTintList = null
        switchMinWidth = dp(context, 52f)
        showText = false
        text = ""
        gravity = Gravity.CENTER_VERTICAL
        minimumWidth = dp(context, MIN_TOUCH_DP)
        minimumHeight = dp(context, MIN_TOUCH_DP)
        isForceDarkAllowed = false
        if (onChanged != null) setOnCheckedChangeListener { _, checked -> onChanged(checked) }
    }

    private class SwitchTrackDrawable(ctx: Context) : Drawable() {
        private val wPx = dp(ctx, 52f)
        private val hPx = dp(ctx, 26f)
        private val strokeW = dpF(ctx, 1.5f)
        private val rect = RectF()
        private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
        private val strokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE; strokeWidth = strokeW; color = 0xFF4B5260.toInt()
        }
        private var checked = false
        override fun isStateful(): Boolean = true
        override fun onStateChange(state: IntArray): Boolean {
            val next = android.R.attr.state_checked in state
            if (next == checked) return false
            checked = next; invalidateSelf(); return true
        }
        override fun getIntrinsicWidth(): Int = wPx
        override fun getIntrinsicHeight(): Int = hPx
        override fun draw(canvas: Canvas) {
            val b = bounds; if (b.isEmpty) return
            val cy = b.exactCenterY(); val halfH = hPx * 0.5f; val halfS = strokeW * 0.5f
            rect.set(b.left.toFloat() + halfS, cy - halfH + halfS, b.right.toFloat() - halfS, cy + halfH - halfS)
            val r = rect.height() * 0.5f
            fillPaint.color = if (checked) MINT else 0xFF282C34.toInt()
            canvas.drawRoundRect(rect, r, r, fillPaint)
            if (!checked) canvas.drawRoundRect(rect, r, r, strokePaint)
        }
        override fun setAlpha(alpha: Int) { fillPaint.alpha = alpha; strokePaint.alpha = alpha }
        override fun setColorFilter(cf: ColorFilter?) { fillPaint.colorFilter = cf; strokePaint.colorFilter = cf }
        @Deprecated("Deprecated in Java")
        override fun getOpacity(): Int = PixelFormat.TRANSLUCENT
    }

    private class SwitchThumbDrawable(ctx: Context) : Drawable() {
        private val boxPx = dp(ctx, 26f)
        private val radiusPx = dpF(ctx, 9f)
        private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
        private var checked = false
        override fun isStateful(): Boolean = true
        override fun onStateChange(state: IntArray): Boolean {
            val next = android.R.attr.state_checked in state
            if (next == checked) return false
            checked = next; invalidateSelf(); return true
        }
        override fun getIntrinsicWidth(): Int = boxPx
        override fun getIntrinsicHeight(): Int = boxPx
        override fun draw(canvas: Canvas) {
            val b = bounds; if (b.isEmpty) return
            fillPaint.color = if (checked) 0xFF061510.toInt() else 0xFFE2E6EC.toInt()
            canvas.drawCircle(b.exactCenterX(), b.exactCenterY(), radiusPx, fillPaint)
        }
        override fun setAlpha(alpha: Int) { fillPaint.alpha = alpha }
        override fun setColorFilter(cf: ColorFilter?) { fillPaint.colorFilter = cf }
        @Deprecated("Deprecated in Java")
        override fun getOpacity(): Int = PixelFormat.TRANSLUCENT
    }
}
