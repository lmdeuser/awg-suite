package dev.awg.suite.ui

import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.drawable.GradientDrawable
import kotlin.math.cos
import kotlin.math.sin

enum class AwgIcon {
    LOGO_A, SHIELD_MARK, OVERFLOW_DOTS, POWER, BACK, REFRESH, SEARCH,
    STAR_OUTLINE, STAR_FILLED, CHECK_CIRCLE, CHEVRON_RIGHT, ARROW_DOWN, ARROW_UP,
    NAV_HOME, NAV_SERVERS, NAV_ROUTES, NAV_PROTECTION, NAV_SETTINGS,
}

sealed interface FlagKind {
    data class HorizontalStripes(val colors: List<Int>) : FlagKind
    data class VerticalStripes(val colors: List<Int>) : FlagKind
    data class Cross(val bg: Int, val fg: Int, val nordic: Boolean = true) : FlagKind
    data class SwissCross(val bg: Int, val fg: Int) : FlagKind
    data class Disc(val bg: Int, val fg: Int) : FlagKind
    data class CantonStripes(val stripeA: Int, val stripeB: Int, val canton: Int) : FlagKind
    data class UnionCross(val bg: Int) : FlagKind
}

object FlagPalette {
    private fun h(vararg c: Long) = FlagKind.HorizontalStripes(c.map { it.toInt() })
    private fun v(vararg c: Long) = FlagKind.VerticalStripes(c.map { it.toInt() })
    private fun cr(bg: Long, fg: Long) = FlagKind.Cross(bg.toInt(), fg.toInt(), true)
    private fun sw(bg: Long, fg: Long) = FlagKind.SwissCross(bg.toInt(), fg.toInt())
    private fun ds(bg: Long, fg: Long) = FlagKind.Disc(bg.toInt(), fg.toInt())
    private fun cs(a: Long, b: Long, c: Long) = FlagKind.CantonStripes(a.toInt(), b.toInt(), c.toInt())
    private fun un(bg: Long) = FlagKind.UnionCross(bg.toInt())

    val recipes: Map<String, FlagKind> = mapOf(
        "NL" to h(0xFFAE1C28, 0xFFFFFFFF, 0xFF21468B), "DE" to h(0xFF000000, 0xFFDD0000, 0xFFFFCE00), "FI" to cr(0xFFFFFFFF, 0xFF003580), "SE" to cr(0xFF006AA7, 0xFFFECC00),
        "PL" to h(0xFFFFFFFF, 0xFFDC143C), "FR" to v(0xFF0055A4, 0xFFFFFFFF, 0xFFEF4135), "CH" to sw(0xFFFF0000, 0xFFFFFFFF), "US" to cs(0xFFB22234, 0xFFFFFFFF, 0xFF3C3B6E),
        "GB" to un(0xFF012169), "CA" to v(0xFFFF0000, 0xFFFFFFFF, 0xFFFF0000), "JP" to ds(0xFFFFFFFF, 0xFFBC002D), "SG" to h(0xFFEF3340, 0xFFFFFFFF),
        "AU" to un(0xFF00008B), "AT" to h(0xFFED2939, 0xFFFFFFFF, 0xFFED2939), "BE" to v(0xFF000000, 0xFFFDDA24, 0xFFEF3340), "BG" to h(0xFFFFFFFF, 0xFF00966E, 0xFFD62612),
        "BR" to ds(0xFF009C3B, 0xFFFFDF00), "CZ" to h(0xFFFFFFFF, 0xFFD7141A), "DK" to cr(0xFFC60C30, 0xFFFFFFFF), "EE" to h(0xFF0072CE, 0xFF000000, 0xFFFFFFFF),
        "ES" to h(0xFFAA151B, 0xFFF1BF00, 0xFFAA151B), "GR" to cs(0xFF0D5EAF, 0xFFFFFFFF, 0xFF0D5EAF), "HK" to ds(0xFFDE2910, 0xFFFFFFFF), "HR" to h(0xFFFF0000, 0xFFFFFFFF, 0xFF171796),
        "HU" to h(0xFFCD2A3E, 0xFFFFFFFF, 0xFF436F4D), "IE" to v(0xFF169B62, 0xFFFFFFFF, 0xFFFF883E), "IL" to h(0xFFFFFFFF, 0xFF0038B8, 0xFFFFFFFF), "IN" to h(0xFFFF9933, 0xFFFFFFFF, 0xFF138808),
        "IS" to cr(0xFF02529C, 0xFFDC1E35), "IT" to v(0xFF009246, 0xFFFFFFFF, 0xFFCE2B37), "KR" to ds(0xFFFFFFFF, 0xFFCD2E3A), "LT" to h(0xFFFDB913, 0xFF006A44, 0xFFC1272D),
        "LU" to h(0xFFED2939, 0xFFFFFFFF, 0xFF00A1DE), "LV" to h(0xFF9E3039, 0xFFFFFFFF, 0xFF9E3039), "MD" to v(0xFF0046AE, 0xFFFFD200, 0xFFCC092F), "MX" to v(0xFF006847, 0xFFFFFFFF, 0xFFCE1126),
        "MY" to cs(0xFFCC0001, 0xFFFFFFFF, 0xFF010066), "NO" to cr(0xFFBA0C2F, 0xFF00205B), "NZ" to un(0xFF00247D), "PT" to v(0xFF006600, 0xFFFF0000),
        "RO" to v(0xFF002B7F, 0xFFFCD116, 0xFFCE1126), "RS" to h(0xFFC6363C, 0xFF0C4076, 0xFFFFFFFF), "RU" to h(0xFFFFFFFF, 0xFF0039A6, 0xFFD52B1E), "SK" to h(0xFFFFFFFF, 0xFF0B4EA2, 0xFFEE1C25),
        "TH" to h(0xFFA51931, 0xFFFFFFFF, 0xFF2D2A4A, 0xFFFFFFFF, 0xFFA51931), "TR" to ds(0xFFE30A17, 0xFFFFFFFF), "TW" to cs(0xFFFE0000, 0xFFFE0000, 0xFF000095), "UA" to h(0xFF005BBB, 0xFFFFD500),
        "AE" to h(0xFF00732F, 0xFFFFFFFF, 0xFF000000), "AR" to h(0xFF74ACDF, 0xFFFFFFFF, 0xFF74ACDF), "CL" to cs(0xFFFFFFFF, 0xFFD52B1E, 0xFF0039A6), "CO" to h(0xFFFCD116, 0xFF003893, 0xFFCE1126),
        "AZ" to h(0xFF00B5E2, 0xFFEF3340, 0xFF509E2F), "KZ" to ds(0xFF00AFCA, 0xFFFEC50C), "AM" to h(0xFFD90012, 0xFF0033A0, 0xFFF2A800), "GE" to cr(0xFFFFFFFF, 0xFFFF0000),
        "CY" to ds(0xFFFFFFFF, 0xFFD57800), "AL" to ds(0xFFE41E20, 0xFF000000), "MK" to ds(0xFFD20000, 0xFFFFE600), "ME" to ds(0xFFC40308, 0xFFD4AF37),
        "BA" to v(0xFF002395, 0xFFFECB00, 0xFF002395), "SI" to h(0xFFFFFFFF, 0xFF005DA4, 0xFFED1C24),
    )

    fun recipeFor(countryCode: String): FlagKind {
        val code = countryCode.trim().uppercase()
        recipes[code]?.let { return it }
        val head = code.substringBefore('-').substringBefore('_')
        if (head.length == 2) recipes[head]?.let { return it }
        val hash = code.fold(17) { acc, ch -> acc * 31 + ch.code } and 0xFFFFFF
        return FlagKind.HorizontalStripes(listOf(0xFF263238.toInt(), (0xFF000000L or hash.toLong()).toInt()))
    }
}

class VectorIconDrawable(
    private val icon: AwgIcon,
    private val tint: Int,
    private val sizePx: Int,
) : GradientDrawable() {
    private val stroke = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = tint; style = Paint.Style.STROKE; strokeWidth = 1.85f
        strokeCap = Paint.Cap.ROUND; strokeJoin = Paint.Join.ROUND
    }
    private val fill = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = tint; style = Paint.Style.FILL }
    private val path = Path()
    private val arcRect = RectF()

    override fun getIntrinsicWidth(): Int = sizePx
    override fun getIntrinsicHeight(): Int = sizePx
    override fun setAlpha(alpha: Int) { stroke.alpha = alpha; fill.alpha = alpha; invalidateSelf() }

    private fun trace(canvas: Canvas, paint: Paint, close: Boolean, vararg xy: Float) {
        path.reset(); path.moveTo(xy[0], xy[1])
        for (i in 2 until xy.size step 2) path.lineTo(xy[i], xy[i + 1])
        if (close) path.close(); canvas.drawPath(path, paint)
    }

    override fun draw(canvas: Canvas) {
        val b = bounds
        val w = (if (b.width() > 0) b.width() else sizePx).toFloat()
        val h = (if (b.height() > 0) b.height() else sizePx).toFloat()
        canvas.save(); canvas.translate(b.left.toFloat(), b.top.toFloat()); canvas.scale(w / 24f, h / 24f)
        when (icon) {
            AwgIcon.LOGO_A -> { trace(canvas, fill, true, 12f, 2f, 22f, 21f, 17f, 21f, 12f, 10.5f, 7f, 21f, 2f, 21f); canvas.drawLine(9.5f, 17f, 14.5f, 17f, stroke) }
            AwgIcon.SHIELD_MARK, AwgIcon.NAV_PROTECTION -> {
                path.reset(); path.moveTo(12f, 2.5f); path.lineTo(20f, 5.8f); path.lineTo(20f, 12.2f); path.quadTo(20f, 18.2f, 12f, 21.5f)
                path.quadTo(4f, 18.2f, 4f, 12.2f); path.lineTo(4f, 5.8f); path.close(); canvas.drawPath(path, stroke)
                trace(canvas, stroke, false, 8.5f, 12.3f, 11f, 14.8f, 15.8f, 9.6f)
            }
            AwgIcon.OVERFLOW_DOTS -> for (y in floatArrayOf(6f, 12f, 18f)) canvas.drawCircle(12f, y, 1.7f, fill)
            AwgIcon.POWER -> { arcRect.set(4.5f, 4.5f, 19.5f, 19.5f); canvas.drawArc(arcRect, -55f, 290f, false, stroke); canvas.drawLine(12f, 3.2f, 12f, 11.5f, stroke) }
            AwgIcon.BACK -> trace(canvas, stroke, false, 15f, 5f, 8f, 12f, 15f, 19f)
            AwgIcon.REFRESH -> { arcRect.set(4.5f, 4.5f, 19.5f, 19.5f); canvas.drawArc(arcRect, -60f, 285f, false, stroke); trace(canvas, stroke, false, 16.5f, 4f, 19.5f, 7f, 15.5f, 8.2f) }
            AwgIcon.SEARCH -> { canvas.drawCircle(10.5f, 10.5f, 6f, stroke); canvas.drawLine(15f, 15f, 20f, 20f, stroke) }
            AwgIcon.STAR_OUTLINE, AwgIcon.STAR_FILLED -> {
                path.reset()
                for (i in 0 until 10) {
                    val r = if (i % 2 == 0) 9.2f else 4.2f; val a = Math.toRadians((i * 36 - 90).toDouble())
                    val px = (12f + r * cos(a)).toFloat(); val py = (12f + r * sin(a)).toFloat()
                    if (i == 0) path.moveTo(px, py) else path.lineTo(px, py)
                }
                path.close(); canvas.drawPath(path, if (icon == AwgIcon.STAR_FILLED) fill else stroke)
            }
            AwgIcon.CHECK_CIRCLE -> { canvas.drawCircle(12f, 12f, 9.5f, fill); stroke.color = Color.BLACK; trace(canvas, stroke, false, 8f, 12.2f, 10.8f, 15f, 16.2f, 9.2f); stroke.color = tint }
            AwgIcon.CHEVRON_RIGHT -> trace(canvas, stroke, false, 9.5f, 6f, 15.5f, 12f, 9.5f, 18f)
            AwgIcon.ARROW_DOWN -> { canvas.drawLine(12f, 4f, 12f, 19f, stroke); trace(canvas, stroke, false, 7f, 14f, 12f, 19f, 17f, 14f) }
            AwgIcon.ARROW_UP -> { canvas.drawLine(12f, 20f, 12f, 5f, stroke); trace(canvas, stroke, false, 7f, 10f, 12f, 5f, 17f, 10f) }
            AwgIcon.NAV_HOME -> trace(canvas, stroke, true, 3.5f, 10.5f, 12f, 3.5f, 20.5f, 10.5f, 20.5f, 20f, 14.5f, 20f, 14.5f, 14f, 9.5f, 14f, 9.5f, 20f, 3.5f, 20f)
            AwgIcon.NAV_SERVERS -> { canvas.drawCircle(12f, 12f, 9f, stroke); canvas.drawLine(3.2f, 12f, 20.8f, 12f, stroke); arcRect.set(7.5f, 3f, 16.5f, 21f); canvas.drawOval(arcRect, stroke) }
            AwgIcon.NAV_ROUTES -> {
                canvas.drawLine(4f, 8.5f, 19f, 8.5f, stroke); trace(canvas, stroke, false, 15.5f, 5.5f, 19f, 8.5f, 15.5f, 11.5f)
                canvas.drawLine(20f, 15.5f, 5f, 15.5f, stroke); trace(canvas, stroke, false, 8.5f, 12.5f, 5f, 15.5f, 8.5f, 18.5f)
            }
            AwgIcon.NAV_SETTINGS -> {
                canvas.drawCircle(12f, 12f, 3.2f, stroke); canvas.drawCircle(12f, 12f, 7.6f, stroke)
                for (i in 0 until 8) {
                    val a = Math.toRadians(i * 45.0)
                    canvas.drawLine((12f + 7.4f * cos(a)).toFloat(), (12f + 7.4f * sin(a)).toFloat(), (12f + 9.8f * cos(a)).toFloat(), (12f + 9.8f * sin(a)).toFloat(), stroke)
                }
            }
        }
        canvas.restore()
    }
}

class CircularFlagDrawable(countryCode: String, private val sizePx: Int) : GradientDrawable() {
    private val recipe = FlagPalette.recipeFor(countryCode)
    private val fill = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val rim = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0x33FFFFFF; style = Paint.Style.STROKE; strokeWidth = (sizePx / 28f).coerceAtLeast(1f)
    }
    private val clip = Path()

    override fun getIntrinsicWidth(): Int = sizePx
    override fun getIntrinsicHeight(): Int = sizePx

    override fun draw(canvas: Canvas) {
        val b = bounds; val l = b.left.toFloat(); val t = b.top.toFloat()
        val w = (if (b.width() > 0) b.width() else sizePx).toFloat(); val h = (if (b.height() > 0) b.height() else sizePx).toFloat()
        val cx = l + w * 0.5f; val cy = t + h * 0.5f; val r = minOf(w, h) * 0.5f
        clip.reset(); clip.addCircle(cx, cy, r, Path.Direction.CW); canvas.save(); canvas.clipPath(clip)
        fun box(x0: Float, y0: Float, x1: Float, y1: Float, c: Int) { fill.color = c; canvas.drawRect(x0, y0, x1, y1, fill) }
        when (recipe) {
            is FlagKind.HorizontalStripes -> recipe.colors.forEachIndexed { i, c -> box(l, t + h * i / recipe.colors.size, l + w, t + h * (i + 1) / recipe.colors.size, c) }
            is FlagKind.VerticalStripes -> recipe.colors.forEachIndexed { i, c -> box(l + w * i / recipe.colors.size, t, l + w * (i + 1) / recipe.colors.size, t + h, c) }
            is FlagKind.Cross -> {
                box(l, t, l + w, t + h, recipe.bg); val x = if (recipe.nordic) l + w * 0.36f else cx
                box(x - w * 0.1f, t, x + w * 0.1f, t + h, recipe.fg); box(l, cy - h * 0.1f, l + w, cy + h * 0.1f, recipe.fg)
            }
            is FlagKind.SwissCross -> {
                box(l, t, l + w, t + h, recipe.bg)
                box(cx - w * 0.1f, t + h * 0.22f, cx + w * 0.1f, t + h * 0.78f, recipe.fg); box(l + w * 0.22f, cy - h * 0.1f, l + w * 0.78f, cy + h * 0.1f, recipe.fg)
            }
            is FlagKind.Disc -> { box(l, t, l + w, t + h, recipe.bg); fill.color = recipe.fg; canvas.drawCircle(cx, cy, r * 0.56f, fill) }
            is FlagKind.CantonStripes -> {
                for (i in 0 until 7) box(l, t + h * i / 7f, l + w, t + h * (i + 1) / 7f, if (i % 2 == 0) recipe.stripeA else recipe.stripeB)
                box(l, t, l + w * 0.48f, t + h * 0.54f, recipe.canton)
            }
            is FlagKind.UnionCross -> {
                box(l, t, l + w, t + h, recipe.bg)
                box(cx - w * 0.13f, t, cx + w * 0.13f, t + h, Color.WHITE); box(l, cy - h * 0.13f, l + w, cy + h * 0.13f, Color.WHITE)
                box(cx - w * 0.07f, t, cx + w * 0.07f, t + h, 0xFFC8102E.toInt()); box(l, cy - h * 0.07f, l + w, cy + h * 0.07f, 0xFFC8102E.toInt())
            }
        }
        canvas.restore()
        canvas.drawCircle(cx, cy, (r - rim.strokeWidth * 0.5f).coerceAtLeast(1f), rim)
    }
}
