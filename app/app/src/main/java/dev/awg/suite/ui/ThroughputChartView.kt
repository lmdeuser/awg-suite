package dev.awg.suite.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.Shader
import android.view.View
import kotlin.math.PI
import kotlin.math.sin

object ThroughputChartMath {
    const val DEFAULT_PAD_TOP = 8f
    const val DEFAULT_PAD_BOTTOM = 6f

    fun mapSeries(
        samples: List<Float>,
        width: Float = 340f,
        height: Float = 80f,
        padTop: Float = DEFAULT_PAD_TOP,
        padBottom: Float = DEFAULT_PAD_BOTTOM,
        maxValue: Float? = null,
    ): List<Pair<Float, Float>> {
        if (width <= 0f || height <= 0f) return emptyList()
        val baselineY = (height - padBottom).coerceIn(0f, height)
        val topY = padTop.coerceIn(0f, baselineY)
        if (samples.isEmpty()) return listOf(0f to baselineY, width to baselineY)
        val clean = samples.map { if (it.isFinite() && it > 0f) it else 0f }
        val peak = maxValue?.takeIf { it.isFinite() && it > 0f } ?: (clean.maxOrNull() ?: 0f)
        if (clean.size == 1) {
            val y = if (peak <= 0f) baselineY else baselineY - (clean[0] / peak).coerceIn(0f, 1f) * (baselineY - topY)
            return listOf(0f to y, width to y)
        }
        val spanY = baselineY - topY
        val denom = (clean.size - 1).toFloat()
        return clean.mapIndexed { idx, value ->
            val x = width * idx / denom
            val norm = if (peak <= 0f) 0f else (value / peak).coerceIn(0f, 1f)
            x to (baselineY - norm * spanY)
        }
    }

    fun previewDlSeries(): List<Float> = List(24) { i ->
        val t = i / 23f
        (18f + 12f * sin(t * 2.2 * PI).toFloat() + 5f * sin(t * 4.7 * PI + 0.6).toFloat()).coerceAtLeast(2f)
    }

    fun previewUlSeries(): List<Float> = List(24) { i ->
        val t = i / 23f
        (8f + 4.5f * sin(t * 1.9 * PI + 1.1).toFloat() + 2.5f * sin(t * 3.8 * PI).toFloat()).coerceAtLeast(1f)
    }
}

class ThroughputChartView(context: Context) : View(context) {
    private var dlSamples: List<Float> = emptyList()
    private var ulSamples: List<Float> = emptyList()
    private var cachedHeight: Float = -1f

    private val strokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE; strokeWidth = AmoledTheme.dpF(context, 1.8f)
        strokeCap = Paint.Cap.ROUND; strokeJoin = Paint.Join.ROUND
    }
    private val dlFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val ulFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val linePath = Path()
    private val areaPath = Path()

    init {
        setBackgroundColor(AmoledTheme.BG_BLACK)
        isForceDarkAllowed = false
    }

    fun setSeries(dl: List<Float>, ul: List<Float>) {
        if (dlSamples == dl && ulSamples == ul) return
        dlSamples = dl.toList(); ulSamples = ul.toList(); invalidate()
    }

    private fun ensureShaders(height: Float) {
        if (height == cachedHeight || height <= 0f) return
        cachedHeight = height
        dlFillPaint.shader = areaGradient(AmoledTheme.MINT, 74, height)
        ulFillPaint.shader = areaGradient(AmoledTheme.LAVENDER, 56, height)
    }

    private fun areaGradient(color: Int, topAlpha: Int, height: Float): LinearGradient {
        val top = Color.argb(topAlpha, Color.red(color), Color.green(color), Color.blue(color))
        return LinearGradient(0f, 0f, 0f, height, top, Color.TRANSPARENT, Shader.TileMode.CLAMP)
    }

    private fun drawCurve(canvas: Canvas, points: List<Pair<Float, Float>>, baselineY: Float, color: Int, fillPaint: Paint) {
        if (points.size < 2) return
        linePath.reset(); linePath.moveTo(points[0].first, points[0].second)
        for (i in 1 until points.size) {
            val prev = points[i - 1]; val curr = points[i]
            linePath.quadTo(prev.first, prev.second, (prev.first + curr.first) * 0.5f, (prev.second + curr.second) * 0.5f)
        }
        val last = points.last(); linePath.lineTo(last.first, last.second)
        areaPath.set(linePath); areaPath.lineTo(last.first, baselineY); areaPath.lineTo(points.first().first, baselineY); areaPath.close()
        canvas.drawPath(areaPath, fillPaint); strokePaint.color = color; canvas.drawPath(linePath, strokePaint)
    }

    override fun onDraw(canvas: Canvas) {
        val w = width.toFloat(); val h = height.toFloat()
        if (w <= 0f || h <= 0f) return
        ensureShaders(h)
        val padTop = AmoledTheme.dpF(context, 4f); val padBottom = AmoledTheme.dpF(context, 3f)
        val baselineY = (h - padBottom).coerceIn(0f, h)
        val sharedPeak = maxOf(
            dlSamples.filter { it.isFinite() && it > 0f }.maxOrNull() ?: 0f,
            ulSamples.filter { it.isFinite() && it > 0f }.maxOrNull() ?: 0f,
        ).takeIf { it > 0f }
        drawCurve(canvas, ThroughputChartMath.mapSeries(ulSamples, w, h, padTop, padBottom, sharedPeak), baselineY, AmoledTheme.LAVENDER, ulFillPaint)
        drawCurve(canvas, ThroughputChartMath.mapSeries(dlSamples, w, h, padTop, padBottom, sharedPeak), baselineY, AmoledTheme.MINT, dlFillPaint)
    }
}
