package dev.awg.suite.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.util.TypedValue
import android.view.View

class HourlyBlockChartView(context: Context) : View(context) {
    private var counts: List<Long> = List(24) { 0L }

    private val activePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = AmoledTheme.MINT
        style = Paint.Style.FILL
    }
    private val idlePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = AmoledTheme.CARD_BORDER
        style = Paint.Style.FILL
    }
    private val gridPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = AmoledTheme.DIVIDER
        style = Paint.Style.STROKE
        strokeWidth = AmoledTheme.dpF(context, 1f)
    }
    private val labelPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = AmoledTheme.TEXT_SECONDARY
        textSize = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 9.5f, context.resources.displayMetrics)
    }
    private val barRect = RectF()
    init { isForceDarkAllowed = false }

    fun setHourlyBlocked(hourly: List<Long>) {
        val next = List(24) { idx -> hourly.getOrElse(idx) { 0L }.coerceAtLeast(0L) }
        if (next == counts) return
        counts = next
        invalidate()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val desiredH = AmoledTheme.dp(context, 96f)
        val w = resolveSize(suggestedMinimumWidth, widthMeasureSpec)
        val h = resolveSize(desiredH, heightMeasureSpec)
        setMeasuredDimension(w, h)
    }

    override fun onDraw(canvas: Canvas) {
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        val leftAxisW = AmoledTheme.dpF(context, 28f)
        val axisTextX = leftAxisW - AmoledTheme.dpF(context, 5f)
        val chartW = (w - leftAxisW).coerceAtLeast(AmoledTheme.dpF(context, 24f))
        val labelH = AmoledTheme.dpF(context, 15f)
        val topPad = AmoledTheme.dpF(context, 8f)
        val gap = AmoledTheme.dpF(context, 4f)
        val bottomY = (h - labelH - gap).coerceAtLeast(topPad + 2f)
        val maxBarH = (bottomY - topPad).coerceAtLeast(2f)
        val midY = topPad + maxBarH * 0.5f
        val zeroBarH = AmoledTheme.dpF(context, 3f).coerceAtMost(maxBarH)
        val minActiveH = AmoledTheme.dpF(context, 5f).coerceAtMost(maxBarH)

        val maxCount = counts.maxOrNull() ?: 0L
        val yTop = if (maxCount > 300L) ((maxCount + 1L) / 2L) * 2L else 300L

        canvas.drawLine(leftAxisW, topPad, w, topPad, gridPaint)
        canvas.drawLine(leftAxisW, midY, w, midY, gridPaint)
        canvas.drawLine(leftAxisW, bottomY, w, bottomY, gridPaint)

        val fm = labelPaint.fontMetrics
        val vOffset = -(fm.ascent + fm.descent) * 0.5f
        labelPaint.textAlign = Paint.Align.RIGHT
        canvas.drawText(yTop.toString(), axisTextX, topPad + vOffset, labelPaint)
        canvas.drawText((yTop / 2L).toString(), axisTextX, midY + vOffset, labelPaint)
        canvas.drawText("0", axisTextX, bottomY + vOffset, labelPaint)

        val slotW = chartW / 24f
        val barW = (slotW * 0.62f).coerceAtLeast(AmoledTheme.dpF(context, 2f))
        val radius = (barW * 0.4f).coerceAtMost(AmoledTheme.dpF(context, 4f))

        for (hour in 0 until 24) {
            val value = counts[hour]
            val barH = if (value <= 0L) {
                zeroBarH
            } else {
                ((value.toFloat() / yTop.toFloat()) * maxBarH).coerceIn(minActiveH, maxBarH)
            }
            val cx = leftAxisW + slotW * (hour + 0.5f)
            barRect.set(cx - barW * 0.5f, bottomY - barH, cx + barW * 0.5f, bottomY)
            canvas.drawRoundRect(barRect, radius, radius, if (value > 0L) activePaint else idlePaint)
        }

        val textY = h - AmoledTheme.dpF(context, 2f)
        labelPaint.textAlign = Paint.Align.CENTER
        for (hour in 0 until 24 step 3) {
            val cx = leftAxisW + slotW * (hour + 0.5f)
            val label = if (hour < 10) "0$hour" else "$hour"
            canvas.drawText(label, cx, textY, labelPaint)
        }
    }
}
