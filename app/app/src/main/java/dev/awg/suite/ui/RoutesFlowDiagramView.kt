package dev.awg.suite.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.Typeface
import android.util.TypedValue
import android.view.View
import dev.awg.suite.R

class RoutesFlowDiagramView(context: Context) : View(context) {
    private fun dp(v: Float) = AmoledTheme.dpF(context, v)
    private fun sp(v: Float) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, v, resources.displayMetrics)

    private var vpnSub = context.getString(R.string.routes_flow_protected)
    private var directSub = context.getString(R.string.routes_count_rules, 1)

    private val cardFill = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val cardStroke = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; strokeWidth = dp(1.2f) }
    private val linePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE; strokeWidth = dp(2f); strokeCap = Paint.Cap.ROUND
    }
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val titlePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = AmoledTheme.TEXT_PRIMARY; textSize = sp(13f); typeface = Typeface.DEFAULT_BOLD
    }
    private val subPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = sp(11.5f) }
    private val devPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = AmoledTheme.TEXT_PRIMARY; textSize = sp(12.5f); typeface = Typeface.DEFAULT_BOLD; textAlign = Paint.Align.CENTER
    }
    private val shieldIcon = VectorIconDrawable(AwgIcon.SHIELD_MARK, AmoledTheme.MINT, AmoledTheme.dp(context, 20f))
    private val globeIcon = VectorIconDrawable(AwgIcon.NAV_SERVERS, AmoledTheme.LAVENDER, AmoledTheme.dp(context, 20f))
    private val devRect = RectF(); private val vpnRect = RectF(); private val dirRect = RectF()
    private val phoneRect = RectF(); private val path = Path()
    init { isForceDarkAllowed = false }

    fun render(state: RoutesState) {
        val vpnCnt = state.vpnRulesCount()
        vpnSub = if (vpnCnt > 0) context.getString(R.string.routes_count_rules, vpnCnt)
        else if (state.appMode == AppRouteMode.ALL_VPN) context.getString(R.string.routes_flow_protected)
        else context.getString(R.string.routes_count_rules, 0)
        directSub = context.getString(R.string.routes_count_rules, state.directRulesCount())
        invalidate()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val w = resolveSize(AmoledTheme.dp(context, 320f), widthMeasureSpec)
        val h = resolveSize(AmoledTheme.dp(context, 142f), heightMeasureSpec)
        setMeasuredDimension(w, h)
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat(); val h = height.toFloat()
        if (w <= 0f || h <= 0f) return
        val pad = dp(10f); val gap = dp(10f)
        val devW = dp(112f); val devH = dp(32f); val devTop = dp(8f)
        devRect.set((w - devW) * 0.5f, devTop, (w + devW) * 0.5f, devTop + devH)

        val pillW = ((w - pad * 2f - gap) * 0.5f).coerceAtLeast(dp(80f))
        val pillH = dp(56f); val pillTop = (h - pad - pillH).coerceAtLeast(devRect.bottom + dp(24f))
        vpnRect.set(pad, pillTop, pad + pillW, pillTop + pillH)
        dirRect.set(pad + pillW + gap, pillTop, pad + pillW * 2f + gap, pillTop + pillH)

        drawBranch(canvas, devRect.centerX(), devRect.bottom, vpnRect.centerX(), vpnRect.top, AmoledTheme.MINT)
        drawBranch(canvas, devRect.centerX(), devRect.bottom, dirRect.centerX(), dirRect.top, AmoledTheme.LAVENDER)

        cardFill.color = AmoledTheme.BG_BLACK; cardStroke.color = AmoledTheme.CARD_BORDER
        canvas.drawRoundRect(devRect, dp(16f), dp(16f), cardFill)
        canvas.drawRoundRect(devRect, dp(16f), dp(16f), cardStroke)
        val phL = devRect.left + dp(14f); val phT = devRect.centerY() - dp(7f)
        phoneRect.set(phL, phT, phL + dp(9f), phT + dp(14f))
        cardStroke.color = AmoledTheme.TEXT_SECONDARY
        canvas.drawRoundRect(phoneRect, dp(2f), dp(2f), cardStroke)
        canvas.drawText(context.getString(R.string.routes_flow_device), devRect.centerX() + dp(7f), devRect.centerY() + dp(4.5f), devPaint)

        drawStatusPill(canvas, vpnRect, 0xFF0E2B23.toInt(), AmoledTheme.MINT, shieldIcon, context.getString(R.string.routes_flow_vpn), vpnSub)
        drawStatusPill(canvas, dirRect, 0xFF1A1626.toInt(), AmoledTheme.LAVENDER, globeIcon, context.getString(R.string.routes_flow_direct), directSub)
    }

    private fun drawBranch(canvas: Canvas, sx: Float, sy: Float, ex: Float, ey: Float, color: Int) {
        val midY = (sy + ey) * 0.5f
        path.reset(); path.moveTo(sx, sy); path.cubicTo(sx, midY, ex, midY, ex, ey)
        linePaint.color = color; canvas.drawPath(path, linePaint)
        dotPaint.color = color; canvas.drawCircle(ex, ey, dp(3f), dotPaint)
    }

    private fun drawStatusPill(
        canvas: Canvas, rect: RectF, fillCol: Int, borderCol: Int,
        icon: VectorIconDrawable, title: String, sub: String,
    ) {
        val r = dp(13f)
        cardFill.color = fillCol; cardStroke.color = borderCol
        canvas.drawRoundRect(rect, r, r, cardFill); canvas.drawRoundRect(rect, r, r, cardStroke)
        val icSz = AmoledTheme.dp(context, 20f)
        val icL = (rect.left + dp(10f)).toInt(); val icT = (rect.centerY() - icSz * 0.5f).toInt()
        icon.setBounds(icL, icT, icL + icSz, icT + icSz); icon.draw(canvas)
        val tx = rect.left + dp(36f); val maxTx = (rect.width() - dp(44f)).coerceAtLeast(dp(20f))
        canvas.drawText(ellipsize(title, titlePaint, maxTx), tx, rect.centerY() - dp(3f), titlePaint)
        subPaint.color = borderCol
        canvas.drawText(ellipsize(sub, subPaint, maxTx), tx, rect.centerY() + dp(13f), subPaint)
    }

    private fun ellipsize(txt: String, p: Paint, maxW: Float): String {
        if (p.measureText(txt) <= maxW) return txt
        var end = txt.length
        while (end > 1 && p.measureText(txt, 0, end) > maxW - p.measureText("...")) end--
        return txt.substring(0, end) + "..."
    }
}
