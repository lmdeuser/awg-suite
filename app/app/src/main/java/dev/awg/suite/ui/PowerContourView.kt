package dev.awg.suite.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import android.view.View
import dev.awg.suite.R
import dev.awg.suite.VpnConnectionState
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.roundToInt
import kotlin.math.sin

object PowerContourMath {
    const val ringCount = 10
    private const val twoPi = (2.0 * PI).toFloat()

    fun ringRadius(innerR: Float, outerR: Float, idx: Int): Float {
        if (ringCount <= 1) return innerR
        val t = idx.coerceIn(0, ringCount - 1) / (ringCount - 1).toFloat()
        return innerR + (outerR - innerR) * t
    }

    fun ringAlpha(idx: Int): Float {
        if (ringCount <= 1) return 0f
        val t = idx.coerceIn(0, ringCount - 1) / (ringCount - 1).toFloat()
        return 0.72f * (1f - t) * (1f - t)
    }

    fun ringAlphaAnimated(idx: Int, phase: Float, state: VpnConnectionState): Float {
        val base = ringAlpha(idx)
        return when (state) {
            VpnConnectionState.CONNECTED,
            VpnConnectionState.CONNECTING,
            VpnConnectionState.RECONNECTING -> {
                val freq = if (state == VpnConnectionState.CONNECTED) 1f else 2f
                val ripple = 0.5f + 0.5f * sin(freq * phase - idx * 0.72f)
                (base * (0.48f + 0.78f * ripple)).coerceIn(0f, 1f)
            }
            VpnConnectionState.DISCONNECTED,
            VpnConnectionState.ERROR -> base
        }
    }

    fun wavePoint(cx: Float, cy: Float, baseRadius: Float, theta: Float, phase: Float, ringIndex: Int): Pair<Float, Float> {
        val amp = (baseRadius * 0.088f).coerceAtLeast(1.5f) * (0.62f + 0.068f * ringIndex)
        val wave = 0.52f * sin(3f * theta + phase - ringIndex * 0.62f) +
            0.30f * cos(5f * theta - phase * 2f - ringIndex * 0.48f) +
            0.18f * sin(2f * theta + phase - ringIndex * 0.35f)
        val r = (baseRadius + amp * wave).coerceAtLeast(0f)
        return (cx + r * cos(theta)) to (cy + r * sin(theta))
    }

    fun effectiveAnimationScale(animatorScale: Float, transitionScale: Float, windowScale: Float): Float =
        maxOf(animatorScale, transitionScale, windowScale).coerceAtLeast(0f)

    fun phaseSpeedRadPerSec(state: VpnConnectionState): Float = when (state) {
        VpnConnectionState.CONNECTING, VpnConnectionState.RECONNECTING -> 2.9f
        VpnConnectionState.CONNECTED -> 1.75f
        VpnConnectionState.DISCONNECTED, VpnConnectionState.ERROR -> 0f
    }

    fun advancePhase(currentPhase: Float, dtSec: Float, state: VpnConnectionState): Float {
        val dt = dtSec.coerceIn(0f, 0.08f)
        val next = currentPhase + dt * phaseSpeedRadPerSec(state)
        val wrapped = next % twoPi
        return if (wrapped < 0f) wrapped + twoPi else wrapped
    }

    fun shouldAnimate(animatorScale: Float, freezeMotion: Boolean, state: VpnConnectionState): Boolean =
        !freezeMotion && animatorScale > 0f &&
            (state == VpnConnectionState.CONNECTED || state == VpnConnectionState.CONNECTING || state == VpnConnectionState.RECONNECTING)
}

class PowerContourView(context: Context) : View(context) {
    private var vpnState: VpnConnectionState = VpnConnectionState.DISCONNECTED
    private var freezeMotion: Boolean = false
    private var phase: Float = 0f
    private var animRunning: Boolean = false
    private var lastFrameMs: Long = 0L
    private var cachedAnimScale: Float = 1f
    private var cachedGlowKey: String = ""
    private var cachedDiscKey: String = ""

    private val frameTick = object : Runnable {
        override fun run() {
            if (!animRunning) return
            if (!canAnimateNow()) {
                stopAnimator()
                return
            }
            val now = SystemClock.uptimeMillis()
            val dtSec = if (lastFrameMs > 0L) (now - lastFrameMs) / 1000f else (1f / 60f)
            lastFrameMs = now
            phase = PowerContourMath.advancePhase(phase, dtSec, vpnState)
            invalidate()
            postOnAnimation(this)
        }
    }

    private val ringPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; strokeWidth = AmoledTheme.dpF(context, 1.1f) }
    private val glowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val btnFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val btnRimPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; strokeWidth = AmoledTheme.dpF(context, 1.6f) }
    private val glyphPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = AmoledTheme.TEXT_PRIMARY; style = Paint.Style.STROKE; strokeCap = Paint.Cap.ROUND
    }
    private val ringPath = Path()
    private val arcRect = RectF()

    init {
        isClickable = true; isFocusable = true; isForceDarkAllowed = false
        contentDescription = context.getString(R.string.power_button_cd)
        updateStateDescription()
    }

    fun setState(state: VpnConnectionState) {
        val changed = vpnState != state
        vpnState = state
        if (changed) updateStateDescription()
        syncAnimation()
        if (changed) invalidate()
    }

    fun setFreezeMotion(freeze: Boolean) {
        if (freezeMotion == freeze) {
            syncAnimation()
            return
        }
        freezeMotion = freeze
        if (freeze) phase = 0f
        syncAnimation()
        invalidate()
    }

    override fun onAttachedToWindow() { super.onAttachedToWindow(); refreshAnimScale(); syncAnimation() }
    override fun onDetachedFromWindow() { stopAnimator(); super.onDetachedFromWindow() }
    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        if (visibility != VISIBLE) stopAnimator() else { refreshAnimScale(); syncAnimation() }
    }
    override fun onWindowFocusChanged(hasWindowFocus: Boolean) {
        super.onWindowFocusChanged(hasWindowFocus)
        refreshAnimScale()
        if (!hasWindowFocus) stopAnimator() else syncAnimation()
    }
    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        if (visibility != VISIBLE || !isShown) stopAnimator() else { refreshAnimScale(); syncAnimation() }
    }

    private fun refreshAnimScale() {
        val cr = context.contentResolver
        val a = runCatching { Settings.Global.getFloat(cr, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) }.getOrDefault(1f)
        val t = runCatching { Settings.Global.getFloat(cr, Settings.Global.TRANSITION_ANIMATION_SCALE, 1f) }.getOrDefault(1f)
        val w = runCatching { Settings.Global.getFloat(cr, Settings.Global.WINDOW_ANIMATION_SCALE, 1f) }.getOrDefault(1f)
        cachedAnimScale = PowerContourMath.effectiveAnimationScale(a, t, w)
    }

    private fun canAnimateNow(): Boolean =
        isAttachedToWindow && windowVisibility == VISIBLE && visibility == VISIBLE && isShown && hasWindowFocus() &&
            PowerContourMath.shouldAnimate(cachedAnimScale, freezeMotion, vpnState)

    private fun syncAnimation() {
        if (canAnimateNow()) {
            if (!animRunning) {
                animRunning = true
                lastFrameMs = SystemClock.uptimeMillis()
                postOnAnimation(frameTick)
            }
        } else {
            stopAnimator()
        }
    }

    private fun stopAnimator() {
        animRunning = false
        lastFrameMs = 0L
        removeCallbacks(frameTick)
    }

    private fun updateStateDescription() {
        val statusText = context.getString(when (vpnState) {
            VpnConnectionState.CONNECTED -> R.string.status_connected
            VpnConnectionState.CONNECTING -> R.string.status_connecting
            VpnConnectionState.RECONNECTING -> R.string.status_reconnecting
            VpnConnectionState.DISCONNECTED -> R.string.status_disconnected
            VpnConnectionState.ERROR -> R.string.status_error
        })
        if (Build.VERSION.SDK_INT >= 30) {
            stateDescription = statusText
        }
    }

    override fun onDraw(canvas: Canvas) {
        val w = width.toFloat(); val h = height.toFloat()
        if (w <= 0f || h <= 0f) return
        val cx = w * 0.5f; val cy = h * 0.5f
        val btnR = minOf(w * 0.22f, h * 0.36f).coerceAtLeast(12f)
        val outerR = (minOf(w * 0.52f, h * 0.52f)).coerceAtLeast(btnR + 4f)
        val innerR = btnR * 1.12f
        val accent = AmoledTheme.stateColor(vpnState)
        val glowR = (btnR * 1.95f).coerceAtLeast(1f)
        val glowKey = "$cx:$cy:$glowR:$accent"
        if (glowKey != cachedGlowKey) {
            cachedGlowKey = glowKey
            val glowStart = Color.argb(72, Color.red(accent), Color.green(accent), Color.blue(accent))
            glowPaint.shader = RadialGradient(cx, cy, glowR, glowStart, Color.TRANSPARENT, Shader.TileMode.CLAMP)
        }
        val pulseFactor = if (animRunning) 0.88f + 0.12f * sin(phase) else 1f
        glowPaint.alpha = (255f * pulseFactor).roundToInt().coerceIn(0, 255)
        canvas.drawCircle(cx, cy, glowR, glowPaint)
        for (ringIdx in 0 until PowerContourMath.ringCount) {
            val baseR = PowerContourMath.ringRadius(innerR, outerR, ringIdx)
            ringPaint.color = accent
            val alpha = if (freezeMotion) PowerContourMath.ringAlpha(ringIdx)
            else PowerContourMath.ringAlphaAnimated(ringIdx, phase, vpnState)
            ringPaint.alpha = (alpha * 255f).roundToInt().coerceIn(0, 255)
            ringPath.reset()
            for (s in 0 until 60) {
                val theta = (s * 2.0 * PI / 60).toFloat()
                val (px, py) = PowerContourMath.wavePoint(cx, cy, baseR, theta, phase, ringIdx)
                if (s == 0) ringPath.moveTo(px, py) else ringPath.lineTo(px, py)
            }
            ringPath.close(); canvas.drawPath(ringPath, ringPaint)
        }
        if (vpnState == VpnConnectionState.CONNECTED) {
            val discKey = "$cx:$cy:$btnR"
            if (discKey != cachedDiscKey || btnFillPaint.shader == null) {
                cachedDiscKey = discKey
                btnFillPaint.shader = RadialGradient(cx, cy, btnR, 0xFF70FFE2.toInt(), AmoledTheme.MINT, Shader.TileMode.CLAMP)
            }
            btnFillPaint.color = AmoledTheme.MINT
            canvas.drawCircle(cx, cy, btnR, btnFillPaint)
            btnRimPaint.color = 0xFFB8FFEE.toInt()
            btnRimPaint.alpha = 235
        } else {
            btnFillPaint.shader = null
            btnFillPaint.color = AmoledTheme.CARD_SURFACE
            canvas.drawCircle(cx, cy, btnR, btnFillPaint)
            btnRimPaint.color = accent
            btnRimPaint.alpha = if (vpnState == VpnConnectionState.DISCONNECTED) 160 else 235
        }
        canvas.drawCircle(cx, cy, btnR - btnRimPaint.strokeWidth * 0.5f, btnRimPaint)
        val glyphR = btnR * 0.34f
        glyphPaint.strokeWidth = (btnR * 0.085f).coerceAtLeast(AmoledTheme.dpF(context, 2.5f))
        arcRect.set(cx - glyphR, cy - glyphR, cx + glyphR, cy + glyphR)
        canvas.drawArc(arcRect, -55f, 290f, false, glyphPaint)
        canvas.drawLine(cx, cy - glyphR * 1.18f, cx, cy - glyphR * 0.1f, glyphPaint)
    }
}
