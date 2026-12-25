package dev.awg.suite.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.view.View

/**
 * Minimal dependency-free ISO/IEC 18004 QR Code encoder (byte mode, ECC Level L, versions 1..30)
 * and Android Canvas renderer for sharing Premium keys and Self-Hosted peer URIs.
 */
object QrEncoder {
    private data class Spec(val ver: Int, val g1: Int, val d1: Int, val g2: Int, val d2: Int, val ecc: Int, val align: IntArray)

    private val SPECS = arrayOf(
        Spec(1, 1, 19, 0, 0, 7, intArrayOf()),
        Spec(2, 1, 34, 0, 0, 10, intArrayOf(6, 18)),
        Spec(3, 1, 55, 0, 0, 15, intArrayOf(6, 22)),
        Spec(4, 1, 80, 0, 0, 20, intArrayOf(6, 26)),
        Spec(5, 1, 108, 0, 0, 26, intArrayOf(6, 30)),
        Spec(6, 2, 68, 0, 0, 18, intArrayOf(6, 34)),
        Spec(7, 2, 78, 0, 0, 20, intArrayOf(6, 22, 38)),
        Spec(8, 2, 97, 0, 0, 24, intArrayOf(6, 24, 42)),
        Spec(9, 2, 116, 0, 0, 30, intArrayOf(6, 26, 46)),
        Spec(10, 2, 68, 2, 69, 18, intArrayOf(6, 28, 50)),
        Spec(11, 4, 81, 0, 0, 20, intArrayOf(6, 30, 54)),
        Spec(12, 2, 92, 2, 93, 24, intArrayOf(6, 32, 58)),
        Spec(13, 4, 107, 0, 0, 26, intArrayOf(6, 34, 62)),
        Spec(14, 3, 115, 1, 116, 30, intArrayOf(6, 26, 46, 66)),
        Spec(15, 5, 87, 1, 88, 22, intArrayOf(6, 26, 48, 70)),
        Spec(16, 5, 98, 1, 99, 24, intArrayOf(6, 26, 50, 74)),
        Spec(17, 1, 107, 5, 108, 28, intArrayOf(6, 30, 54, 78)),
        Spec(18, 5, 120, 1, 121, 30, intArrayOf(6, 30, 56, 82)),
        Spec(19, 3, 113, 4, 114, 28, intArrayOf(6, 30, 58, 86)),
        Spec(20, 3, 107, 5, 108, 28, intArrayOf(6, 34, 62, 90)),
        Spec(21, 4, 116, 4, 117, 28, intArrayOf(6, 28, 50, 72, 94)),
        Spec(22, 2, 111, 7, 112, 28, intArrayOf(6, 26, 50, 74, 98)),
        Spec(23, 4, 121, 5, 122, 30, intArrayOf(6, 30, 54, 78, 102)),
        Spec(24, 6, 117, 4, 118, 30, intArrayOf(6, 28, 54, 80, 106)),
        Spec(25, 8, 106, 4, 107, 26, intArrayOf(6, 32, 58, 84, 110)),
        Spec(26, 10, 114, 2, 115, 28, intArrayOf(6, 30, 58, 86, 114)),
        Spec(27, 8, 122, 4, 123, 30, intArrayOf(6, 34, 62, 90, 118)),
        Spec(28, 3, 117, 10, 118, 30, intArrayOf(6, 26, 50, 74, 98, 122)),
        Spec(29, 7, 116, 7, 117, 30, intArrayOf(6, 30, 54, 78, 102, 126)),
        Spec(30, 5, 115, 10, 116, 30, intArrayOf(6, 26, 52, 78, 104, 130)),
    )

    private val EXP = IntArray(512)
    private val LOG = IntArray(256)

    init {
        var x = 1
        for (i in 0 until 255) {
            EXP[i] = x
            LOG[x] = i
            x = x shl 1
            if ((x and 0x100) != 0) x = x xor 0x11D
        }
        for (i in 255 until 512) EXP[i] = EXP[i - 255]
    }

    private fun gfMul(a: Int, b: Int): Int = if (a == 0 || b == 0) 0 else EXP[LOG[a] + LOG[b]]

    private fun rsGenPoly(deg: Int): IntArray {
        var poly = intArrayOf(1)
        for (i in 0 until deg) {
            val next = IntArray(poly.size + 1)
            val root = EXP[i]
            for (j in poly.indices) {
                next[j] = next[j] xor poly[j]
                next[j + 1] = next[j + 1] xor gfMul(poly[j], root)
            }
            poly = next
        }
        return poly
    }

    private fun rsRemainder(data: ByteArray, eccLen: Int): ByteArray {
        val gen = rsGenPoly(eccLen)
        val rem = IntArray(eccLen)
        for (b in data) {
            val factor = (b.toInt() and 0xFF) xor rem[0]
            System.arraycopy(rem, 1, rem, 0, eccLen - 1)
            rem[eccLen - 1] = 0
            if (factor != 0) {
                for (j in 0 until eccLen) rem[j] = rem[j] xor gfMul(gen[j + 1], factor)
            }
        }
        return ByteArray(eccLen) { rem[it].toByte() }
    }

    private fun bchBits(data: Int, poly: Int, dataBits: Int, totalBits: Int): Int {
        var v = data shl (totalBits - dataBits)
        val shift = totalBits - dataBits
        for (i in dataBits - 1 downTo 0) {
            if (((v ushr (i + shift)) and 1) != 0) v = v xor (poly shl i)
        }
        return (data shl shift) or v
    }

    fun encode(text: String): Array<BooleanArray>? {
        val bytes = text.toByteArray(Charsets.UTF_8)
        val spec = SPECS.firstOrNull { s ->
            val ccBits = if (s.ver <= 9) 8 else 16
            val dataCap = s.g1 * s.d1 + s.g2 * s.d2
            4 + ccBits + bytes.size * 8 <= dataCap * 8
        } ?: return null
        val ccBits = if (spec.ver <= 9) 8 else 16
        val dataCap = spec.g1 * spec.d1 + spec.g2 * spec.d2
        val bits = ArrayList<Int>(dataCap * 8)
        fun pushBits(v: Int, len: Int) { for (i in len - 1 downTo 0) bits.add((v ushr i) and 1) }
        pushBits(0b0100, 4)
        pushBits(bytes.size, ccBits)
        for (b in bytes) pushBits(b.toInt() and 0xFF, 8)
        val term = minOf(4, dataCap * 8 - bits.size)
        pushBits(0, term)
        while ((bits.size and 7) != 0) bits.add(0)
        val data = ByteArray(dataCap)
        var byteIdx = 0
        var i = 0
        while (i < bits.size) {
            var v = 0
            for (k in 0..7) v = (v shl 1) or bits[i + k]
            data[byteIdx++] = v.toByte()
            i += 8
        }
        var padAlt = false
        while (byteIdx < dataCap) {
            data[byteIdx++] = (if (padAlt) 0x11 else 0xEC).toByte()
            padAlt = !padAlt
        }
        val blockCount = spec.g1 + spec.g2
        val dataBlocks = Array(blockCount) { b ->
            val off = if (b < spec.g1) b * spec.d1 else spec.g1 * spec.d1 + (b - spec.g1) * spec.d2
            val len = if (b < spec.g1) spec.d1 else spec.d2
            data.copyOfRange(off, off + len)
        }
        val eccBlocks = Array(blockCount) { b -> rsRemainder(dataBlocks[b], spec.ecc) }
        val maxD = maxOf(spec.d1, spec.d2)
        val finalBytes = ByteArray(dataCap + blockCount * spec.ecc)
        var fp = 0
        for (col in 0 until maxD) for (b in 0 until blockCount) if (col < dataBlocks[b].size) finalBytes[fp++] = dataBlocks[b][col]
        for (col in 0 until spec.ecc) for (b in 0 until blockCount) finalBytes[fp++] = eccBlocks[b][col]

        val n = spec.ver * 4 + 17
        val mat = Array(n) { BooleanArray(n) }
        val fn = Array(n) { BooleanArray(n) }
        fun setFn(x: Int, y: Int, dark: Boolean) {
            if (x in 0 until n && y in 0 until n) { mat[y][x] = dark; fn[y][x] = true }
        }
        fun drawFinder(cx: Int, cy: Int) {
            for (dy in -4..4) for (dx in -4..4) {
                val dist = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy))
                setFn(cx + dx, cy + dy, dist != 2 && dist != 4)
            }
        }
        drawFinder(3, 3); drawFinder(n - 4, 3); drawFinder(3, n - 4)
        for (p in 8 until n - 8) {
            if (!fn[6][p]) setFn(p, 6, (p and 1) == 0)
            if (!fn[p][6]) setFn(6, p, (p and 1) == 0)
        }
        val al = spec.align
        for (y in al) for (x in al) {
            if ((x == 6 && y == 6) || (x == 6 && y == al.last()) || (x == al.last() && y == 6)) continue
            for (dy in -2..2) for (dx in -2..2) {
                setFn(x + dx, y + dy, maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy)) != 1)
            }
        }
        for (k in 0..8) {
            if (k != 6) { setFn(8, k, false); setFn(k, 8, false) }
            if (k < 8) { setFn(n - 1 - k, 8, false); setFn(8, n - 1 - k, false) }
        }
        setFn(8, n - 8, true)
        if (spec.ver >= 7) {
            val vb = bchBits(spec.ver, 0x1F25, 6, 18)
            for (k in 0 until 18) {
                val dark = ((vb ushr k) and 1) != 0
                val a = n - 11 + (k % 3); val b = k / 3
                setFn(a, b, dark); setFn(b, a, dark)
            }
        }
        var bitIdx = 0
        val totalBits = finalBytes.size * 8
        var up = true
        var col = n - 1
        while (col > 0) {
            if (col == 6) col--
            for (step in 0 until n) {
                val y = if (up) n - 1 - step else step
                for (dx in 0..1) {
                    val x = col - dx
                    if (!fn[y][x]) {
                        val dark = if (bitIdx < totalBits) ((finalBytes[bitIdx ushr 3].toInt() ushr (7 - (bitIdx and 7))) and 1) != 0 else false
                        mat[y][x] = dark
                        bitIdx++
                    }
                }
            }
            up = !up
            col -= 2
        }
        val masked = Array(n) { y ->
            BooleanArray(n) { x ->
                val dark = mat[y][x]
                if (fn[y][x]) dark else dark xor (((x + y) and 1) == 0)
            }
        }
        val fmt = bchBits((0b01 shl 3) or 0, 0x537, 5, 15) xor 0x5412
        for (k in 0..5) masked[8][k] = ((fmt ushr (14 - k)) and 1) != 0
        masked[8][7] = ((fmt ushr 8) and 1) != 0
        masked[8][8] = ((fmt ushr 7) and 1) != 0
        masked[7][8] = ((fmt ushr 6) and 1) != 0
        for (k in 0..5) masked[5 - k][8] = ((fmt ushr (5 - k)) and 1) != 0
        for (k in 0..6) masked[n - 1 - k][8] = ((fmt ushr (14 - k)) and 1) != 0
        for (k in 0..7) masked[8][n - 8 + k] = ((fmt ushr (7 - k)) and 1) != 0
        masked[n - 8][8] = true
        return masked
    }
}

class QrCodeView(context: Context, payload: String) : View(context) {
    private val matrix: Array<BooleanArray>? = QrEncoder.encode(payload)
    private val paint = Paint().apply { color = Color.BLACK; isAntiAlias = false }
    private val errPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.DKGRAY; textAlign = Paint.Align.CENTER; textSize = AmoledTheme.dp(context, 13f).toFloat()
    }

    init { isForceDarkAllowed = false }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val sz = minOf(MeasureSpec.getSize(widthMeasureSpec), AmoledTheme.dp(context, 240f))
        val finalSz = if (sz > 0) sz else AmoledTheme.dp(context, 220f)
        setMeasuredDimension(finalSz, finalSz)
    }

    override fun onDraw(canvas: Canvas) {
        canvas.drawColor(Color.WHITE)
        val m = matrix
        if (m == null) {
            canvas.drawText(context.getString(dev.awg.suite.R.string.qr_too_large), width * 0.5f, height * 0.5f, errPaint)
            return
        }
        val quiet = 4
        val dim = m.size + quiet * 2
        val cell = width.toFloat() / dim
        for (y in m.indices) for (x in m.indices) {
            if (m[y][x]) {
                val l = (x + quiet) * cell; val t = (y + quiet) * cell
                canvas.drawRect(l, t, l + cell + 0.5f, t + cell + 0.5f, paint)
            }
        }
    }
}
