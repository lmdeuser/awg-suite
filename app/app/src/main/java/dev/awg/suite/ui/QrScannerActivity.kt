package dev.awg.suite.ui

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.*
import android.hardware.camera2.*
import android.hardware.camera2.params.StreamConfigurationMap
import android.hardware.display.DisplayManager
import android.media.Image
import android.media.ImageReader
import android.os.*
import android.util.Size
import android.view.*
import android.widget.*
import dev.awg.suite.AwgCoreBridge
import dev.awg.suite.R
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.abs

class QrScannerActivity : Activity() {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val camLock = Any()
    private val camGen = AtomicInteger(0)
    private val decoding = AtomicBoolean(false); private val delivered = AtomicBoolean(false)
    private val lastDecodeMs = AtomicLong(0L)
    private var openingGen = 0; private var activeResumed = false; private var autoPermRequested = false
    private var camThread: HandlerThread? = null; private var camHandler: Handler? = null
    private var cameraDevice: CameraDevice? = null; private var captureSession: CameraCaptureSession? = null
    private var imageReader: ImageReader? = null; private var previewSurface: Surface? = null
    private var previewBuilder: CaptureRequest.Builder? = null
    private var previewSize: Size = Size(1280, 720); private var analysisSize: Size = Size(640, 480)
    private var sensorOrientation = 90; private var hasFlash = false; private var torchOn = false
    private val displayListener = object : DisplayManager.DisplayListener {
        override fun onDisplayAdded(displayId: Int) = Unit
        override fun onDisplayRemoved(displayId: Int) = Unit
        override fun onDisplayChanged(displayId: Int) {
            if (textureView.isAvailable) applyPreviewTransform(textureView.width, textureView.height)
        }
    }
    private lateinit var textureView: TextureView; private lateinit var hintView: TextView
    private lateinit var torchBtn: Button; private lateinit var permRetryBtn: Button

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AmoledTheme.wrapLocale(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        autoPermRequested = savedInstanceState?.getBoolean(STATE_AUTO_PERM, false) ?: false
        actionBar?.hide(); window.statusBarColor = Color.BLACK; window.navigationBarColor = Color.BLACK
        window.decorView.isForceDarkAllowed = false
        val mp = ViewGroup.LayoutParams.MATCH_PARENT; val wc = ViewGroup.LayoutParams.WRAP_CONTENT
        val dp = { v: Float -> AmoledTheme.dp(this, v) }
        fun cardBtn(res: Int, accent: Boolean, onClick: () -> Unit) = Button(this).apply {
            text = getString(res); isAllCaps = false; textSize = 14f; minimumHeight = dp(48f)
            setTextColor(if (accent) Color.BLACK else AmoledTheme.TEXT_PRIMARY)
            background = if (accent) AmoledTheme.cardDrawable(this@QrScannerActivity, AmoledTheme.MINT, Color.TRANSPARENT, 10f, 0f)
            else AmoledTheme.cardDrawable(this@QrScannerActivity, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER, 10f)
            setOnClickListener { onClick() }
        }
        torchBtn = cardBtn(R.string.qr_scan_torch, false) { toggleTorch() }.apply { textSize = 13f; visibility = View.GONE }
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(AmoledTheme.BG_BLACK); setPadding(dp(8f), dp(8f), dp(8f), dp(8f))
            addView(Button(this@QrScannerActivity).apply {
                text = "<"; isAllCaps = false; textSize = 18f; setTextColor(AmoledTheme.TEXT_PRIMARY)
                minimumWidth = dp(48f); minimumHeight = dp(48f); background = null; setOnClickListener { finish() }
            })
            addView(TextView(this@QrScannerActivity).apply { text = getString(R.string.qr_scan_title); textSize = 18f; typeface = Typeface.DEFAULT_BOLD; setTextColor(AmoledTheme.TEXT_PRIMARY) }, LinearLayout.LayoutParams(0, wc, 1f))
            addView(torchBtn)
        }
        textureView = TextureView(this).apply {
            surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) { applyPreviewTransform(w, h); if (activeResumed) ensureCameraStarted() }
                override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) = applyPreviewTransform(w, h)
                override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean { closeCamera(); return true }
                override fun onSurfaceTextureUpdated(st: SurfaceTexture) = Unit
            }
        }
        val previewBox = FrameLayout(this).apply {
            setBackgroundColor(Color.BLACK); addView(textureView, FrameLayout.LayoutParams(mp, mp)); addView(QrViewfinderOverlay(this@QrScannerActivity), FrameLayout.LayoutParams(mp, mp))
        }
        hintView = TextView(this).apply { text = getString(R.string.qr_scan_hint); textSize = 14f; gravity = Gravity.CENTER; setTextColor(AmoledTheme.TEXT_SECONDARY) }
        permRetryBtn = cardBtn(R.string.qr_scan_permission_retry, true) { autoPermRequested = true; requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA) }.apply { visibility = View.GONE }
        val galleryBtn = cardBtn(R.string.qr_scan_pick_gallery, false) {
            activeResumed = false; closeCamera()
            runCatching {
                startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("image/*"), REQ_GALLERY)
            }.onFailure {
                activeResumed = true
                Toast.makeText(this, R.string.import_error_qr, Toast.LENGTH_SHORT).show()
            }
        }
        val footer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setBackgroundColor(AmoledTheme.BG_BLACK); setPadding(dp(16f), dp(12f), dp(16f), dp(16f))
            addView(hintView); addView(permRetryBtn, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(10f) }); addView(galleryBtn, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(10f) })
        }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setBackgroundColor(AmoledTheme.BG_BLACK)
            setOnApplyWindowInsetsListener { v, ins ->
                if (Build.VERSION.SDK_INT >= 30) {
                    val b = ins.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.ime())
                    v.setPadding(b.left, b.top, b.right, b.bottom)
                } else {
                    @Suppress("DEPRECATION")
                    v.setPadding(ins.systemWindowInsetLeft, ins.systemWindowInsetTop, ins.systemWindowInsetRight, ins.systemWindowInsetBottom)
                }
                ins
            }
            addView(topBar, LinearLayout.LayoutParams(mp, wc)); addView(previewBox, LinearLayout.LayoutParams(mp, 0, 1f)); addView(footer, LinearLayout.LayoutParams(mp, wc))
        })
    }

    override fun onSaveInstanceState(outState: Bundle) { outState.putBoolean(STATE_AUTO_PERM, autoPermRequested); super.onSaveInstanceState(outState) }

    override fun onResume() {
        super.onResume(); activeResumed = true
        (getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager)?.registerDisplayListener(displayListener, mainHandler)
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            permRetryBtn.visibility = View.GONE; hintView.setTextColor(AmoledTheme.TEXT_SECONDARY); hintView.text = getString(R.string.qr_scan_hint)
            if (textureView.isAvailable) ensureCameraStarted()
        } else {
            permRetryBtn.visibility = View.VISIBLE
            if (!autoPermRequested) { autoPermRequested = true; requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA) }
            else { hintView.setTextColor(AmoledTheme.AMBER); hintView.text = getString(R.string.qr_scan_permission_denied) }
        }
    }

    override fun onPause() {
        activeResumed = false
        (getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager)?.unregisterDisplayListener(displayListener)
        closeCamera()
        super.onPause()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != REQ_CAMERA) return
        if (grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
            permRetryBtn.visibility = View.GONE; hintView.setTextColor(AmoledTheme.TEXT_SECONDARY); hintView.text = getString(R.string.qr_scan_hint)
            if (activeResumed && textureView.isAvailable) ensureCameraStarted()
        } else { permRetryBtn.visibility = View.VISIBLE; hintView.setTextColor(AmoledTheme.AMBER); hintView.text = getString(R.string.qr_scan_permission_denied) }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_GALLERY && resultCode == RESULT_OK && data?.data != null && !isFinishing && delivered.compareAndSet(false, true)) {
            setResult(RESULT_OK, Intent().setData(data.data)); finish()
        }
    }

    private fun ensureCameraStarted() {
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) return
        synchronized(camLock) {
            if (cameraDevice != null || openingGen != 0 || !activeResumed || isFinishing || delivered.get()) return
            val mgr = getSystemService(Context.CAMERA_SERVICE) as? CameraManager ?: return showNoCamera()
            val camId = chooseCameraId(mgr) ?: return showNoCamera()
            val chars = runCatching { mgr.getCameraCharacteristics(camId) }.getOrNull() ?: return showNoCamera()
            hasFlash = chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true
            sensorOrientation = chars.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90
            mainHandler.post { torchBtn.visibility = if (hasFlash) View.VISIBLE else View.GONE }
            val map = chars.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP) ?: return showNoCamera()
            previewSize = pickBestSize(map.getOutputSizes(SurfaceTexture::class.java), 1280, 720)
            analysisSize = pickBestYuvSize(map)
            mainHandler.post { applyPreviewTransform(textureView.width, textureView.height) }
            val gen = camGen.incrementAndGet(); openingGen = gen
            val thread = HandlerThread("awg-qr-cam-$gen").apply { start() }
            val handler = Handler(thread.looper)
            camThread = thread; camHandler = handler
            val reader = ImageReader.newInstance(analysisSize.width, analysisSize.height, ImageFormat.YUV_420_888, 2).apply {
                setOnImageAvailableListener({ ir -> processFrame(ir, gen) }, handler)
            }
            imageReader = reader
            try {
                mgr.openCamera(camId, object : CameraDevice.StateCallback() {
                    override fun onOpened(device: CameraDevice) {
                        synchronized(camLock) {
                            if (openingGen == gen) openingGen = 0
                            if (camGen.get() != gen || !activeResumed || isFinishing || delivered.get()) { device.close(); return }
                            cameraDevice = device; createSessionLocked(device, reader, handler, gen)
                        }
                    }
                    override fun onDisconnected(device: CameraDevice) {
                        device.close()
                        if (closeCameraForGen(gen)) mainHandler.post { showNoCamera() }
                    }
                    override fun onError(device: CameraDevice, error: Int) {
                        device.close()
                        if (closeCameraForGen(gen)) mainHandler.post { showNoCamera() }
                    }
                }, handler)
            } catch (_: Exception) { closeCameraForGen(gen); showNoCamera() }
        }
    }

    private fun createSessionLocked(device: CameraDevice, reader: ImageReader, handler: Handler, gen: Int) {
        val st = textureView.surfaceTexture ?: run { closeCameraForGen(gen); return }
        st.setDefaultBufferSize(previewSize.width, previewSize.height)
        val pSurf = Surface(st); previewSurface = pSurf; val yuvSurf = reader.surface
        try {
            val req = device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                addTarget(pSurf); addTarget(yuvSurf); set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
            }
            previewBuilder = req
            device.createCaptureSession(listOf(pSurf, yuvSurf), object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(session: CameraCaptureSession) {
                    val ok = synchronized(camLock) {
                        if (camGen.get() != gen || !activeResumed || cameraDevice !== device || isFinishing || delivered.get()) { session.close(); return }
                        captureSession = session
                        runCatching { session.setRepeatingRequest(req.build(), null, handler) }.isSuccess
                    }
                    if (!ok && closeCameraForGen(gen)) mainHandler.post { showNoCamera() }
                }
                override fun onConfigureFailed(session: CameraCaptureSession) { if (closeCameraForGen(gen)) mainHandler.post { showNoCamera() } }
            }, handler)
        } catch (_: Exception) { if (closeCameraForGen(gen)) mainHandler.post { showNoCamera() } }
    }

    private fun processFrame(reader: ImageReader, gen: Int) {
        var img: Image? = null
        try {
            if (camGen.get() != gen || delivered.get()) return
            img = reader.acquireLatestImage() ?: return
            val w = img.width; val h = img.height
            if (w <= 0 || h <= 0) return
            val now = SystemClock.uptimeMillis()
            if (now - lastDecodeMs.get() < 110L || !decoding.compareAndSet(false, true)) return
            lastDecodeMs.set(now)
            try {
                val plane = img.planes[0]; val buf = plane.buffer.duplicate().apply { rewind() }
                val rowStride = plane.rowStride; val pixelStride = plane.pixelStride
                val yBytes: ByteArray; val effStride: Int
                if (pixelStride == 1 && rowStride >= w && buf.remaining() >= (h - 1) * rowStride + w) {
                    yBytes = ByteArray(buf.remaining()); buf.get(yBytes); effStride = rowStride
                } else {
                    yBytes = ByteArray(w * h); val rowBuf = ByteArray(rowStride.coerceAtLeast(w))
                    for (r in 0 until h) {
                        val toRead = minOf(buf.remaining(), rowStride); if (toRead <= 0) break
                        buf.get(rowBuf, 0, toRead)
                        for (c in 0 until w) { val s = c * pixelStride; if (s < toRead) yBytes[r * w + c] = rowBuf[s] }
                    }
                    rowBuf.fill(0); effStride = w
                }
                val raw = try { AwgCoreBridge.nativeDecodeQrLuma(yBytes, w, h, effStride) } finally { yBytes.fill(0) }
                if (raw != null && raw.isNotEmpty()) {
                    val text = try { raw.toString(Charsets.UTF_8).trim() } finally { raw.fill(0) }
                    if (text.isNotEmpty()) mainHandler.post {
                        if (camGen.get() == gen && activeResumed && !isFinishing && delivered.compareAndSet(false, true)) {
                            setResult(RESULT_OK, Intent().putExtra(EXTRA_QR_TEXT, text)); finish()
                        }
                    }
                }
            } finally { decoding.set(false) }
        } catch (_: Exception) {
        } finally { runCatching { img?.close() } }
    }

    private fun toggleTorch() {
        synchronized(camLock) {
            val session = captureSession ?: return; val builder = previewBuilder ?: return; val handler = camHandler ?: return
            if (!hasFlash) return
            torchOn = !torchOn
            builder.set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_ON)
            builder.set(CaptureRequest.FLASH_MODE, if (torchOn) CaptureRequest.FLASH_MODE_TORCH else CaptureRequest.FLASH_MODE_OFF)
            runCatching { session.setRepeatingRequest(builder.build(), null, handler) }
            torchBtn.setTextColor(if (torchOn) Color.BLACK else AmoledTheme.TEXT_PRIMARY)
            torchBtn.background = if (torchOn) AmoledTheme.cardDrawable(this, AmoledTheme.MINT, Color.TRANSPARENT, 10f, 0f)
            else AmoledTheme.cardDrawable(this, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER, 10f)
        }
    }

    private fun closeCamera(): Boolean = closeCameraInternal(null)
    private fun closeCameraForGen(expectedGen: Int): Boolean = closeCameraInternal(expectedGen)
    private fun closeCameraInternal(expectedGen: Int?): Boolean {
        val session: CameraCaptureSession?; val device: CameraDevice?; val reader: ImageReader?
        val surf: Surface?; val handler: Handler?; val thread: HandlerThread?
        synchronized(camLock) {
            if (expectedGen != null && camGen.get() != expectedGen) return false
            camGen.incrementAndGet(); openingGen = 0
            session = captureSession; captureSession = null; device = cameraDevice; cameraDevice = null
            reader = imageReader; imageReader = null; surf = previewSurface; previewSurface = null
            previewBuilder = null; torchOn = false; handler = camHandler; camHandler = null; thread = camThread; camThread = null
        }
        val teardown = Runnable {
            runCatching { session?.close() }; runCatching { device?.close() }
            runCatching { reader?.close() }; runCatching { surf?.release() }; thread?.quitSafely()
        }
        if (handler != null && thread != null) { if (!handler.post(teardown)) teardown.run() } else teardown.run()
        return true
    }

    private fun showNoCamera() { hintView.setTextColor(AmoledTheme.AMBER); hintView.text = getString(R.string.qr_scan_no_camera); torchBtn.visibility = View.GONE }
    private fun chooseCameraId(mgr: CameraManager): String? =
        runCatching { mgr.cameraIdList }.getOrNull()?.takeIf { it.isNotEmpty() }?.let { ids ->
            ids.firstOrNull { id -> runCatching { mgr.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK }.getOrDefault(false) } ?: ids.first()
        }
    private fun pickBestSize(choices: Array<Size>?, targetW: Int, targetH: Int): Size =
        choices?.takeIf { it.isNotEmpty() }?.minByOrNull { abs(it.width - targetW) + abs(it.height - targetH) } ?: Size(targetW, targetH)
    private fun pickBestYuvSize(map: StreamConfigurationMap): Size =
        map.getOutputSizes(ImageFormat.YUV_420_888).let { all ->
            all?.filter { it.width in 480..1280 && it.height in 360..1080 }?.minByOrNull { abs(it.width - 960) + abs(it.height - 720) } ?: pickBestSize(all, 640, 480)
        }
    private fun applyPreviewTransform(viewW: Int, viewH: Int) {
        if (viewW <= 0 || viewH <= 0 || previewSize.width <= 0 || previewSize.height <= 0) return
        val rot = if (Build.VERSION.SDK_INT >= 30) {
            display?.rotation ?: Surface.ROTATION_0
        } else {
            @Suppress("DEPRECATION")
            windowManager.defaultDisplay?.rotation ?: Surface.ROTATION_0
        }
        val m = Matrix(); val cx = viewW * 0.5f; val cy = viewH * 0.5f
        if (rot == Surface.ROTATION_90 || rot == Surface.ROTATION_270) {
            val vRect = RectF(0f, 0f, viewW.toFloat(), viewH.toFloat())
            val bRect = RectF(0f, 0f, previewSize.height.toFloat(), previewSize.width.toFloat())
            bRect.offset(cx - bRect.centerX(), cy - bRect.centerY())
            m.setRectToRect(vRect, bRect, Matrix.ScaleToFit.FILL)
            val scale = maxOf(viewH.toFloat() / previewSize.height, viewW.toFloat() / previewSize.width)
            m.postScale(scale, scale, cx, cy)
            m.postRotate((90 * (rot - 2)).toFloat(), cx, cy)
        } else {
            val swapped = sensorOrientation == 90 || sensorOrientation == 270
            val bufW = (if (swapped) previewSize.height else previewSize.width).toFloat()
            val bufH = (if (swapped) previewSize.width else previewSize.height).toFloat()
            val scale = maxOf(viewW / bufW, viewH / bufH)
            m.setScale(bufW * scale / viewW, bufH * scale / viewH, cx, cy)
            if (rot == Surface.ROTATION_180) m.postRotate(180f, cx, cy)
        }
        textureView.setTransform(m)
    }
    private class QrViewfinderOverlay(ctx: Context) : View(ctx) {
        private val scrim = Paint().apply { color = 0x99000000.toInt() }
        private val corner = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = AmoledTheme.MINT; style = Paint.Style.STROKE; strokeWidth = AmoledTheme.dpF(ctx, 3f); strokeCap = Paint.Cap.ROUND }
        override fun onDraw(c: Canvas) {
            val w = width.toFloat(); val h = height.toFloat(); val side = minOf(w, h) * 0.66f
            val l = (w - side) * 0.5f; val t = (h - side) * 0.5f; val r = l + side; val b = t + side; val len = side * 0.14f
            c.drawRect(0f, 0f, w, t, scrim); c.drawRect(0f, b, w, h, scrim); c.drawRect(0f, t, l, b, scrim); c.drawRect(r, t, w, b, scrim)
            c.drawLine(l, t, l + len, t, corner); c.drawLine(l, t, l, t + len, corner); c.drawLine(r, t, r - len, t, corner); c.drawLine(r, t, r, t + len, corner)
            c.drawLine(l, b, l + len, b, corner); c.drawLine(l, b, l, b - len, corner); c.drawLine(r, b, r - len, b, corner); c.drawLine(r, b, r, b - len, corner)
        }
    }
    companion object { const val EXTRA_QR_TEXT = "qr_text"; private const val STATE_AUTO_PERM = "auto_perm"; private const val REQ_CAMERA = 2001; private const val REQ_GALLERY = 2002 }
}
