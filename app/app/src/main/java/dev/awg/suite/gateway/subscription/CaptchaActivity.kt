package dev.awg.suite.gateway.subscription

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import dev.awg.suite.R
import dev.awg.suite.ui.AmoledTheme

class CaptchaActivity : Activity() {
    private var svgView: WebView? = null

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AmoledTheme.wrapLocale(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        actionBar?.hide()
        window.statusBarColor = Color.BLACK
        window.navigationBarColor = Color.BLACK
        window.decorView.isForceDarkAllowed = false
        val captchaId = intent.getStringExtra(EXTRA_ID).orEmpty()
        val image = intent.getStringExtra(EXTRA_IMAGE).orEmpty()
        if (captchaId.length !in 1..128 || image.isEmpty()) {
            setResult(RESULT_CANCELED)
            finish()
            return
        }

        val landscape = resources.displayMetrics.widthPixels > resources.displayMetrics.heightPixels
        val padding = dp(14)
        val topPad = if (landscape) dp(12) else dp(50)
        val imageHeight = if (landscape) dp(110) else dp(240)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(padding, topPad, padding, padding)
        }
        content.addView(TextView(this).apply {
            setText(R.string.captcha_title)
            setTextColor(Color.WHITE)
            textSize = 24f
            setTypeface(typeface, Typeface.BOLD)
        })
        val imageFrame = FrameLayout(this).apply {
            background = AmoledTheme.cardDrawable(this@CaptchaActivity, Color.WHITE, AmoledTheme.CARD_BORDER, 10f, 1f)
            setPadding(dp(8), dp(8), dp(8), dp(8))
            isForceDarkAllowed = false
        }
        val imageView = runCatching { createCaptchaImage(image) }.getOrNull()
        if (imageView == null) {
            setResult(RESULT_CANCELED)
            finish()
            return
        }
        imageFrame.addView(imageView, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, imageHeight))
        content.addView(imageFrame, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, imageHeight))
        val answer = EditText(this).apply {
            hint = getString(R.string.captcha_hint)
            setHintTextColor(Color.LTGRAY)
            setTextColor(Color.WHITE)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            minHeight = dp(48)
        }
        content.addView(answer, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(56)))
        content.addView(Button(this).apply {
            isAllCaps = false
            setText(R.string.captcha_submit)
            setTextColor(Color.BLACK)
            setBackgroundColor(MINT)
            minHeight = dp(48)
            setOnClickListener {
                val result = Intent().apply {
                    putExtra(EXTRA_ID, captchaId)
                    putExtra(EXTRA_ANSWER, answer.text.toString())
                }
                setResult(RESULT_OK, result)
                finish()
            }
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(56)))
        setContentView(ScrollView(this).apply {
            setBackgroundColor(Color.BLACK)
            isFillViewport = true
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
            addView(content)
        })
    }

    private fun createCaptchaImage(raw: String): View {
        return when (val decoded = decodeCaptchaImage(raw)) {
            is CaptchaImage.Svg -> WebView(this).apply {
                contentDescription = getString(R.string.captcha_image_description)
                setBackgroundColor(Color.WHITE)
                isForceDarkAllowed = false
                settings.javaScriptEnabled = false
                settings.allowContentAccess = false
                settings.allowFileAccess = false
                settings.blockNetworkLoads = true
                settings.blockNetworkImage = true
                webViewClient = object : WebViewClient() {
                    override fun shouldOverrideUrlLoading(view: WebView?, url: String?): Boolean = true
                }
                loadDataWithBaseURL(null, decoded.markup, "image/svg+xml", "UTF-8", null)
                svgView = this
            }
            is CaptchaImage.Raster -> {
                val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                BitmapFactory.decodeByteArray(decoded.bytes, 0, decoded.bytes.size, bounds)
                require(bounds.outWidth in 1..MAX_BITMAP_DIMENSION && bounds.outHeight in 1..MAX_BITMAP_DIMENSION &&
                    bounds.outWidth.toLong() * bounds.outHeight <= MAX_BITMAP_PIXELS) { "Captcha bitmap is too large" }
                val bitmap = BitmapFactory.decodeByteArray(decoded.bytes, 0, decoded.bytes.size)
                require(bitmap != null) { "Invalid Captcha PNG" }
                ImageView(this).apply {
                    setImageBitmap(bitmap)
                    scaleType = ImageView.ScaleType.FIT_CENTER
                    contentDescription = getString(R.string.captcha_image_description)
                }
            }
        }
    }

    override fun onDestroy() {
        svgView?.let { wv ->
            (wv.parent as? ViewGroup)?.removeView(wv)
            wv.destroy()
        }
        svgView = null
        super.onDestroy()
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    companion object {
        private const val EXTRA_ID = "captcha_id"
        private const val EXTRA_IMAGE = "captcha_image"
        private const val EXTRA_ANSWER = "captcha_answer"
        private const val MAX_BITMAP_DIMENSION = 2048
        private const val MAX_BITMAP_PIXELS = 4 * 1024 * 1024L
        private const val MINT = 0xFF47F7BE.toInt()

        fun createIntent(context: Context, challenge: CaptchaChallenge): Intent =
            Intent(context, CaptchaActivity::class.java).apply {
                putExtra(EXTRA_ID, challenge.id)
                putExtra(EXTRA_IMAGE, challenge.image)
            }

        fun solutionFromResult(data: Intent?): CaptchaSolution? {
            val id = data?.getStringExtra(EXTRA_ID) ?: return null
            val answer = data.getStringExtra(EXTRA_ANSWER) ?: return null
            return CaptchaSolution(id, answer)
        }
    }
}
