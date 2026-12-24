package dev.awg.suite.gateway.subscription

import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class CaptchaImageTest {
    @Test
    fun decodesInlineAndBase64Svg() {
        val svg = "<svg xmlns=\"http://www.w3.org/2000/svg\"/>"
        assertTrue(decodeCaptchaImage(svg) is CaptchaImage.Svg)
        assertTrue(decodeCaptchaImage(Base64.getEncoder().encodeToString(svg.toByteArray())) is CaptchaImage.Svg)
    }

    @Test
    fun decodesPngBytes() {
        val png = byteArrayOf(-119, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 0)
        val decoded = decodeCaptchaImage(Base64.getEncoder().encodeToString(png))
        assertTrue(decoded is CaptchaImage.Raster)
    }

    @Test
    fun rejectsInvalidOrDangerousInput() {
        val inputs = listOf(
            "",
            "not base64!",
            Base64.getEncoder().encodeToString("<html/>".toByteArray()),
            "<svg><script>alert(1)</script></svg>",
            "<svg onload=\"alert(1)\"/>",
            "<svg><image href=\"https://example.invalid/pixel\"/></svg>",
            Base64.getEncoder().encodeToString("not a png".toByteArray()),
            "A".repeat(1024 * 1024 + 1),
        )
        inputs.forEach { input ->
            assertTrue(runCatching { decodeCaptchaImage(input) }.isFailure)
        }
    }
}
