package dev.awg.suite.gateway.subscription

import java.util.Base64

internal const val CAPTCHA_MAX_IMAGE_CHARS = 1024 * 1024

internal sealed interface CaptchaImage {
    data class Svg(val markup: String) : CaptchaImage
    data class Raster(val bytes: ByteArray) : CaptchaImage
}

internal fun decodeCaptchaImage(raw: String): CaptchaImage {
    require(raw.length in 1..CAPTCHA_MAX_IMAGE_CHARS && raw.toByteArray().size <= CAPTCHA_MAX_IMAGE_CHARS) {
        "Captcha image is too large"
    }
    val input = raw.trim()
    if (input.startsWith("<svg")) return CaptchaImage.Svg(validateSvg(input))
    val bytes = Base64.getDecoder().decode(input)
    require(bytes.size <= CAPTCHA_MAX_IMAGE_CHARS) { "Decoded Captcha image is too large" }
    val text = String(bytes, Charsets.UTF_8).trim()
    if (text.startsWith("<svg")) return CaptchaImage.Svg(validateSvg(text))
    require(bytes.size >= PNG_SIGNATURE.size && PNG_SIGNATURE.indices.all { bytes[it] == PNG_SIGNATURE[it] }) {
        "Captcha raster must be PNG"
    }
    return CaptchaImage.Raster(bytes)
}

private fun validateSvg(svg: String): String {
    require(SVG_ROOT.matchesAtStart(svg) && (svg.endsWith("</svg>") || svg.endsWith("/>"))) {
        "Invalid SVG Captcha"
    }
    require(!SVG_ACTIVE_CONTENT.containsMatchIn(svg)) { "Active SVG Captcha content is forbidden" }
    return svg
}

private fun Regex.matchesAtStart(input: String) = find(input)?.range?.first == 0

private val SVG_ROOT = Regex("^<svg(?:\\s|/?>)")
private val SVG_ACTIVE_CONTENT = Regex(
    "<(?:script|foreignObject|iframe|object|embed)(?:\\s|>)|" +
        "<!(?:DOCTYPE|ENTITY)|\\son[a-z]+\\s*=|" +
        "(?:href|src)\\s*=\\s*[\"']\\s*(?:https?:|file:|content:)",
    RegexOption.IGNORE_CASE,
)
private val PNG_SIGNATURE = byteArrayOf(-119, 80, 78, 71, 13, 10, 26, 10)
