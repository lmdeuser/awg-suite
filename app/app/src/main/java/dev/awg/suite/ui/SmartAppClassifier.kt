package dev.awg.suite.ui

import java.util.Locale

enum class SmartRouteHint { DIRECT, VPN, UNKNOWN }

object SmartAppClassifier {
    private val VPN_MARKERS = listOf(
        ".vpn", "wireguard", "amnezia", "v2ray", "nekobox", "singbox",
        "shadowsocks", "outline", "openvpn", "torproject", "orbot", "warp", "psiphon",
    )

    private val RU_EXACT = setOf(
        "com.vkontakte.android", "com.vk.im", "com.vk.clips", "com.vk.tv", "com.vk.calls",
        "com.wildberries.ru", "com.avito.android", "com.idamob.tinkoff.android",
        "com.sberbankmobile", "com.my.mail", "com.my.games", "com.punicapp.whoosh",
        "com.apalon.mts", "com.deliveryclub", "com.sdvor", "com.lamoda.lite",
        "com.octopod.russianpost.client.android", "com.allgoritm.youla", "com.vk.store",
        "com.gazprompay.app", "com.nspk.mirpay", "com.nspk.sbp", "com.citymobil.client",
    )

    private val RU_PREFIXES = listOf(
        "ru.", "su.", "com.yandex.", "com.vk.", "com.mailru.", "com.sber.", "com.ozon.",
        "com.tinkoff.", "com.tbank.", "com.mts.", "com.megafon.", "com.beeline.",
        "com.rt.", "com.alfabank.", "com.vtb.", "com.gazprombank.", "com.sovcom",
        "com.wildberries.", "com.avito.", "com.dns.", "com.magnit.", "com.x5.",
    )

    private val VPN_EXACT = setOf(
        "com.whatsapp", "com.whatsapp.w4b", "com.discord", "com.instagram.android",
        "com.twitter.android", "com.facebook.katana", "com.facebook.orca",
        "com.zhiliaoapp.musically", "com.spotify.music",
        "com.netflix.mediaclient", "com.openai.chatgpt", "com.anthropic.claude",
        "com.linkedin.android", "com.soundcloud.android", "com.reddit.frontpage",
        "com.notion.id", "com.figma.mirror", "com.medium.reader", "com.patreon.android",
    )

    private val VPN_PREFIXES = listOf(
        "org.telegram.", "org.signal.", "com.instagram.", "com.twitter.", "com.openai.",
        "com.spotify.", "com.netflix.", "com.facebook.", "com.discord.",
    )
    private val VPN_SUFFIXES = listOf(".youtube", ".youtube.music")

    fun classify(packageName: String): SmartRouteHint {
        val pkg = packageName.trim().lowercase(Locale.ROOT)
        if (pkg.isEmpty()) return SmartRouteHint.UNKNOWN
        if (VPN_MARKERS.any { pkg.contains(it) }) return SmartRouteHint.UNKNOWN
        if (pkg in RU_EXACT || RU_PREFIXES.any { pkg.startsWith(it) }) return SmartRouteHint.DIRECT
        if (pkg in VPN_EXACT || VPN_PREFIXES.any { pkg.startsWith(it) } || VPN_SUFFIXES.any { pkg.endsWith(it) }) {
            return SmartRouteHint.VPN
        }
        return SmartRouteHint.UNKNOWN
    }

    fun suggestBypassApps(installedPackages: Iterable<String>, excluded: Set<String> = emptySet()): Set<String> =
        installedPackages.asSequence()
            .filter { it !in excluded && classify(it) == SmartRouteHint.DIRECT }
            .toSet()

    fun suggestVpnApps(installedPackages: Iterable<String>, excluded: Set<String> = emptySet()): Set<String> =
        installedPackages.asSequence()
            .filter { it !in excluded && classify(it) == SmartRouteHint.VPN }
            .toSet()

    fun mergeAutoApps(
        mode: AppRouteMode,
        manualSelected: Set<String>,
        manualExcluded: Set<String>,
        installedPackages: Iterable<String>,
        autoEnabled: Boolean,
    ): Set<String> {
        if (!autoEnabled || mode == AppRouteMode.ALL_VPN) return manualSelected
        val autoSet = if (mode == AppRouteMode.BYPASS_SELECTED) {
            suggestBypassApps(installedPackages, manualExcluded)
        } else {
            suggestVpnApps(installedPackages, manualExcluded)
        }
        return manualSelected + autoSet
    }
}
