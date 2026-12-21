package dev.awg.suite.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SmartAppClassifierTest {
    @Test
    fun classifiesRuAppsDirectAndVpnAppsSeparately() {
        assertEquals(SmartRouteHint.DIRECT, SmartAppClassifier.classify("ru.ozon.app.android"))
        assertEquals(SmartRouteHint.DIRECT, SmartAppClassifier.classify("ru.sovcomcard.halva.v1"))
        assertEquals(SmartRouteHint.DIRECT, SmartAppClassifier.classify("com.vkontakte.android"))
        assertEquals(SmartRouteHint.DIRECT, SmartAppClassifier.classify("com.yandex.browser"))
        assertEquals(SmartRouteHint.VPN, SmartAppClassifier.classify("org.telegram.messenger"))
        assertEquals(SmartRouteHint.VPN, SmartAppClassifier.classify("app.revanced.youtube"))
        assertEquals(SmartRouteHint.UNKNOWN, SmartAppClassifier.classify("ru.example.vpn.client"))
        assertEquals(SmartRouteHint.UNKNOWN, SmartAppClassifier.classify("org.amnezia.vpn"))
    }

    @Test
    fun mergeRespectsManualOverrides() {
        val installed = listOf("ru.ozon.app.android", "ru.sber.bank", "org.telegram.messenger")
        val merged = SmartAppClassifier.mergeAutoApps(
            AppRouteMode.BYPASS_SELECTED,
            manualSelected = setOf("com.custom.app"),
            manualExcluded = setOf("ru.sber.bank"),
            installedPackages = installed,
            autoEnabled = true,
        )
        assertTrue("ru.ozon.app.android" in merged)
        assertTrue("com.custom.app" in merged)
        assertFalse("ru.sber.bank" in merged)
        assertFalse("org.telegram.messenger" in merged)
    }
}
