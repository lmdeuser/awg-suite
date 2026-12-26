package dev.awg.suite.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HttpsFilterStoreTest {
    @Test
    fun defaultStateIsStrictlyOptInOff() {
        val st = HttpsFilterState()
        assertFalse(st.enabled)
        assertTrue(st.optInPackages.isEmpty())
    }

    @Test
    fun sanitizeOptInStripsBankingPinnedAndInvalidPackages() {
        val cleaned = HttpsFilterStore.sanitizeOptInPackages(
            listOf(
                "org.mozilla.firefox",
                "ORG.MOZILLA.FIREFOX",
                "ru.sberbankmobile",
                "com.idamob.tinkoff.mobile",
                "com.example.mybank.app",
                "dev.awg.suite",
                "com.google.wallet",
                "bad pkg!",
                "singlelabel",
            ),
        )
        assertEquals(listOf("org.mozilla.firefox"), cleaned)
        assertTrue(HttpsFilterStore.isBuiltinBypassPackage("ru.sberbankmobile"))
        assertTrue(HttpsFilterStore.isBuiltinBypassPackage("ru.ozon.fintech.finance"))
        assertFalse(HttpsFilterStore.isBuiltinBypassPackage("org.mozilla.firefox"))
    }

    @Test
    fun parseCaStatusExtractsFingerprintWithoutKeyMaterial() {
        val raw = """{"ok":true,"exists":true,"fingerprint_sha256":"0123456789abcdef","cert_path":"/data/user/0/dev.awg.suite/files/https-ca/ca.crt","error":""}"""
        val st = HttpsFilterStore.parseCaStatusJson(raw)
        assertTrue(st.ok)
        assertTrue(st.exists)
        assertEquals("0123456789abcdef", st.fingerprintSha256)
        assertEquals("/data/user/0/dev.awg.suite/files/https-ca/ca.crt", st.certPath)
    }
}
