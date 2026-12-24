package dev.awg.suite.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class QrCodeEncoderTest {
    @Test
    fun emitsIso18004FormatInfoMsbFirstForEccLMask0() {
        val m = QrEncoder.encode("HELLO")
        assertNotNull(m)
        val mat = m!!
        val n = mat.size
        assertEquals(21, n)
        // ISO/IEC 18004 ECC L (01) + Mask 0 (000) -> BCH ^ 0x5412 = 0b111011111000100 (0x77C4)
        val fmt = 0x77C4
        for (k in 0..5) {
            assertEquals("row8 col$k", ((fmt ushr (14 - k)) and 1) != 0, mat[8][k])
        }
        assertEquals("row8 col7", ((fmt ushr 8) and 1) != 0, mat[8][7])
        assertEquals("row8 col8", ((fmt ushr 7) and 1) != 0, mat[8][8])
        assertEquals("row7 col8", ((fmt ushr 6) and 1) != 0, mat[7][8])
        for (k in 0..5) {
            assertEquals("row${5 - k} col8", ((fmt ushr (5 - k)) and 1) != 0, mat[5 - k][8])
        }
        for (k in 0..6) {
            assertEquals("copy2 col8 row${n - 1 - k}", ((fmt ushr (14 - k)) and 1) != 0, mat[n - 1 - k][8])
        }
        for (k in 0..7) {
            assertEquals("copy2 row8 col${n - 8 + k}", ((fmt ushr (7 - k)) and 1) != 0, mat[8][n - 8 + k])
        }
        assertTrue(mat[n - 8][8])
    }

    @Test
    fun supportsUpToVersion30AndReturnsNullOnOverflow() {
        val v20 = QrEncoder.encode("A".repeat(800))
        assertNotNull(v20)
        assertEquals(97, v20!!.size)
        val v30 = QrEncoder.encode("A".repeat(1732))
        assertNotNull(v30)
        assertEquals(137, v30!!.size)
        assertNull(QrEncoder.encode("A".repeat(1733)))
    }

    @Test
    fun flagPaletteStripsCompositeCountrySuffixes() {
        assertEquals(FlagPalette.recipeFor("NL"), FlagPalette.recipeFor("NL-ALLOWLIST"))
        assertEquals(FlagPalette.recipeFor("DE"), FlagPalette.recipeFor("DE_1"))
        assertFalse(FlagPalette.recipeFor("XX-1") == FlagPalette.recipeFor("NL"))
    }
}
