package dev.awg.suite.ui

import dev.awg.suite.VpnConnectionState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AmoledVectorTest {
    @Test
    fun amoledThemeConstantsMatchSpec56() {
        assertEquals(0xFF000000.toInt(), AmoledTheme.BG_BLACK)
        assertEquals(0xFF141517.toInt(), AmoledTheme.CARD_SURFACE)
        assertEquals(0xFF47F7BE.toInt(), AmoledTheme.MINT)
        assertEquals(54f, AmoledTheme.ROW_HEIGHT_DP, 0.001f)
        assertEquals(13f, AmoledTheme.CORNER_RADIUS_DP, 0.001f)
        assertEquals(14f, AmoledTheme.SIDE_INSET_DP, 0.001f)
        assertTrue(AmoledTheme.MIN_TOUCH_DP >= 48f)
        assertEquals(64f, AmoledTheme.NAV_HEIGHT_DP, 0.001f)
    }

    @Test
    fun stateColorMapsAllVpnStates() {
        assertEquals(AmoledTheme.MINT, AmoledTheme.stateColor(VpnConnectionState.CONNECTED))
        assertEquals(AmoledTheme.AMBER, AmoledTheme.stateColor(VpnConnectionState.CONNECTING))
        assertEquals(AmoledTheme.AMBER, AmoledTheme.stateColor(VpnConnectionState.RECONNECTING))
        assertEquals(AmoledTheme.RED_ERROR, AmoledTheme.stateColor(VpnConnectionState.ERROR))
        assertEquals(AmoledTheme.GRAY_IDLE, AmoledTheme.stateColor(VpnConnectionState.DISCONNECTED))
        val distinct = setOf(
            AmoledTheme.MINT,
            AmoledTheme.AMBER,
            AmoledTheme.RED_ERROR,
            AmoledTheme.GRAY_IDLE,
        )
        assertEquals(4, distinct.size)
    }

    @Test
    fun flagPaletteProvides52PlusRecipesDistinctRefsAndDeterministicFallback() {
        val refCodes = listOf("NL", "DE", "FI", "SE", "PL", "FR", "CH", "US")
        val extraCodes = listOf(
            "GB", "CA", "JP", "SG", "AU", "AT", "BE", "BG", "BR", "CZ", "DK",
            "EE", "ES", "GR", "HK", "HR", "HU", "IE", "IL", "IN", "IS", "IT",
            "KR", "LT", "LU", "LV", "MD", "MX", "MY", "NO", "NZ", "PT", "RO",
            "RS", "RU", "SK", "TH", "TR", "TW", "UA", "AE", "AR", "CL", "CO",
        )
        assertTrue(FlagPalette.recipes.size >= 52)
        val refRecipes = refCodes.map { FlagPalette.recipeFor(it) }
        assertEquals(refCodes.size, refRecipes.toSet().size)
        for (code in refCodes + extraCodes) {
            assertTrue("Missing explicit recipe for $code", FlagPalette.recipes.containsKey(code))
            val recipe = FlagPalette.recipeFor(code)
            when (recipe) {
                is FlagKind.HorizontalStripes -> assertTrue(recipe.colors.isNotEmpty())
                is FlagKind.VerticalStripes -> assertTrue(recipe.colors.isNotEmpty())
                else -> assertNotNull(recipe)
            }
        }
        assertEquals(FlagPalette.recipeFor("NL"), FlagPalette.recipeFor("nl"))
        val zzFirst = FlagPalette.recipeFor("ZZ")
        val zzSecond = FlagPalette.recipeFor("zz")
        assertNotNull(zzFirst)
        assertEquals(zzFirst, zzSecond)
    }

    @Test
    fun awgIconContainsAllRequiredGlyphs() {
        val required = listOf(
            AwgIcon.LOGO_A,
            AwgIcon.SHIELD_MARK,
            AwgIcon.OVERFLOW_DOTS,
            AwgIcon.POWER,
            AwgIcon.BACK,
            AwgIcon.REFRESH,
            AwgIcon.SEARCH,
            AwgIcon.STAR_OUTLINE,
            AwgIcon.STAR_FILLED,
            AwgIcon.CHECK_CIRCLE,
            AwgIcon.CHEVRON_RIGHT,
            AwgIcon.ARROW_DOWN,
            AwgIcon.ARROW_UP,
            AwgIcon.NAV_HOME,
            AwgIcon.NAV_SERVERS,
            AwgIcon.NAV_ROUTES,
            AwgIcon.NAV_PROTECTION,
            AwgIcon.NAV_SETTINGS,
        )
        val actual = AwgIcon.values().toSet()
        for (icon in required) {
            assertTrue("Missing AwgIcon.$icon", actual.contains(icon))
        }
    }
}
