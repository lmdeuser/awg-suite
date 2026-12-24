package dev.awg.suite.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BottomNavStateTest {
    @Test
    fun mainTabsExposeFiveOrderedDestinations() {
        assertEquals(
            listOf(
                MainTab.HOME,
                MainTab.SERVERS,
                MainTab.ROUTES,
                MainTab.PROTECTION,
                MainTab.SETTINGS,
            ),
            MainTab.values().toList(),
        )
    }

    @Test
    fun stateStartsOnHomeAndEnforcesSingleActiveMintPill() {
        val state = BottomNavState()
        assertEquals(MainTab.HOME, state.selectedTab)
        for (tab in MainTab.values()) {
            assertEquals(tab == MainTab.HOME, state.isActive(tab))
        }

        state.select(MainTab.SERVERS)
        assertEquals(MainTab.SERVERS, state.selectedTab)
        assertTrue(state.isActive(MainTab.SERVERS))
        assertFalse(state.isActive(MainTab.HOME))
        assertEquals(1, MainTab.values().count { state.isActive(it) })

        state.select(MainTab.SETTINGS)
        assertEquals(MainTab.SETTINGS, state.selectedTab)
        assertEquals(1, MainTab.values().count { state.isActive(it) })
        assertTrue(state.isActive(MainTab.SETTINGS))
    }

    @Test
    fun scrollPositionsAreTrackedIndependentlyPerTab() {
        val state = BottomNavState()
        assertEquals(0, state.scrollFor(MainTab.HOME))
        assertEquals(0, state.scrollFor(MainTab.SERVERS))

        state.saveScroll(MainTab.HOME, 120)
        state.saveScroll(MainTab.SERVERS, 480)
        state.saveScroll(MainTab.SETTINGS, -10)

        assertEquals(120, state.scrollFor(MainTab.HOME))
        assertEquals(480, state.scrollFor(MainTab.SERVERS))
        assertEquals(0, state.scrollFor(MainTab.ROUTES))
        assertEquals(0, state.scrollFor(MainTab.PROTECTION))
        assertEquals(0, state.scrollFor(MainTab.SETTINGS))

        state.select(MainTab.SERVERS)
        assertEquals(120, state.scrollFor(MainTab.HOME))
        assertEquals(480, state.scrollFor(MainTab.SERVERS))
    }

    @Test
    fun milestoneCitationsAreEmptyForAllRealPanels() {
        for (tab in MainTab.values()) {
            assertEquals("", BottomNavState.milestoneCitation(tab))
        }
    }
}
