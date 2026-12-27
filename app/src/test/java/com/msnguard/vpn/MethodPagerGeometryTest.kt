package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * 3.5.58 — the pager's page geometry, proved without a device.
 *
 * "No piece of page one's frame remains on the left or right when the pager
 * rests on page two" is an arithmetic claim about where the pages are laid out
 * and where a switch settles. Both read [MethodPageGeometry], so these numbers
 * are the claim: one viewport per page, a resting scroll of exactly that, and a
 * peek function that really measures instead of always answering zero.
 */
class MethodPagerGeometryTest {

    private val viewport = 1080

    @Test
    fun pageOneStartsAtTheOrigin() {
        assertEquals(0, MethodPageGeometry.left(0, viewport))
    }

    @Test
    fun pageTwoStartsExactlyOneViewportIn() {
        assertEquals(viewport, MethodPageGeometry.left(1, viewport))
    }

    @Test
    fun restingOnPageOneLeavesNoPixelOfPageTwo() {
        val scrollX = MethodPageGeometry.left(0, viewport)
        assertEquals(0, MethodPageGeometry.restPeek(0, viewport, scrollX, 2))
    }

    @Test
    fun restingOnPageTwoLeavesNoPixelOfPageOne() {
        val scrollX = MethodPageGeometry.left(1, viewport)
        assertEquals(0, MethodPageGeometry.restPeek(1, viewport, scrollX, 2))
    }

    @Test
    fun aSettleOnePixelShortIsCaughtAsASliverOfTheNeighbour() {
        val scrollX = MethodPageGeometry.left(1, viewport) - 1
        assertEquals(1, MethodPageGeometry.restPeek(1, viewport, scrollX, 2))
    }

    @Test
    fun midSwipeReallyMeasuresTheNeighbour() {
        // Halfway between the pages the neighbour fills half the viewport: the
        // peek is measured, not a constant zero.
        assertEquals(viewport / 2, MethodPageGeometry.restPeek(0, viewport, viewport / 2, 2))
    }

    @Test
    fun theSwipeClampStopsWithTheLastPageFillingTheViewport() {
        val last = MethodPageGeometry.maxScroll(2, viewport)
        assertEquals(viewport, last)
        assertEquals(0, MethodPageGeometry.restPeek(1, viewport, last, 2))
    }

    @Test
    fun aZeroWidthViewportMeasuresNothing() {
        assertEquals(0, MethodPageGeometry.restPeek(0, 0, 0, 2))
        assertEquals(0, MethodPageGeometry.left(1, 0))
    }
}
