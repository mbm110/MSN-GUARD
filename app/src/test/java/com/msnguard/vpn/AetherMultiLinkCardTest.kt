package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.54 bug 3: several aether:// links in one text.
 *
 * Each link is read once and in the order it was written; the card for a link
 * carries only the text after THAT link, so a second link's card reports its
 * own words; and a card is built only after the previous one closed, so two
 * dialogs are never built back to back.
 *
 * RED on 087e576: AetherLink had linksIn only (links without their text) and
 * MainActivity built every card in a loop.
 */
class AetherMultiLinkCardTest {

    private val first = AetherLink.build(
        AetherLink.Settings(method = AetherLink.Method.WIREGUARD, outer = "192.0.2.10:443", label = "one"),
    )
    private val second = AetherLink.build(
        AetherLink.Settings(method = AetherLink.Method.WIREGUARD, outer = "192.0.2.20:443", label = "two"),
    )
    private val third = AetherLink.build(
        AetherLink.Settings(method = AetherLink.Method.WIREGUARD, outer = "192.0.2.30:443", label = "three"),
    )

    @Test fun everyLinkComesOnceAndInTheOrderItWasWritten() {
        val text = "$first first-wording\n$second second-wording\n$third third-wording"
        val found = AetherLink.linksWithTextIn(text)
        assertEquals(listOf(first, second, third), found.map { it.link })
        // the same link twice is one card
        assertEquals(1, AetherLink.linksWithTextIn("$first\n$first").size)
    }

    @Test fun aLinksCardCarriesOnlyTheTextAfterThatLink() {
        val text = "$first first-wording\n$second second-wording"
        val found = AetherLink.linksWithTextIn(text)
        assertTrue("the first card keeps the words after the first link", found[0].text.endsWith("first-wording"))
        assertTrue("the second card starts at its own link", found[1].text.startsWith(second))
        assertTrue("the second card keeps the words after the second link", found[1].text.contains("second-wording"))
        assertFalse("the second card must not carry the first link's words", found[1].text.contains("first-wording"))
    }

    @Test fun eachCardParsesItsOwnLinkAndNamesItsOwnTrailingText() {
        val text = "$first first-wording\n$second second-wording"
        val found = AetherLink.linksWithTextIn(text)
        val secondCard = AetherLink.parse(found[1].text) as AetherLink.Outcome.Ok
        assertEquals("two", secondCard.settings.label)
        assertTrue(
            "the text after the second link is named on its own card",
            secondCard.notes.contains(AetherLink.Note.TEXT_AFTER_LINK),
        )
    }

    @Test fun oneCardIsOpenAtATimeInOrderAndADoubledDoneCannotSkip() {
        val shown = ArrayList<String>()
        val done = ArrayList<() -> Unit>()
        val queue = AetherCards<String> { item, closed ->
            shown += item
            done += closed
        }
        queue.offer("one")
        queue.offer("two")
        queue.offer("three")
        assertEquals("only the first card is built while it is open", listOf("one"), shown)
        assertEquals(2, queue.waiting)
        assertTrue(queue.isOpen)

        done[0]()
        assertEquals("closing the first builds the second, not both", listOf("one", "two"), shown)
        assertEquals(1, queue.waiting)

        done[0]()
        assertEquals("a doubled done of a closed card cannot advance again", listOf("one", "two"), shown)

        done[1]()
        assertEquals(listOf("one", "two", "three"), shown)
        done[2]()
        assertFalse(queue.isOpen)
        assertEquals(0, queue.waiting)
    }

    @Test fun aRefusedCardHandsOverToTheNextOneAtOnce() {
        val shown = ArrayList<String>()
        val queue = AetherCards<String> { item, closed ->
            shown += item
            closed()
        }
        queue.offer("a")
        queue.offer("b")
        queue.offer("c")
        assertEquals(listOf("a", "b", "c"), shown)
        assertFalse(queue.isOpen)
    }
}
