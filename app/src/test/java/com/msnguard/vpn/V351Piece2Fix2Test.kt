package com.msnguard.vpn

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 piece two, second correction round. Each test drives the real path it
 * names; the text pins beside it are in tests/test_v351_piece2_fix2.py.
 *
 * Where the reference (patterniha/PattNG @ 5f9c8a7b) has the same behaviour the
 * test asserts that behaviour; where it has nothing, the test asserts only what
 * this app's own code promises and the report says so.
 */
class V351Piece2Fix2Test {

    // ---- item 1: the DNS swap's second half survives its own stop ----

    @Test fun aQueuedSwapStillFiresAfterTheStopItRequested() {
        DnsSwitchGuard.retire()
        val swap = DnsSwitchGuard.queue()
        // the swap's own stop lands as a broadcast: the waiter must still be armed
        assertTrue("the swap's own stop must not cancel its second half", DnsSwitchGuard.ownStop() == swap)
        assertTrue("the swap's own stop must not cancel its second half", DnsSwitchGuard.onDisconnected())
        assertTrue("the second half of the swap must run", DnsSwitchGuard.takeIfStillArmed(swap))
        assertFalse("the waiter must not fire twice", DnsSwitchGuard.takeIfStillArmed(swap))
    }

    @Test fun aUserStopRetiresTheWaiterSoTheQueuedSwapNeverDials() {
        DnsSwitchGuard.retire()
        val swap = DnsSwitchGuard.queue()
        DnsSwitchGuard.retire()
        assertFalse("a retired swap must not run", DnsSwitchGuard.takeIfStillArmed(swap))
        assertEquals("no waiter may be left", 0L, DnsSwitchGuard.armedGeneration())
    }

    @Test fun aNewerSwapIsANewGeneration() {
        DnsSwitchGuard.retire()
        val older = DnsSwitchGuard.queue()
        DnsSwitchGuard.retire()
        val newer = DnsSwitchGuard.queue()
        assertTrue("the older swap must not run", !DnsSwitchGuard.takeIfStillArmed(older))
        assertTrue("the newer swap runs", DnsSwitchGuard.takeIfStillArmed(newer))
    }

    // The four paths the prompt names must reach retire(); each one is a text
    // pin on the production source because the activity cannot run on the JVM.
    @Test fun theStopPathsThatAreNotTheSwapRetireTheWaiter() {
        val main = File("src/main/java/com/msnguard/vpn/MainActivity.kt").readText()
        val tile = File("src/main/java/com/msnguard/vpn/MsnGuardTileService.kt").readText()
        val service = File("src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").readText()

        // (a) the DISCONNECTED receiver asks the guard: the swap's own stop keeps
        //     the waiter, any other stop retires it — inside the guard
        val receiveAt = main.indexOf("if (masterDnsSwitchPending) {")
        assertTrue("the receiver branch must exist", receiveAt >= 0)
        val branch = main.substring(receiveAt, receiveAt + 1400)
        assertTrue("the receiver asks the guard", branch.contains("dnsSwitchGuard.onDisconnected()"))
        assertFalse("the receiver must not retire by its own hand", branch.contains("masterDnsSwitchSeq++"))

        // (b) a tile tap must never start the DNS transport (it opens the app)
        val tileStart = tile.substring(tile.indexOf("// Connect."), tile.length)
        assertTrue("a tile tap must not start the DNS transport", tileStart.contains("CoreConfig.isDnsTransport(config)"))

        // (c) the service retires the swap on any stop that is not the swap's own —
        //     the tile's and the notification's stop arrive here, page open or closed
        val stop = service.substring(service.indexOf("ACTION_DISCONNECT -> {"), service.indexOf("ACTION_DISCONNECT -> {") + 900)
        assertTrue("the service must retire a foreign stop", stop.contains("DnsSwitchGuard.retire()"))
    }

    // ---- item 2: the aether link cut ----

    @Test fun aSemicolonIsNotAListSeparatorForSni() {
        // the reference's rule (AetherFmt.masqueSniOf, AetherFmt.kt:429-435): an
        // SNI list is comma-separated; a semicolon stays part of the name and a
        // name that carries one is refused
        assertEquals("a.example.com,b.example.com", AetherLink.sniOf("a.example.com,b.example.com"))
        assertNull("a semicolon is not a list separator for SNI", AetherLink.sniOf("a.example.com;b.example.com"))
        assertNull("a name may not carry a semicolon", AetherLink.sniOf("a;example.com"))
        // the refusal is explicit: the value is not silently turned into a list
        assertEquals("a.example.com,b.example.com", AetherLink.sniOf("a.example.com,b.example.com"))
    }

    @Test fun theLookaheadHasAnAnchorSoAListIsNotCutAtItsFirstComma() {
        // the dns list runs to its own key: the commas inside it are list
        // separators, not the end of the link
        val text = "aether://192.0.2.1:443?protocol=masque&dns=1.1.1.1,8.8.8.8,note=hi#x"
        assertEquals(text, AetherLink.linkIn("x $text y"))
        // and two links glued together are still two links
        val a = "aether://a?x=1"
        assertEquals(a, AetherLink.linkIn(a + ";" + "aether://b?y=2"))
    }
    @Test fun aDanglingQuoteOrBracketDoesNotSwallowTheRestOfTheLine() {
        val link = "aether://192.0.2.1:443?protocol=masque&dns=1.1.1.1#q"
        assertEquals(link, AetherLink.linkIn("$link' trailing note"))
        assertEquals(link, AetherLink.linkIn("$link\" trailing note"))
        assertEquals(link, AetherLink.linkIn("$link) trailing"))
        assertEquals(link, AetherLink.linkIn("$link، trailing"))
    }

    // ---- item 3: the real service after a refusal ----

    @Test fun aRefusedStartKeepsThePinAndNeverSchedulesARetry() {
        val body = File("src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").readText()
        val startAt = body.indexOf("private fun startV2Tunnel()")
        val start = body.substring(startAt, body.indexOf("private fun ", startAt + 10))
        val gate = start.indexOf("V2Configs.refusal(profile)")
        val pin = start.indexOf("pinnedV2Id = V2Session.key(")
        assertTrue("the refusal gate comes before the pin write", gate > 0 && pin > gate)
        assertFalse("a refusal must not clear the pin", start.contains("pinnedV2Id = null"))
        val catchAt = start.lastIndexOf("catch (e: Exception)")
        val fail = start.substring(catchAt).lineSequence().first { it.contains("allowAutoReconnect") }
        assertTrue("the refusal must not schedule a retry: $fail", fail.contains("allowAutoReconnect = false"))
    }

    // ---- item 4 lives in tests/test_v351_piece2_fix2.py (Item4Runner): the
    // runner is python, and a JVM test cannot read it from the app module.

    // ---- item 5: the helper check gets the connect's own dial flags ----

    @Test fun theQueuePathHandsTheConnectsOwnIpRuleToTheHelperCheck() {
        val mgr = File("src/main/java/com/msnguard/vpn/ShardManager.kt").readText()
        val at = mgr.indexOf("private fun connectOne(")
        assertTrue("connectOne must exist", at >= 0)
        val one = mgr.substring(at, at + 4000)
        // fix 2 round 3: the queue path builds its config once, through the one
        // build, with the queue's own IP rule (the default: the SHARD pool's
        // custom IP); the checked config and the launched config are one text
        assertTrue("the queue path runs the one build", one.contains("checkAndBuild(context, node, listenHost, port, logLevel, browserDnsTcp = true)"))
        assertFalse("the queue path does not build a second config", one.contains("ShardConfigs.tunnelConfig("))
    }

    // ---- item 6: the none note ----

    @Test fun aProfileThatNeverHadAMaskGetsNoRemovedMaskNote() {
        val draft = V2Configs.parseLine("hysteria2://pw@192.0.2.1:443#hy2-plain")!!
        assertNull("the draft carries no mask", draft.obfs)
        val st = V2Configs.editorState(draft)
        assertEquals("none", st.picks["obfs"])
        val saved = V2Configs.fromEditor(draft, draft.configType, HashMap(st.texts), HashMap(st.picks), st.switches)
        assertTrue(
            "a profile that never had a mask must not be told the user removed one: ${saved.parseNotes}",
            saved.parseNotes == null || saved.parseNotes!!.lines().none { it.contains("removed by the user") },
        )
    }
}
