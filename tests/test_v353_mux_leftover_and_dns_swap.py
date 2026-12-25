"""3.5.53: the mux leftover, the DNS swap guards, and the aether cuts.

Reference: patterniha/PattNG @ 5f9c8a7b, V2rayNG/app/src/main/java/com/v2ray/ang.
Where the reference has the behaviour the pin names its file and line; where it
has nothing, the pin asserts only this app's own promise and says so.

The behavioural proof for the guard and the aether codec is the JVM suite
(DnsSwitchGuardTest.kt, V353TwoHopAndSniTest.kt); these pins lock the call sites
so that removing a real call — or dropping the JVM test — turns a check red.
"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "app", "src", "main", "java", "com", "msnguard", "vpn")
JVM_TESTS = os.path.join(ROOT, "app", "src", "test", "java", "com", "msnguard", "vpn")


def read(*parts):
    with open(os.path.join(SRC, *parts), encoding="utf-8") as f:
        return f.read()


def read_jvm(name):
    with open(os.path.join(JVM_TESTS, name), encoding="utf-8") as f:
        return f.read()


def block(text, start, length=2000):
    at = text.index(start)
    return text[at:at + length]


def joined(text):
    """Collapse a Kotlin block: `"a " + "b"` becomes one line, whitespace runs one space."""
    return " ".join(re.sub(r'"\s*\+\s*"', "", text).split())


class Part1MuxLeftover(unittest.TestCase):
    """The packetEncoding note must state the value's real fate — nothing is
    framed by it, and mux off does NOT stop UDP from being carried (3.5.54:
    the pinned core sends UDP over the ordinary connection when multiplex is
    absent, Xray-core proxy/vless/outbound/outbound.go:263-265) — and the
    unused multiplex builder is gone with its test aligned."""

    def setUp(self):
        self.builder = read("shard", "ShardOutboundBuilder.kt")

    def test_the_note_no_longer_claims_16_with_multiplex(self):
        # 3.5.52 removed ShardConfigs.muxFor (the only writer of 16); mux is off
        # unless the config says on and its default is 8 (AppConfig.kt:244-245).
        self.assertNotIn("xudpMaxInnerConns=16", self.builder)
        self.assertNotIn("settings.multiplex (xudpMaxInnerConns=16)", self.builder)
        self.assertNotIn("ShardConfigs.muxFor", self.builder,
                         "the note must not name the removed muxFor")

    def test_the_note_says_the_values_real_fate_and_mux_off(self):
        note = block(self.builder, "if (!p.packetEncoding.isNullOrBlank()) {", 2600)
        flat = joined(note)
        self.assertIn("value stays in the link only and frames nothing", flat,
                      "the fate must be explicit: kept in the link, read by nobody")
        self.assertIn("UDP still goes over the ordinary connection", flat,
                      "mux off must not claim UDP stops being carried")
        self.assertIn("muxXudpMaxInnerConns", flat,
                      "with mux on the pool is the profile's own field")
        # the claim that is now false must not come back in any shape
        self.assertNotRegex(flat, r"UDP is carried by settings\.multiplex \(xudpMaxInnerConns=1[0-9]")

    def test_the_unused_multiplex_builder_is_gone(self):
        # the reference builds the multiplex object only in
        # CoreOutboundBuilder.updateOutboundWithGlobalSettings (128-178); there is
        # no standalone three-argument builder. Ours had no production caller.
        self.assertNotIn("fun multiplex(maxInnerConns: Int", self.builder,
                         "no production caller: delete the unused helper")
        self.assertEqual(1, self.builder.count("fun multiplexFor("),
                         "multiplexFor is the only builder left")

    def test_the_aligned_test_no_longer_calls_the_removed_builder(self):
        test = read_jvm("ShardParityTest.kt")
        self.assertNotIn("ShardOutboundBuilder.multiplex(", test)
        self.assertIn("ShardOutboundBuilder.multiplexFor(", test)


class Part2DnsSwap(unittest.TestCase):
    """The DNS swap guard: a second DISCONNECT must not kill the second half;
    pause / reconnect / cancel-connect / another card mid-swap retire it.

    The reference has no DNS-only transport and no queued swap, so these pins
    assert this app's own promise (DnsSwitchGuard.kt's header).
    """

    def setUp(self):
        self.service = read("MsnGuardVpnService.kt")
        self.guard = read("DnsSwitchGuard.kt")
        self.main = read("MainActivity.kt")

    def test_pause_reconnect_cancel_retire_the_queued_swap(self):
        for action in ("ACTION_CANCEL_CONNECT -> {", "ACTION_PAUSE -> {", "ACTION_RECONNECT -> {"):
            # the branch ends where the next ACTION_ branch begins — a fixed
            # window would read the next branch's retire() and stay green when
            # this branch's own call is removed.
            at = self.service.index(action)
            end = self.service.index("\n            ACTION_", at + 1)
            branch = self.service[at:end]
            self.assertIn("DnsSwitchGuard.retire()", branch,
                          action + " must retire a queued DNS swap")

    def test_a_second_disconnect_keeps_the_swap_in_the_guards_own_terms(self):
        # behaviour lives in DnsSwitchGuard: the swap's own stop is remembered on
        # the guard (ownStopSeen) and a repeat of the same teardown returns true
        # instead of retiring. Pinned on the branch that does it, not on a name.
        disc = block(self.guard, "@Synchronized fun onDisconnected(): Boolean {", 900)
        self.assertIn("if (ownStopSeen == gen) return true", disc,
                      "a repeat DISCONNECTED from the same teardown must keep the waiter armed")
        self.assertIn("retireLocked()", disc,
                      "a stop that was never the swap's own still retires the waiter")

    def test_the_jvm_test_proves_the_repeat_disconnect_behaviour(self):
        self.assertIn("fun aRepeatDisconnectedFromTheSwapOwnStopKeepsTheWaiterArmed()",
                      read_jvm("DnsSwitchGuardTest.kt"),
                      "deleting the behavioural test must turn this red")
        self.assertIn("fun aDisconnectedThatWasNeverTheSwapOwnRetiresIt()",
                      read_jvm("DnsSwitchGuardTest.kt"))

    def test_another_card_mid_swap_retires_it(self):
        # the DNS bar calls stopForMasterDnsDial; a V2/settings card tap reaches
        # onV2DialTapped / onSettingsLinkDialTapped, which must retire the swap
        for name in ("private fun onV2DialTapped()", "private fun onSettingsLinkDialTapped()"):
            fn = block(self.main, name, 1400)
            self.assertIn("dnsSwitchGuard.retire()", fn,
                          name + " must retire a queued DNS swap")
            self.assertIn("masterDnsSwitchPending = false", fn)


class Part2Aether(unittest.TestCase):
    """aether notes reach the real clipboard and file paths, the masque_sni
    semicolon is refused loudly, the editor refuses a semicolon name before any
    write, and wg-over-masque follows the reference for host + outer."""

    def setUp(self):
        self.link = read("AetherLink.kt")
        self.main = read("MainActivity.kt")
        self.clip = read("DnsClipboardImport.kt")
        self.core = read("CoreConfig.kt")

    # ---- the note about text after the link, on both real paths ----

    def test_the_clipboard_target_carries_the_whole_text(self):
        # 3.5.54: each target carries THAT link's own text — the link plus the
        # words after it up to the next link — so the card of a second link
        # reports its own trailing text, not the first link's.
        self.assertIn("data class Settings(val link: String, val text: String = link)", self.clip)
        self.assertIn("for (found in AetherLink.linksWithTextIn(text)) out.add(Target.Settings(found.link, found.text))",
                      self.clip)

    def test_the_clipboard_call_site_passes_the_whole_text(self):
        call = block(self.main, "is DnsClipboardImport.Target.Settings ->", 200)
        self.assertIn("showSettingsLinkCard(target.text, editing = null)", call,
                      "the clipboard path must give the card the whole clipboard text")

    def test_the_file_path_passes_the_whole_text(self):
        # 3.5.54: the file path (readSettingsLink) was dead and is removed; the
        # card's own parsing contract is pinned just below.
        self.assertNotIn("private fun readSettingsLink(", self.main)

    def test_the_card_parses_the_whole_text_it_was_given(self):
        card = block(self.main, "private fun openSettingsLinkCard(", 1200)
        self.assertIn("val outcome = AetherLink.parse(text)", card)
        self.assertIn("val link = AetherLink.linkIn(text) ?: text", card,
                      "the store still keys on the link, never on the text around it")
        self.assertIn("AetherLinkStore.find(this, link)", card)

    # ---- the semicolon in masque_sni ----

    def test_masque_sni_semicolon_is_refused_loudly(self):
        # AetherFmt.kt:429-435 masqueSniOf refuses what the core refuses;
        # normalizeMasqueSni (:412) reports INVALID_MASQUE_SNI. The masque_sni
        # key must name the same refusal the sni key already names.
        fn = block(self.link, "internal fun sniFromMode(", 1000)
        self.assertIn("if (value == null) notes += Note.SNI_REFUSED", fn,
                      "a refused masque_sni list is a refusal, not a dropped value")
        self.assertNotIn("if (value == null) notes += Note.VALUE_DROPPED", fn)

    def test_editor_save_refuses_a_semicolon_name_before_any_write(self):
        save = block(self.main, 'content.addView(createSettingsButton(Strings.t("Save")) {\n            fun value(edit:', 3200)
        self.assertIn("AetherLink.sniOf(typedSni) == null", save,
                      "the editor must refuse the name the parser refuses")
        # the refusal returns before the candidate is built and written
        self.assertLess(save.index("AetherLink.sniOf(typedSni) == null"),
                        save.index("val candidate = draft.copy("))
        self.assertIn("AetherLink.Note.SNI_REFUSED",
                      block(self.main, "val checked = AetherLink.parse(link)", 400),
                      "and the round-trip check must refuse it too")

    # ---- wg-over-masque with host + outer, copied from the reference ----

    def test_wg_over_masque_is_two_hops_but_not_distinct_hops(self):
        # AetherOption.kt:27 twoHops: GOOL, MIM, WG_OVER_MASQUE;
        # AetherOption.kt:30 distinctHops: GOOL and MIM only.
        enum = block(self.link, "enum class Method(", 700)
        self.assertIn('WIREGUARD_IN_MASQUE("wg-over-masque", true, 2)', enum)
        self.assertIn('WARP_IN_WARP("gool", false, 2, true)', enum)
        self.assertIn('MASQUE_IN_MASQUE("mim", true, 2, true)', enum)
        self.assertIn("val distinctHops: Boolean = false", enum)

    def test_the_inner_hop_is_dropped_only_for_distinct_hops(self):
        # AetherFmt.kt:108 takeUnless { protocol.distinctHops && it.host == outer?.host }
        self.assertIn("val dedupedInner = if (method.distinctHops && inner != null && outer != null &&",
                      self.link)
        self.assertNotIn("val dedupedInner = if (method.hops == 2 && inner != null", self.link)

    def test_a_two_hop_link_ignores_its_host_like_the_reference(self):
        # AetherFmt.kt:106-115: the authority is read only for a one-hop shape.
        self.assertIn("gateway = if (method.hops == 1) gateway else null", self.link)
        self.assertIn('val endpoint = if (settings.method.hops == 1) settings.gateway.orEmpty() else ""',
                      self.link)

    def test_the_outer_pin_reaches_the_core_as_peer_and_inner_as_gool_peer(self):
        # AetherCoreManager.kt:481-482: WG_OVER_MASQUE passes --peer from the
        # outer hop and --gool-peer from the inner one.
        branch = block(self.core, '} else if (originalProtocol == "wireguard" && wgOverMasque(context)) {', 900)
        self.assertIn('out["AETHER_PEER"] = it', branch)
        self.assertNotIn('out["AETHER_WG_PEER"] = it', branch,
                         "the reference pins only --peer for this shape")
        inner = self.core.split('text("manual_inner_endpoint")')[-1][:900]
        self.assertIn('out["AETHER_GOOL_INNER"] = it', inner)

    def test_the_jvm_test_proves_the_two_hop_and_sni_behaviour(self):
        jvm = read_jvm("V353TwoHopAndSniTest.kt")
        for name in ("fun wgOverMasqueIsTwoHopsAndKeepsItsInnerHopOnTheOutersHost()",
                     "fun aSemicolonInMasqueSniIsRefusedAsARefusedNameNotADroppedValue()",
                     "fun textAfterTheLinkIsANoteAndTheLinkStillParses()"):
            self.assertIn(name, jvm, "deleting the behavioural test must turn this red")

    # ---- call-site audit: every path that opens the card ----

    def test_every_card_call_site_passes_text_not_a_cut_link(self):
        # clipboard and internet sheet pass their target's own text, a shared
        # intent its whole text, and the export path its own freshly built link
        # (no surrounding text). The file picker was removed in 3.5.54.
        calls = re.findall(r"showSettingsLinkCard\(([\w.]+)(?:, editing = [^)]+)?\)", self.main)
        self.assertEqual(4, len(calls), "the card has four call sites: %s" % calls)
        self.assertEqual(2, calls.count("target.text"),
                         "clipboard and the internet sheet both pass the target's text: %s" % calls)
        self.assertIn("shared", calls)
        self.assertIn("link", calls)
        self.assertNotIn("target.link", self.main,
                         "the clipboard path must not hand over the cut link alone")


if __name__ == "__main__":
    unittest.main()
