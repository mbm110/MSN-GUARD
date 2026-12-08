"""3.4.69: MASQUE leads the automatic outer ladder, and the chain is armed by
default again.

Two changes that only work together:

  change 1 — the ladder. `CHAIN_OUTER_LADDER` was `[wireguard, masque, gool]`
             since alpha46, and `raiseOuterLeg` started the walk on whichever rung
             had last worked (CHAIN_OUTER_PREF / chain_outer_transport), else on a
             plain-traffic hint, else on WireGuard. On this carrier that is the
             wrong end: WireGuard is the rung that gets broken, so a phone that
             had ever carried it spent every connect there. The ladder is now
             `[masque, wireguard, gool]` and an automatic raise always starts at
             its head — the same rule for Psiphon and for Tor, since both go
             through one function. Winning-rung history is still written (for a
             support log — nothing reads it back) but no longer picks the start.
             A pinned transport is untouched: one rung, tried once.

  change 2 — the default. `CHAIN_ARMED_DEFAULT` was false in MainActivity (and
             mirrored in the tile): selecting Psiphon on a fresh install meant
             plain Psiphon. With MASQUE leading, the chain's first rung is one
             that gets through, so the one-click default is the chained pair.
             Both constants move together or a tile connect on a fresh install
             raises a different shape than the button. An explicit off is still
             remembered — the key is written on every toggle — and Tor's default
             was already true and is not touched.

Structural checks only: they prove the code says this, not that a phone behaves
this way. Which rung a given SIM carries is only decidable on the device.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
CORE = (APP / "CoreConfig.kt").read_text(encoding="utf-8")
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
UI = (APP / "MainActivity.kt").read_text(encoding="utf-8")
TILE = (APP / "MsnGuardTileService.kt").read_text(encoding="utf-8")
TOR = (APP / "TorManager.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")


def body_of(text, signature):
    """The braces of the block that starts at `signature`, signature included."""
    start = text.index(signature)
    depth = 0
    for at in range(start, len(text)):
        if text[at] == "{":
            depth += 1
        elif text[at] == "}":
            depth -= 1
            if depth == 0:
                return text[start:at + 1]
    raise AssertionError(signature + " has no closing brace")


LADDER_MATCH = re.search(r"val CHAIN_OUTER_LADDER = listOf\(([^)]*)\)", CORE)
assert LADDER_MATCH is not None, "CHAIN_OUTER_LADDER not found"
LADDER = LADDER_MATCH.group(1)
LADDER = [entry.strip().strip('"') for entry in LADDER.split(",")]
RAISE = body_of(SERVICE, "private fun raiseOuterLeg(")


# ---- change 1: the ladder's head ------------------------------------------

class Change1LadderOrder(unittest.TestCase):
    """MASQUE is the first rung of the automatic outer ladder."""

    def test_the_ladder_leads_with_masque(self):
        self.assertEqual(["masque", "wireguard", "gool"], LADDER, "")

    def test_the_old_order_is_not_written_down_any_more(self):
        # No second copy of the old sequence left in a comment or another list.
        self.assertTrue('"wireguard", "masque"' not in CORE, "")

    def test_the_doc_no_longer_claims_wireguard_leads(self):
        # The alpha46 paragraph justified WireGuard-first; it must not survive the
        # reorder as a comment describing what the code no longer does.
        head = CORE[:CORE.index("val CHAIN_OUTER_LADDER")]
        head = head[head.rindex("/**"):]
        self.assertTrue("WireGuard leads" not in head, "")
        self.assertTrue("MASQUE leads" in head, "")
        self.assertTrue("3.4.69" in head, "")

    def test_a_pin_still_means_one_rung(self):
        # chainOuterCandidates is the only reader of the pin; a pinned transport
        # returns just itself, so MASQUE-first cannot touch it.
        candidates = body_of(CORE, "fun chainOuterCandidates(")
        self.assertTrue("CHAIN_OUTER_LADDER.contains(mode) -> listOf(mode)" in candidates, "")
        self.assertTrue("fun chainOuterIsAuto(context: Context, forTor: Boolean = false): Boolean =" in CORE, "")
        self.assertTrue("chainOuterCandidates(context, forTor).size > 1" in CORE, "")


# ---- change 2: where the walk starts --------------------------------------

class Change2StartAtTheHead(unittest.TestCase):
    """Every automatic raise begins at the ladder's head, for Psiphon and Tor."""

    def test_the_start_is_the_head(self):
        self.assertTrue("val start = 0" in RAISE, "the walk must begin at rung 0")

    def test_one_rule_serves_both_inner_tunnels(self):
        # Tor and Psiphon differ only in which pin and which record key they read;
        # the starting rung comes from the ladder, not from `inner`.
        self.assertEqual(1, RAISE.count("CoreConfig.chainOuterCandidates"), "")
        self.assertTrue("val forTor = inner == \"Tor\"" in RAISE, "")
        self.assertTrue("if (inner == \"Tor\") CHAIN_OUTER_TRANSPORT_TOR_PREF" in SERVICE, "")
        # No branch may pick a rung from the inner tunnel's name.
        for forbidden in ("if (forTor) \"masque\"", "inner == \"Tor\") 0", "when (inner)"):
            self.assertTrue(forbidden not in RAISE, forbidden)

    def test_the_remembered_rung_no_longer_picks_the_start(self):
        # The reads are gone; the write stays (history for a support log).
        for gone in (
            "getInt(CoreConfig.CHAIN_OUTER_PREF",
            "getString(CHAIN_OUTER_TRANSPORT_PREF",
            "PLAIN_WORKING_TRANSPORT_PREF",
            "namedIndex",
            "plainHint",
        ):
            self.assertTrue(gone not in RAISE, gone + " still steers the start")
        self.assertTrue("putInt(CoreConfig.CHAIN_OUTER_PREF, index)" in RAISE, "")
        self.assertTrue("putString(chainOuterTransportPref(inner), protocol)" in RAISE, "")

    def test_the_legacy_remap_is_gone_with_its_reader(self):
        # remapLegacyIndex existed only to keep a stored index meaningful to the
        # start rule. Nothing reads an index any more, so the remap must not be
        # left behind as dead code that looks load-bearing.
        self.assertTrue("remapLegacyIndex" not in SERVICE, "")
        self.assertTrue("OLD_LADDER = listOf" not in SERVICE, "")
        self.assertTrue("OLD_LADDER_SIZE" not in SERVICE, "")

    def test_the_ladder_is_walked_in_order(self):
        self.assertTrue("for (offset in ladder.indices)" in RAISE, "")
        self.assertTrue("val index = (start + offset) % ladder.size" in RAISE, "")
        self.assertTrue("Chain leg 1/2 attempt ${offset + 1}/${ladder.size}: " in RAISE, "")

    def test_the_log_says_which_ladder_is_walking(self):
        self.assertTrue("\"Chain: auto outer ladder \" +" in RAISE, "")
        self.assertTrue("ladder.joinToString(\" → \") { CoreConfig.chainOuterLabel(it) }" in RAISE, "")
        self.assertTrue("Chain: outer transport pinned to " in RAISE, "")

    def test_the_stale_hint_promise_is_not_logged(self):
        # recordWorkingPlainTransport used to promise the hint would be tried
        # first; with a fixed start that sentence is false.
        self.assertTrue("Psiphon-over-WARP will try it first" not in SERVICE, "")
        self.assertTrue('"recorded as history"' in SERVICE, "")


# ---- change 2: the fresh-install default ----------------------------------

def armed_default(text):
    match = re.search(r"const val CHAIN_ARMED_DEFAULT = (true|false)", text)
    if match is None:
        raise AssertionError("CHAIN_ARMED_DEFAULT is not declared as a literal")
    return match.group(1)


class Change3ArmedByDefault(unittest.TestCase):
    """The chain is armed on a fresh install, in both processes."""

    def test_the_default_is_on(self):
        self.assertEqual("true", armed_default(UI), "selecting Psiphon must mean the working pair")

    def test_the_tile_agrees_with_the_button(self):
        self.assertEqual(armed_default(UI), armed_default(TILE), "a tile connect must raise the same shape")

    def test_an_explicit_off_persists(self):
        # The default only applies while the key is absent: every toggle writes it,
        # so a user who turned the switch off must not be re-armed on next launch.
        armed = body_of(UI, "private fun chainArmed(")
        self.assertTrue(
            "preferences().getBoolean(chainPrefKey(protocol), chainDefault(protocol))" in armed, ""
        )
        setter = body_of(UI, "private fun setChainArmed(")
        self.assertTrue("preferences().edit().putBoolean(chainPrefKey(protocol), armed).apply()" in setter, "")

    def test_tor_was_already_on_and_is_untouched(self):
        self.assertTrue("const val CHAIN_ARMED_DEFAULT = true" in TOR, "")
        # Tor reads its own key with TorManager's default, so this change cannot
        # have flipped it: chainDefault asks TorManager for Tor.
        self.assertTrue(
            "if (protocol == Protocol.TOR) TorManager.CHAIN_ARMED_DEFAULT else CHAIN_ARMED_DEFAULT" in UI, ""
        )

    def test_the_comment_explains_the_default_it_ships(self):
        block = UI[:UI.index("const val CHAIN_ARMED_DEFAULT")]
        block = block[block.rindex("/**"):]
        self.assertTrue("armed by default" in block, "")
        self.assertTrue("Off by default" not in block, "")


# ---- version ---------------------------------------------------------------

class Version(unittest.TestCase):

    def test_version(self):
        self.assertTrue("versionCode = 584" in GRADLE, "")
        self.assertTrue('versionName = "3.4.76"' in GRADLE, "")


if __name__ == "__main__":
    unittest.main()
