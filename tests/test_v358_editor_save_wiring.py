"""3.5.58: the editor's save wiring and the notes (source contracts).

The Kotlin tests (V358EditorSaveNotesTest) prove the behaviour of the V2Configs
and ShardOutboundBuilder entry points.  This file pins the MainActivity call
sites that hand those entry points their values, because a call site left
behind would silently make the behaviour proof a lie:

 1. item 1: the editor builds its NetworkFieldMemory from the profile's own
    memory and hands it to every fromEditor call (Save and the cert fetch), so
    an edit to the previous network survives the save on the new one.
 2. item 6: a saved card whose link cannot be read is refused by
    V2Configs.draftForEdit before any blank VLESS draft is made, so the card is
    never rewritten.
 3. item 3: the targetStrategy dropdown says plainly what an empty pick means.
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
MAIN = (ROOT / "app/src/main/java/com/msnguard/vpn/MainActivity.kt").read_text(encoding="utf-8")
V2 = (ROOT / "app/src/main/java/com/msnguard/vpn/V2Configs.kt").read_text(encoding="utf-8")
PROFILE = (ROOT / "app/src/main/java/com/msnguard/vpn/shard/ShardProfile.kt").read_text(encoding="utf-8")
FMTBASE = (ROOT / "app/src/main/java/com/msnguard/vpn/shard/ShardFmtBase.kt").read_text(encoding="utf-8")
BUILDER = (ROOT / "app/src/main/java/com/msnguard/vpn/shard/ShardOutboundBuilder.kt").read_text(encoding="utf-8")


class V358EditorSaveWiringTest(unittest.TestCase):

    def test_the_editor_memory_is_built_from_the_profile_and_handed_to_every_save(self):
        self.assertIn(
            "val netFields = V2Configs.NetworkFieldMemory(\n"
            "            picks[\"network\"], texts[\"host\"], texts[\"path\"], picks[\"headerType\"], draft.netMemo,\n"
            "        )",
            MAIN,
        )
        self.assertIn("val out = V2Configs.fromEditor(draft, type, texts, picks, switches, netFields)", MAIN)
        self.assertIn("val built = V2Configs.fromEditor(draft, type, texts, picks, switches, netFields)", MAIN)
        self.assertNotIn("V2Configs.fromEditor(draft, type, texts, picks, switches)\n", MAIN)

    def test_an_unreadable_saved_card_is_refused_before_a_blank_vless_draft(self):
        self.assertIn("val draft = V2Configs.draftForEdit(originalLink, savedCard = current != null)", MAIN)
        self.assertIn("if (draft == null) {\n            ConnectionLog.record(\"V2 card not opened", MAIN)
        self.assertNotIn("val draft = original?.copy() ?: com.msnguard.vpn.shard.ShardProfile.create(", MAIN)
        self.assertIn("fun draftForEdit(link: String?, savedCard: Boolean): ShardProfile?", V2)

    def test_the_target_strategy_dropdown_says_what_empty_means(self):
        self.assertEqual(
            MAIN.count("V2Configs.targetStrategyOptions(), form, helper = Strings.t(\"Empty = AsIs (the default)\")"),
            2,
            "both targetStrategy picks (WireGuard's and the shared one) carry the helper",
        )

    def test_the_network_memory_round_trips_through_the_link(self):
        self.assertIn("var netMemo: String? = null", PROFILE)
        self.assertIn("add(\"netMemo\", p.netMemo)", V2)
        self.assertIn("config.netMemo = qp[\"netMemo\"]?.takeIf { it.isNotBlank() }", FMTBASE)
        self.assertIn("\"netMemo\"", FMTBASE)
        self.assertIn("fun memo(exclude: String?): String?", V2)
        self.assertIn("fun of(draft: ShardProfile): NetworkFieldMemory", V2)

    def test_the_notes_name_the_three_leftovers_at_save(self):
        self.assertIn("fun leftoverAndOutsideNotes(", BUILDER)
        self.assertIn("out.addAll(leftoverAndOutsideNotes(p))", BUILDER)


if __name__ == "__main__":
    unittest.main()
