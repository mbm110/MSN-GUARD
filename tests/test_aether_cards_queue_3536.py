"""3.5.54 bug 3, source half: several aether:// links in one text.

The JVM half is app/src/test/java/com/msnguard/vpn/AetherMultiLinkCardTest.kt
(linksWithTextIn: each link once and in order with its own following text;
AetherCards: one card open at a time). This half pins the wiring:

- DnsClipboardImport hands each link its own text (AetherLink.linksWithTextIn).
- MainActivity's card opener goes through AetherCards.offer, and the dialog is
  built only from the presenter (openSettingsLinkCard): no loop builds two.
- The card's dismiss calls done(), so the next queued card opens only then.

RED on 087e576: DnsClipboardImport passed the WHOLE text with every link, and
MainActivity built a card per target in a loop (two dialogs back to back).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
UI = (APP / "MainActivity.kt").read_text(encoding="utf-8")
CLIP = (APP / "DnsClipboardImport.kt").read_text(encoding="utf-8")
CARDS = (APP / "AetherCards.kt")
CARDS = CARDS.read_text(encoding="utf-8") if CARDS.exists() else ""


def block(marker):
    at = UI.index(marker)
    m = re.compile(r"\n    (private |internal |override )?fun ").search(UI, at + 10)
    return UI[at:m.start() if m else len(UI)]


class OneCardAtATime(unittest.TestCase):

    def test_the_clipboard_target_carries_its_own_link_text(self):
        self.assertIn("for (found in AetherLink.linksWithTextIn(text))", CLIP)
        self.assertIn("Target.Settings(found.link, found.text)", CLIP)
        self.assertNotIn("for (link in AetherLink.linksIn(text)) out.add(Target.Settings(link, text))", CLIP)

    def test_the_card_opener_only_offers_to_the_queue(self):
        fn = block("private fun showSettingsLinkCard(")
        self.assertIn("settingsCards.offer(PendingSettingsCard(text, editing))", fn)
        self.assertNotIn("AlertDialog", fn, "the opener must not build the dialog itself")

    def test_the_queue_presents_one_card_and_waits_for_done(self):
        self.assertIn("private val settingsCards = AetherCards<PendingSettingsCard>", UI)
        self.assertIn("openSettingsLinkCard(card, done)", UI)
        # the dialog is built in exactly one place: the presenter
        self.assertEqual(1, UI.count("private fun openSettingsLinkCard("))
        card = block("private fun openSettingsLinkCard(")
        self.assertEqual(1, card.count("MaterialAlertDialogBuilder(this)"),
                         "one builder for the settings card, inside the presenter")
        self.assertIn("val dialog = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)", card)

    def test_the_dialog_dismiss_hands_over_to_the_next_card(self):
        card = block("private fun openSettingsLinkCard(")
        self.assertIn("dialog.setOnDismissListener { done() }", card)
        # Apply runs before the dismiss that releases the queue slot.
        shown = card[card.index("dialog.setOnShowListener"):]
        self.assertIn("applySettingsLink(settings, plan, editing)", shown)
        self.assertLess(shown.index("applySettingsLink(settings, plan, editing)"),
                        shown.index("dialog.dismiss()"))

    def test_a_refused_card_also_hands_over(self):
        card = block("private fun openSettingsLinkCard(")
        self.assertGreaterEqual(card.count("done()"), 4,
                                "refusal paths and the dismiss listener all call done()")

    def test_the_queue_class_is_pure_and_guards_a_doubled_done(self):
        self.assertIn("internal class AetherCards<T>", CARDS)
        self.assertIn("if (open) return", CARDS)
        self.assertIn("if (closed) return@present", CARDS)
        self.assertNotIn("import android", CARDS, "the queue must stay JVM-testable")


class CardCallSitesAreCounted(unittest.TestCase):
    """Audit: every path that opens the card, and only these four."""

    def test_exactly_four_card_call_sites(self):
        calls = re.findall(r"showSettingsLinkCard\(([\w.]+)(?:, editing = [^)]+)?\)", UI)
        self.assertEqual(4, len(calls), "the card has four call sites: %s" % calls)
        self.assertEqual(2, calls.count("target.text"),
                         "clipboard and the internet sheet both pass the target's text: %s" % calls)
        self.assertIn("shared", calls)
        self.assertIn("link", calls)
        self.assertNotIn("target.link", UI,
                         "the clipboard path must not hand over the cut link alone")

    def test_only_the_clipboard_router_feeds_the_sheet_and_clipboard(self):
        self.assertGreaterEqual(UI.count("is DnsClipboardImport.Target.Settings -> showSettingsLinkCard(target.text, editing = null)"), 2)


if __name__ == "__main__":
    unittest.main()
