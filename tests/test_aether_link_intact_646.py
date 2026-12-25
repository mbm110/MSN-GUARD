"""3.5.44 (646): the aether:// settings links are untouched by the V2 work.

The V2 editor/link changes in 3.5.44 touch V2Configs, the shard formats and
the builder only; this file pins that the older aether:// flow still holds:
its own scheme and parser, the preview card, the Apply that is the only write,
the Cancel (the way back) that writes nothing, the refusal reasons, and the
saved entries with share/edit/delete. And that aether:// never enters the V2
parser, so a V2 change cannot claim or break it.
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


MAIN = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
LINK = read("app/src/main/java/com/msnguard/vpn/AetherLink.kt")
SETTINGS = read("app/src/main/java/com/msnguard/vpn/AetherLinkSettings.kt")
STORE = read("app/src/main/java/com/msnguard/vpn/AetherLinkStore.kt")
V2 = read("app/src/main/java/com/msnguard/vpn/V2Configs.kt")
SHARD_TYPE = read("app/src/main/java/com/msnguard/vpn/shard/ShardProfile.kt")


def block(name):
    """The body of a MainActivity function, by its signature."""
    start = MAIN.index(name)
    depth = 0
    at = MAIN.index("{", start)
    for i in range(at, len(MAIN)):
        if MAIN[i] == "{":
            depth += 1
        elif MAIN[i] == "}":
            depth -= 1
            if depth == 0:
                return MAIN[at:i + 1]
    raise AssertionError("unbalanced braces after " + name)


def has(test, source, pin):
    test.assertTrue(pin in source, "missing: " + pin[:80])


class TheLinkItself(unittest.TestCase):
    def test_aether_scheme_and_parser_are_unchanged(self):
        has(self, LINK, 'const val SCHEME = "aether://"')
        has(self, LINK, "fun isLink(text: String?): Boolean = text?.trim()?.startsWith(SCHEME) == true")
        has(self, LINK, "fun parse(text: String?): Outcome {")
        has(self, LINK, "if (!raw.startsWith(SCHEME)) return Outcome.No(Reason.NOT_A_LINK)")
        for reason in ("NOT_A_LINK", "UNREADABLE", "PSIPHON_ONLY", "TOR_ONLY", "NO_SETTINGS"):
            has(self, LINK, "Reason." + reason)
        has(self, LINK, "fun build(settings: Settings): String {")
        has(self, LINK, "fun preview(settings: Settings): List<Row> = WarpParams.fates(settings)")

    def test_the_v2_parser_never_claims_aether(self):
        # ShardType has no AETHER: the V2 dispatcher cannot return a profile for it.
        self.assertNotIn("AETHER", SHARD_TYPE)
        self.assertNotIn("aether", SHARD_TYPE.lower())
        # The V2 scheme table has no aether:// branch: only its doc comment names
        # AetherLinkStore.
        scheme = V2[V2.index("fun schemeOf(line: String): ShardType? = when {"):]
        scheme = scheme[:scheme.index("else -> null")]
        self.assertNotIn("aether", scheme.lower())
        parse = V2[V2.index("fun parseLine(line: String): ShardProfile?"):]
        parse = parse[:parse.index("\n    }")]
        for scheme in ("VLESS", "TROJAN", "SHADOWSOCKS", "SOCKS", "HYSTERIA2", "VMESS", "WIREGUARD", "MASQUE"):
            has(self, parse, "ShardType." + scheme + " ->")


class TheCardAndItsWayBack(unittest.TestCase):
    def test_a_tapped_aether_link_only_opens_the_card(self):
        tap = block("private fun handleShareLinkIntent(intent: Intent?) {")
        has(self, tap, "if (AetherLink.isLink(shared)) {")
        has(self, tap, "showSettingsLinkCard(shared, editing = null)")
        self.assertLess(tap.index("showSettingsLinkCard(shared"), tap.index("importMasterDnsLinks(shared"))
        # The aether branch returns before any other import path runs.
        aether = tap[tap.index("if (AetherLink.isLink(shared)) {"):]
        self.assertIn("return", aether[:aether.index("}") + 1] + aether[:aether.index("}", aether.index("}") + 1) + 1])

    def test_preview_comes_first_and_nothing_is_written_before_apply(self):
        card = block("private fun showSettingsLinkCard(text: String, editing: AetherLinkStore.Entry?) {")
        has(self, card, "val outcome = AetherLink.parse(text)")
        has(self, card, "val plan = AetherLinkSettings.plan(settings)")
        has(self, card, "AetherLink.preview(settings)")
        has(self, card, 'setNegativeButton(Strings.t("Cancel"), null)')
        has(self, card, 'setPositiveButton(Strings.t("Apply"), null)')
        apply_at = card.index("applySettingsLink(")
        self.assertLess(card.index("setOnShowListener"), apply_at)
        self.assertNotIn("AetherLinkSettings.write(", card)
        self.assertNotIn("AetherLinkStore.add(", card)
        self.assertNotIn("AetherLinkStore.update(", card)
        self.assertNotIn("AetherLinkStore.remove(", card)
        # The write sits inside the positive button's click listener.
        positive = card[card.index("dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE)"):]
        self.assertIn("applySettingsLink(", positive)
        self.assertIn("dialog.dismiss()", positive)

    def test_refusals_are_refusals(self):
        card = block("private fun showSettingsLinkCard(text: String, editing: AetherLinkStore.Entry?) {")
        has(self, card, "if (outcome is AetherLink.Outcome.No) {")
        has(self, card, "toastShort(settingsLinkRefusal(outcome.reason))")
        refusal = block("private fun settingsLinkRefusal(reason: AetherLink.Reason): String = when (reason) {")
        for reason in ("NOT_A_LINK", "UNREADABLE", "PSIPHON_ONLY", "TOR_ONLY", "NO_SETTINGS"):
            has(self, refusal, "AetherLink.Reason." + reason + " ->")
        # The card returns before the dialog on a refusal.
        self.assertLess(card.index("if (outcome is AetherLink.Outcome.No)"), card.index("MaterialAlertDialogBuilder"))

    def test_apply_writes_the_plan_then_the_entry(self):
        apply_fn = block("private fun applySettingsLink(")
        self.assertLess(apply_fn.index("AetherLinkSettings.write(this, plan)"), apply_fn.index("AetherLinkStore.add("))
        has(self, apply_fn, "AetherLinkStore.add(this, link, settings.label)")
        has(self, apply_fn, "AetherLinkStore.update(this, editing.id, link, settings.label)")
        has(self, apply_fn, "rebuildMasterDnsCards()")

    def test_the_way_back_is_the_cancel_and_the_edit_path(self):
        # Cancel is bound to nothing (no write); an edit only touches the entry
        # after Apply, and a clash is refused before the card opens.
        card = block("private fun showSettingsLinkCard(text: String, editing: AetherLinkStore.Entry?) {")
        has(self, card, 'setNegativeButton(Strings.t("Cancel"), null)')
        has(self, card, "if (editing != null) {")
        has(self, card, 'toastShort(Strings.t("Another saved setting already holds these values"))')
        # A duplicate is refused, not stored twice.
        has(self, card, "val existing = AetherLinkStore.find(this, link)")
        has(self, card, 'toastShort(Strings.tf("Already saved as %s", existing.label))')

    def test_saved_entries_keep_share_edit_and_delete(self):
        for pin in (
            "fun all(context: Context): List<Entry>",
            "fun find(context: Context, link: String): Entry?",
            "fun add(context: Context, link: String, label: String): Entry?",
            "fun update(context: Context, id: String, link: String, label: String): Boolean",
            "fun remove(context: Context, id: String)",
            "fun share(entry: Entry): String = entry.link",
        ):
            has(self, STORE, pin)
        has(self, MAIN, "AetherLinkStore.remove(")
        has(self, MAIN, "AetherLinkStore.update(")


if __name__ == "__main__":
    unittest.main()
