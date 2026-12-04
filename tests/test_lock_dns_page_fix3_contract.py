#!/usr/bin/env python3
"""Contract: the Locked Profile DNS page (3.4.51, slipnet-locked, fix 3).

Three defects, each pinned against the real Kotlin sources:

1. The resolver box was empty on a locked profile: the three resolver rows are
   re-parented into `resolverHost` only inside `applyBasicRows`, which returns
   early for `lockedView` — so the container was blank. It must be filled in
   `applyLockedRows`, and the field must open with the record's own list.
2. "Per-query payload" is gone; every DNS method says "DNS Query Size" and the
   row is a SlipNet-style picker (Full / 100 / 80 / 60 / 50 / Custom).
3. A toggle must not lose its animation to a rebuild: rebuilds are delayed past
   the switch animation, and a switch that only writes state does not rebuild
   at all.

Run: python3 tests/test_lock_dns_page_fix3_contract.py
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
UI = (APP / "MainActivity.kt").read_text(encoding="utf-8")


def slice_between(text, start, end):
    """The text from `start` up to the next `end` (both literals)."""
    i = text.index(start)
    j = text.index(end, i)
    return text[i:j]


class LockedResolverBox(unittest.TestCase):
    """Fix 1: the box exists on the locked page and carries the record's list."""

    def setUp(self):
        self.locked = slice_between(UI, "val applyLockedRows: () -> Unit = {", "applyBasicRows = rows@{")

    def test_locked_path_fills_resolver_host(self):
        for row in ("resolverSourceRow", 'rowViews["resolvers"]', "importResolversRow"):
            self.assertIn(
                f"reparent(resolverHost, {row})", self.locked,
                f"locked page must re-parent {row} into resolverHost",
            )

    def test_locked_path_does_not_double_print_the_box(self):
        # buildSlipNetSection already adds resolverHost (or the hidden count);
        # the locked body must not add it a second time.
        self.assertNotIn("basicBody.addView(resolverHost)", self.locked)

    def test_locked_field_prefills_the_records_own_list(self):
        block = slice_between(UI, 'val resolverField = field("resolvers"', "resolverEdit = resolverField")
        self.assertIn("lockedView -> existing?.resolvers.orEmpty()", block)
        # Hidden stays hidden: nothing is painted there.
        self.assertLess(
            block.index("existing?.resolversHidden == true -> \"\""),
            block.index("lockedView -> existing?.resolvers.orEmpty()"),
            "the hidden guard must come first",
        )

    def test_hidden_list_shows_only_its_count(self):
        block = slice_between(UI, "if (lockedView && hiddenResolverCount >= 0) {", "if (manyResolvers)")
        self.assertIn('Strings.tf("%d resolvers (hidden)", hiddenResolverCount)', block)
        self.assertIn("} else {\n                rows.add(resolverHost)", block)

    def test_slipnet_labels(self):
        self.assertIn('field("resolvers", Strings.t("DNS Resolver")', UI)
        self.assertIn('Strings.t("IP or domain (host:port)")', UI)

    def test_transport_is_four_buttons(self):
        block = slice_between(UI, "val transportRow = segmented(", "val dohLabels")
        self.assertIn('listOf("UDP", "TCP", "DoT", "DoH")', block)

    def test_resolver_mode_is_reliable_fast(self):
        block = slice_between(UI, "val resolverModeRow = segmented(", "val spreadRow")
        self.assertIn('Strings.t("Reliable"), Strings.t("Fast")', block)


class QuerySizePicker(unittest.TestCase):
    """Fix 2: one name and one picker everywhere."""

    def test_old_name_is_gone(self):
        self.assertNotIn("Per-query payload", UI)

    def test_payload_row_uses_the_picker(self):
        self.assertIn(
            'val payloadRow = querySizePicker(\n            Strings.t("DNS Query Size"), s.dnsPayloadSize, 0, 0..1500,',
            UI,
        )

    def test_soar_row_uses_the_picker(self):
        block = slice_between(UI, "val querySizeRow = querySizePicker(", ") { n -> update { it.copy(soarQuerySize = n) } }")
        self.assertIn('Strings.t("DNS Query Size")', block)

    def test_full_is_the_engines_own_no_cap_value(self):
        # dnsPayloadSize: 0 is "full capacity" in the model, so Full -> 0.
        model = (APP / "SlipNetSettings.kt").read_text(encoding="utf-8")
        self.assertIn("val dnsPayloadSize: Int = 0", model)
        self.assertIn('if (current == fullValue) Strings.t("Full capacity — fastest, largest queries")', UI)

    def test_dialog_offers_the_five_presets_and_custom(self):
        block = slice_between(UI, "fun showPicker() {", "fieldView.setOnClickListener")
        for label in ("Full — full capacity, fastest", "100 — ", "80 — ", "60 — ", "50 — ", "Custom…"):
            self.assertIn(label, block)
        self.assertIn("askCustom()", block)


class ToggleSmoothness(unittest.TestCase):
    """Fix 3: no rebuild may cut a switch's animation."""

    def test_rebuild_is_delayed_past_the_animation(self):
        self.assertIn(
            "onRebuild = { basicBody.postDelayed({ rebuildCottenSection?.invoke() }, 280) }",
            UI,
        )

    def test_auto_tune_flips_visibility_in_place(self):
        block = slice_between(UI, "val autoTuneRow = toggle(", "val stealthRow = toggle(")
        self.assertIn("payloadRow.visibility = if (on) View.GONE else View.VISIBLE", block)
        # The rebuild it still needs is the delayed one, never a direct call
        # that would detach the switch mid-animation.
        self.assertIn("rebuildSoon()", block)
        self.assertNotIn("onRebuild()", block)

    def test_authoritative_rebuilds_only_when_a_row_appears(self):
        block = slice_between(UI, "val authoritativeRow = toggle(", "// Declared before the auto-tune switch")
        self.assertIn("if (was != now) rebuildSoon()", block)

    def test_state_only_controls_do_not_rebuild(self):
        stealth = slice_between(UI, "val stealthRow = toggle(", "// ---- VayDNS ----")
        self.assertNotIn("rebuildSoon()", stealth)
        doh = slice_between(UI, "val dohServerRow = group(", "val dohUrlRow")
        self.assertNotIn("rebuildSoon()", doh)

    def test_toggle_builds_the_switch_before_any_callback_state(self):
        block = slice_between(UI, "fun toggle(title: String", "val ssh = MasterDnsConfigs.isSshMode(engine)")
        self.assertIn("setOnCheckedChangeListener { _, value -> onChange(value) }", block)


if __name__ == "__main__":
    unittest.main(verbosity=0)
