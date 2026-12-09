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
        # 3.4.61 lets the locked body add it for Storm/Cotten, but only when no
        # engine block claimed it — and then exactly once.
        self.assertIn("if (resolverHost.parent == null)", self.locked)
        self.assertLessEqual(self.locked.count("basicBody.addView(resolverHost)"), 1)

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

    def test_dialog_offers_the_presets_and_custom_in_one_sheet(self):
        block = slice_between(UI, "fun showPicker() {", "fieldView.setOnClickListener")
        # Fix 5 replaced the list dialog plus a second Custom sheet with one
        # radio sheet: no setItems, no askCustom, one dialog builder.
        self.assertNotIn("setItems(", block)
        self.assertNotIn("askCustom", UI)
        self.assertEqual(block.count("MaterialAlertDialogBuilder(this)"), 1)
        self.assertIn("ArrayList<android.widget.RadioButton>()", block)
        self.assertIn('Strings.t("Custom")', block)
        for subtitle in (
            "Full capacity — fastest, largest queries",
            "large, good balance",
            "medium, less conspicuous",
            "small, stealthier",
            "minimum, most stealthy",
        ):
            self.assertIn(subtitle, block)


class QuerySizeDialogFix5(unittest.TestCase):
    """§1: one sheet, radio rows, inline Custom, real Cancel/OK."""

    def drawer(self):
        return slice_between(UI, "fun showPicker() {", "fieldView.setOnClickListener")

    def test_current_value_is_ticked_before_the_sheet_opens(self):
        block = self.drawer()
        # Three branches: Full, an existing preset, otherwise Custom.
        self.assertIn("current == fullValue -> 0", block)
        self.assertIn("presets.contains(current) -> presets.indexOf(current)", block)
        self.assertIn("else -> customIndex", block)
        self.assertIn("radio.isChecked = i == chosen", block)

    def test_custom_field_is_inline_and_never_prefilled_with_zero(self):
        block = self.drawer()
        # The field lives in the same dialog, beside its own radio.
        self.assertIn("addRow(customIndex, Strings.t(\"Custom\"), null, customEdit)", block)
        # Only a real, non-preset stored number fills it — 0 is never a value.
        self.assertIn(
            "if (current != fullValue && !presets.contains(current)) setText(current.toString())",
            block,
        )

    def test_custom_field_is_locked_until_custom_is_chosen(self):
        block = self.drawer()
        self.assertIn("customEdit.isEnabled = chosen == customIndex", block)

    def test_ok_applies_and_closes(self):
        block = self.drawer()
        self.assertIn("dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener", block)
        # Both branches funnel into one apply path.
        self.assertIn("current = picked", block)
        self.assertIn("onChange(current)", block)
        self.assertIn("dialog.dismiss()", block)

    def test_cancel_closes_without_writing(self):
        block = slice_between(
            self.drawer(),
            "dialog.getButton(android.app.AlertDialog.BUTTON_NEGATIVE).setOnClickListener",
            "dialog.show()",
        )
        self.assertIn("dialog.dismiss()", block)
        self.assertNotIn("onChange(", block)
        self.assertNotIn("current =", block)

    def test_out_of_range_custom_keeps_the_sheet_open(self):
        block = self.drawer()
        # No coerceIn, no silent save: the branch explains and the dialog stays.
        self.assertIn("if (n == null || n !in range)", block)
        self.assertIn("customError.text = Strings.tf(", block)
        self.assertIn("customError.visibility = View.VISIBLE", block)
        self.assertNotIn("coerceIn(range)", block)
        # Returning null is what skips the apply-and-dismiss block.
        self.assertIn("null\n                            } else n", block)

    def test_presets_outside_the_row_range_are_not_offered(self):
        # Soar's floor is 64, so a "50" row would have been a lie: filtered out.
        self.assertIn(".filter { it == fullValue || it in range }", UI)
        self.assertIn("val MIN_SOAR_QUERY = 64", (APP / "SlipNetSettings.kt").read_text())
        self.assertIn("val MAX_SOAR_QUERY = 253", (APP / "SlipNetSettings.kt").read_text())

    def test_whole_row_opens_the_picker_not_only_the_box(self):
        block = slice_between(UI, "fun querySizePicker(", "val ssh = MasterDnsConfigs.isSshMode(engine)")
        self.assertIn("wrap.setOnClickListener { showPicker() }", block)
        self.assertNotIn("wrap.isClickable = false", block)
        # The chevron from fix 4 stays.
        self.assertIn("box.setEndIconOnClickListener { showPicker() }", block)

    def test_the_sheet_speaks_every_language(self):
        strings = (APP / "Strings.kt").read_text()
        russian = (APP / "RussianStrings.kt").read_text()
        for key in (
            "DNS Query Size",
            "Bytes per query (%s to %s).",
            "Full capacity — fastest, largest queries",
            "large, good balance",
            "medium, less conspicuous",
            "small, stealthier",
            "minimum, most stealthy",
        ):
            with self.subTest(key=key):
                self.assertIn(f'"{key}" to Triple(', strings)
                self.assertIn(f'"{key}" to "', russian)


# §2 audit: one row per control. The marker finds the row's builder call, the
# field is the SlipNetSettings value it must write.
CONTROLS = [
    ("val transportRow = segmented(", "dnsTransport"),
    ("val dohServerRow = group(Strings.t(\"DoH server\")", "dohUrl"),
    ("val dohUrlRow = text(", "dohUrl"),
    ("val resolverModeRow = segmented(", "resolverMode"),
    ("val spreadRow = number(", "rrSpreadCount"),
    ("val authoritativeRow = toggle(", "dnsttAuthoritative"),
    ("val payloadRow = querySizePicker(", "dnsPayloadSize"),
    ("val autoTuneRow = toggle(", "dnsAutoTune"),
    ("val stealthRow = toggle(", "noizdnsStealth"),
    ("val vayCompatRow = toggle(", "vaydnsDnsttCompat"),
    ("val recordTypeRow = choice(", "vaydnsRecordType"),
    ("val maxQnameRow = number(", "vaydnsMaxQnameLen"),
    ("val rpsRow = number(", "vaydnsRps"),
    ("val idleRow = number(", "vaydnsIdleTimeout"),
    ("val keepaliveRow = number(", "vaydnsKeepalive"),
    ("val udpTimeoutRow = number(", "vaydnsUdpTimeout"),
    ("val maxLabelsRow = number(", "vaydnsMaxNumLabels"),
    ("val clientIdRow = number(", "vaydnsClientIdSize"),
    ("val discoveryRow = toggle(", "soarDiscovery"),
    ("val discoveryListRow = choice(", "soarDiscoveryList"),
    ("val countryRow = choice(", "soarCountry"),
    ("val customCandidatesRow = text(", "soarDiscoveryCustom"),
    ("val tcp53Row = choice(", "soarTcpMode"),
    ("val querySizeRow = querySizePicker(", "soarQuerySize"),
    ("val socksUsernameRow = text(", "socksUsername"),
    ("val socksPasswordRow = text(", "socksPassword"),
    ("val sshUsernameRow = text(", "sshUsername"),
    ("val sshPasswordRow = text(", "sshPassword"),
    ("val sshPortRow = number(", "sshPort"),
    ("val sshHostRow = text(", "sshHost"),
    ("val sshAuthRow = choice(", "sshAuthType"),
    ("val sshKeyRow = text(", "sshPrivateKey"),
    ("val sshPassphraseRow = text(", "sshKeyPassphrase"),
    ("val mtuRow = number(", "tunMtu"),
]


class LockedDnsControlAudit(unittest.TestCase):
    """§2: every DNS control reaches state, and that state is saved and loaded."""

    # Rows whose block does not end at the next `val` declaration.
    END_OVERRIDES = {"val mtuRow = number(": "// ---- the block, in SlipNet's order ----"}

    def row_block(self, marker):
        start = UI.index(marker)
        end = UI.find(self.END_OVERRIDES.get(marker, "\n        val "), start)
        block = UI[start:end if end > 0 else len(UI)]
        # A slice that runs into the next control would pass for the wrong
        # reason, so cap it: these rows are all well under this.
        self.assertLess(len(block), 2400, f"{marker.strip()} slice ran into neighbouring code")
        return block

    def test_every_control_writes_its_field(self):
        for marker, field in CONTROLS:
            with self.subTest(control=marker):
                block = self.row_block(marker)
                self.assertIn(
                    f"copy({field} =", block,
                    f"{marker.strip()} never writes {field}",
                )

    def test_every_field_is_saved_and_loaded(self):
        model = (APP / "SlipNetSettings.kt").read_text()
        for _, field in CONTROLS:
            with self.subTest(field=field):
                self.assertIn(f'put("{field}"', model, "not persisted in toJson")
                self.assertRegex(model, rf'opt\w+\("{field}"', )

    def test_resolver_box_is_saved_with_the_hidden_list_guard(self):
        self.assertIn('masterDnsEditorFields["resolvers"]', UI)
        self.assertIn("val keepHidden = existing.resolversHidden && boxResolvers.isBlank()", UI)
        self.assertIn("resolvers = if (keepHidden) existing.resolvers else boxResolvers", UI)

    def test_save_writes_the_slipnet_state_and_reload_reads_it(self):
        self.assertIn("slipnet = masterDnsSlipnet.normalized()", UI)
        self.assertIn("masterDnsSlipnet = existing?.slipnet ?: SlipNetSettings.DEFAULTS", UI)

    def test_ssh_port_range_matches_what_the_model_accepts(self):
        # normalized() rewrites 0 to 22, so 0 must never be accepted as a value:
        # the field would show one number while the profile held another.
        self.assertIn('number(Strings.t("SSH port"), s.sshPort, 1..65535)', UI)
        self.assertIn(
            "sshPort = if (sshPort in 1..65535) sshPort else 22",
            (APP / "SlipNetSettings.kt").read_text(),
        )

    def test_number_fields_refuse_out_of_range_keystrokes(self):
        block = slice_between(UI, "fun number(", "fun choice(")
        self.assertIn("if (n !in range)", block)
        self.assertIn('box.error = Strings.tf("Range %s to %s", range.first, range.last)', block)
        # The write happens only after the guard, and the error clears on the
        # next valid keystroke.
        write = block.index("onChange(n)")
        guard = block.index("if (n !in range)")
        self.assertLess(guard, write)
        self.assertIn("box.error = null", block)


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


class DnsPolishFix4(unittest.TestCase):
    """Fix 4: chevron on the query-size row, visible OFF toggles, readable text.

    SlipNet is the reference the user compared against: its opening rows carry a
    chevron, its OFF toggles keep a visible ring, and its captions and field
    borders are brighter than this app's shared palette allowed.
    """

    def setUp(self):
        # The DNS section builder, from its own contrast ramp to its end.
        self.dns = slice_between(
            UI,
            "// ---- 3.4.51 polish: this section's own contrast ramp",
            "val ssh = MasterDnsConfigs.isSshMode(engine)",
        )

    def test_query_size_row_carries_a_chevron(self):
        block = slice_between(UI, "fun querySizePicker(", "val ssh = MasterDnsConfigs.isSshMode(engine)")
        self.assertIn(
            "box.endIconMode = com.google.android.material.textfield.TextInputLayout.END_ICON_CUSTOM",
            block,
            "the query-size row must draw its own chevron end icon",
        )
        self.assertIn("box.setEndIconDrawable(R.drawable.ic_chevron_right)", block)
        self.assertIn("box.setEndIconOnClickListener { showPicker() }", block)

    def test_chevron_asset_exists_and_mirrors_in_rtl(self):
        asset = ROOT / "app/src/main/res/drawable/ic_chevron_right.xml"
        self.assertTrue(asset.exists(), "the end icon needs a drawable")
        vector = asset.read_text(encoding="utf-8")
        self.assertIn('android:autoMirrored="true"', vector)
        self.assertIn("<path", vector)

    def test_both_query_size_call_sites_share_the_one_row(self):
        # payloadRow (DNSTT/NoizDNS/VayDNS) and querySizeRow (Soar) both call it,
        # so one chevron change covers both by construction.
        self.assertEqual(UI.count("= querySizePicker("), 2)

    def test_toggle_no_longer_builds_a_bare_material_switch(self):
        # Anchor on the DNS builder's own three-argument toggle: an older
        # dropdown-based `toggle` earlier in the file shares the short prefix.
        block = slice_between(
            UI,
            "fun toggle(title: String, checked: Boolean, note: String",
            "val ssh = MasterDnsConfigs.isSshMode(engine)",
        )
        self.assertNotIn(
            "val sw = com.google.android.material.materialswitch.MaterialSwitch(this)",
            block,
            "a raw MaterialSwitch falls back to the near-invisible OFF default",
        )
        self.assertIn("dnsSwitch(checked)", block)

    def test_dns_switch_keeps_an_off_outline_and_contrast(self):
        block = slice_between(UI, "fun dnsSwitch(", "fun caption(text: String)")
        # The OFF ring is the real track-decoration stroke, coloured with the
        # lifted stroke value rather than the palette's near-black divider.
        self.assertIn("trackDecorationTintList = dnsStates(", block)
        self.assertIn("dnsStroke", block)
        # Track and thumb are both tinted, so the OFF thumb cannot inherit the
        # Material default and disappear into the track.
        self.assertIn("trackTintList = dnsStates(", block)
        self.assertIn("thumbTintList = dnsStates(", block)
        # ON state is the measured PingNG pair (3.4.58), not the old mint.
        self.assertIn("DnsControlStyle.SWITCH_TRACK_ON", block)
        self.assertIn("DnsControlStyle.SWITCH_THUMB_ON", block)

    def test_dns_captions_use_the_lifted_ramp(self):
        self.assertIn(
            "fun caption(text: String): TextView = label(text, 12f, dnsMuted, TypefaceStyle.REGULAR)",
            self.dns,
        )
        self.assertNotIn("12f, MUTED", self.dns, "no DNS caption may stay on the dim palette value")

    def test_field_borders_are_visible(self):
        # 3.4.85 gave the section's outline boxes a stroke behind frameStroke.
        # 3.4.86 work 3 moved every DNS page box to dnsBoxStroke, which is pure
        # black in Light and hands back this same fallback in Dark — so the dark
        # theme keeps the lifted `dnsStroke` edge it had, and Light gets the
        # black frame instead of a cycling one.
        self.assertIn("boxStrokeColor = dnsBoxStroke(dnsStroke)", self.dns, "the section's outline boxes need a visible edge")
        # The shared dropdown lives at class level and cannot see the section's
        # locals, so it carries the same ramp under its own name.
        self.assertIn("boxStrokeColor = dnsBoxStroke(dnsPageStroke)", UI)
        self.assertNotIn("boxStrokeColor = DIVIDER", self.dns)

    def test_section_titles_use_the_accent(self):
        self.assertIn("label(text, 14f, dnsAccent, TypefaceStyle.MEDIUM)", self.dns)

    def test_ramp_is_palette_aware_not_hardcoded(self):
        # Both palettes exist (dark + porcelain); a literal hex here would break
        # one of them, so the ramp must be derived. The stroke itself moved to a
        # class-level property in 3.4.58 — every DNS switch's ring shares it —
        # so the derivation is checked where it now lives, and the block is
        # checked to be aliasing it rather than re-deriving a second value.
        block = slice_between(UI, "val dnsStroke =", "fun caption(text: String)")
        self.assertIn("val dnsStroke = dnsSwitchStroke", block)
        self.assertIn("Sculpt.lighten(MUTED, 0.22f)", block)
        self.assertIsNone(re.search(r"0xFF[0-9A-Fa-f]{8}", block), "no hardcoded colour in the DNS ramp")

        stroke = slice_between(UI, "private val dnsSwitchStroke: Int", "private fun dnsStates(")
        self.assertIn("Sculpt.blend(DIVIDER, MUTED, 0.55f)", stroke)
        self.assertIsNone(re.search(r"0xFF[0-9A-Fa-f]{8}", stroke), "no hardcoded colour in the switch ring")


if __name__ == "__main__":
    unittest.main(verbosity=0)
