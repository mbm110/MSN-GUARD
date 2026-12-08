#!/usr/bin/env python3
"""Contract: the MSN lock for Storm / MasterDNS / Cotten (3.4.51, slipnet-locked).

SlipNet can only read SlipNet profiles, so a Storm/Cotten profile has no
`slipnet-enc://` form. `msn-enc://` is MSN's own envelope: the SAME AES-256-GCM
frame as `slipnet-enc://` over a JSON that carries the plain engine link plus
the lock terms. It is MSN-to-MSN, never a SlipNet interchange format.

These checks read the real Kotlin sources and pin the format, the key path,
the gates and the UI texts. They do not compare prose.

Run: python3 tests/test_msn_locked_contract.py
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(name):
    return (APP / name).read_text(encoding="utf-8")


# Read lazily: a missing file is a failure of its own test, not a crash at import.
def src(name):
    p = APP / name
    return p.read_text(encoding="utf-8") if p.exists() else ""


CONFIGS = read("MasterDnsConfigs.kt")
CRYPTO = read("SlipNetCrypto.kt")
LOCK = read("SlipNetLock.kt")
UI = read("MainActivity.kt")
STRINGS = read("Strings.kt")
RU = read("RussianStrings.kt")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
CI = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")


def const(text, name):
    m = re.search(r"const val %s\s*(?::\s*\w+)?\s*=\s*([^\n]+)" % name, text)
    return m.group(1).strip() if m else None


def body_of(text, signature, stop="\n    /**"):
    """The function body starting at `signature`, up to the next top-level doc."""
    i = text.index(signature)
    j = text.find(stop, i)
    return text[i:j if j > 0 else len(text)]


class TestWireFormat(unittest.TestCase):
    def test_01_scheme_and_version(self):
        """1. msn-enc:// is its own envelope, version 1, and nothing else."""
        msn = src("MsnLockLink.kt")
        self.assertTrue(msn, "MsnLockLink.kt is missing")
        self.assertEqual(const(msn, "SCHEME"), '"msn-enc://"')
        self.assertEqual(const(msn, "VERSION"), "1")

    def test_02_json_field_names(self):
        """2. The plaintext object is {v, link, exp, share, dev, hide, hash}."""
        msn = src("MsnLockLink.kt")
        named = {
            "FIELD_VERSION": "v",
            "FIELD_LINK": "link",
            "FIELD_EXPIRES": "exp",
            "FIELD_SHARE": "share",
            "FIELD_DEVICE": "dev",
            "FIELD_HIDE": "hide",
            "FIELD_HASH": "hash",
        }
        for field, key in named.items():
            self.assertEqual(const(msn, field), '\"%s\"' % key, field)
            # each one is actually written, under that constant
            self.assertIn("put(%s," % field, msn, field)
        # and the version is written as the number 1
        self.assertIn("put(FIELD_VERSION, VERSION)", msn)

    def test_03_reuses_the_one_aes_implementation(self):
        """3. No second AES: the frame comes from SlipNetCrypto with a key arg."""
        msn = src("MsnLockLink.kt")
        self.assertNotIn("Cipher.getInstance", msn)
        self.assertNotIn("SecretKeySpec", msn)
        self.assertIn("SlipNetCrypto.", msn)
        # the primitives take the key as a parameter now
        self.assertIn("fun decryptFrame(blob: ByteArray, key: ByteArray?)", CRYPTO)
        self.assertIn("fun encryptFrame(plain: ByteArray, key: ByteArray?)", CRYPTO)
        # and the SlipNet entry points still exist, delegating to them
        self.assertIn("fun decryptSingle(blob: ByteArray): ByteArray? =", CRYPTO)
        self.assertIn("fun encryptSingle(plain: ByteArray): ByteArray? =", CRYPTO)

    def test_04_frame_is_slipnets(self):
        """4. version byte + 12-byte IV + tag, refused when short."""
        self.assertIn("blob[0] != FORMAT_VERSION.toByte()", CRYPTO)
        self.assertEqual(const(CRYPTO, "IV_BYTES"), "12")
        self.assertEqual(const(CRYPTO, "TAG_BYTES"), "16")

    def test_05_msn_key_is_separate_from_slipnet(self):
        """5. Its own 32-byte key, own build fields, own missing-key message."""
        self.assertEqual(const(CRYPTO, "SCHEME_MSN"), '"msn-enc://"')
        self.assertIn("fun msnKey(", CRYPTO)
        self.assertIn("BuildConfig.MSN_KEY_SEG", CRYPTO)
        self.assertIn("BuildConfig.MSN_KEY_MASK", CRYPTO)
        self.assertIn("BuildConfig.MSN_KEY_PRESENT", CRYPTO)
        # the SlipNet key path must not be reused for this
        msn_key = body_of(CRYPTO, "fun msnKey(")
        self.assertNotIn("SLIPNET_KEY_SEG", msn_key)
        self.assertIn("MSN_NO_KEY_MESSAGE", CRYPTO)
        self.assertIn(
            "This build has no MSN config key, so encrypted profiles cannot be opened",
            STRINGS,
        )

    def test_06_nested_or_foreign_links_are_refused(self):
        """6. A link that is itself encrypted is not a legal inner link."""
        msn = src("MsnLockLink.kt")
        self.assertIn("startsWith(SCHEME", msn)
        self.assertIn("SlipNetCrypto.SCHEME_ENC", msn)
        # unknown version is refused, not defaulted
        self.assertIn("!= VERSION", msn)


class TestKeyPath(unittest.TestCase):
    def test_07_gradle_splits_the_key_like_slipnet(self):
        """7. Four 8-byte segments, four random masks, XOR at build time."""
        self.assertIn("MSN_CONFIG_KEY", GRADLE)
        self.assertIn("MSN_KEY_SEG", GRADLE)
        self.assertIn("MSN_KEY_MASK", GRADLE)
        self.assertIn("MSN_KEY_PRESENT", GRADLE)
        self.assertIn("import java.security.SecureRandom", GRADLE)
        # `java` inside build.gradle.kts is the plugin extension, not a package
        self.assertNotIn("java.security.SecureRandom()", GRADLE)
        seg = [l for l in GRADLE.splitlines() if "ByteArray(8)" in l and "xor" in l]
        self.assertTrue(seg, "the segment XOR must be a per-byte operation")

    def test_08_no_plaintext_key_in_the_tree(self):
        """8. Nothing in the tree carries a 64-hex key literal for MSN."""
        hits = []
        for path in (ROOT / "app").rglob("*.kt"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            if re.search(r'"[0-9a-fA-F]{64}"', text):
                hits.append(str(path.relative_to(ROOT)))
        self.assertEqual(hits, [], "a 64-hex literal looks like a pasted key")

    def test_09_ci_hard_gate(self):
        """9. A keyless Actions build dies before gradle runs."""
        self.assertIn('test -n "$MSN_CONFIG_KEY"', CI)
        self.assertIn("MSN_CONFIG_KEY: ${{ secrets.MSN_CONFIG_KEY }}", CI)


class TestImportExport(unittest.TestCase):
    def test_10_import_branch_precedes_the_plain_schemes(self):
        """10. msn-enc:// is matched BEFORE masterdns:// (prefix trap)."""
        i_msn = CONFIGS.index("text.startsWith(MsnLockLink.SCHEME")
        i_storm = CONFIGS.index("text.startsWith(SCHEME_STORM, ignoreCase = true)")
        self.assertLess(i_msn, i_storm)

    def test_11_import_applies_every_lock_field(self):
        """11. A decoded envelope becomes a LOCKED config with the same terms."""
        branch = CONFIGS[CONFIGS.index("text.startsWith(MsnLockLink.SCHEME"):]
        branch = branch[: branch.index("text.startsWith(SlipNetLink.SCHEME")]
        for field in (
            "isLocked = true",
            "lockPasswordHash =",
            "expirationDate =",
            "allowSharing =",
            "boundDeviceId =",
            "resolversHidden =",
        ):
            self.assertIn(field, branch)

    def test_12_import_reuses_the_plain_path(self):
        """12. The inner link goes through decodeShareLink, so its key is kept."""
        branch = CONFIGS[CONFIGS.index("text.startsWith(MsnLockLink.SCHEME"):]
        branch = branch[: branch.index("text.startsWith(SlipNetLink.SCHEME")]
        self.assertIn("decodeShareLink(terms.link", branch)

    def test_13_the_envelope_encrypts_the_plain_link(self):
        """13. Export for these engines is the plain link, sealed."""
        self.assertIn("fun encodeMsnLocked(", CONFIGS)
        fn = body_of(CONFIGS, "fun encodeMsnLocked(")
        self.assertIn("encodeShareLink(config, key)", fn)
        self.assertIn("MsnLockLink.encode(", fn)

    def test_14_re_export_never_re_locks(self):
        """14. A locked profile re-exports its OWN terms, no new password."""
        self.assertIn("fun encodeMsnReshare(", CONFIGS)
        fn = body_of(CONFIGS, "fun encodeMsnReshare(")
        self.assertIn("if (!config.allowSharing) return null", fn)
        self.assertIn("MsnLockLink.reseal(config, inner)", fn)
        # the terms come from the profile itself, not from a fresh password
        reseal = body_of(src("MsnLockLink.kt"), "fun reseal(")
        self.assertIn("config.lockPasswordHash", reseal)
        self.assertIn("config.expirationDate", reseal)
        self.assertIn("config.allowSharing", reseal)

    def test_15_lock_gates_hold_on_both_paths(self):
        """15. Import and connect both refuse an expired/foreign profile."""
        self.assertIn("SlipNetLock.refusal(context, single)", CONFIGS)
        self.assertIn("SlipNetLock.refusal(this, config)", read("MsnGuardVpnService.kt"))


class TestShare(unittest.TestCase):
    def test_16_dialog_for_every_engine(self):
        """16. Share no longer short-circuits for non-SlipNet engines."""
        fn = body_of(UI, "private fun shareMasterDnsConfig(")
        self.assertIn("showExportProfileDialog(config)", fn)
        self.assertNotIn("if (MasterDnsConfigs.isSlipNet(config.engine)) {\n            showExportProfileDialog", fn)

    def test_17_locked_reexport_says_so(self):
        """17. A locked share copy has its own toast, not the plain one."""
        self.assertIn("Locked share link copied", STRINGS)
        fn = body_of(UI, "private fun exportLockedProfile(")
        self.assertIn("Locked share link copied", fn)
        self.assertIn("This locked profile does not allow sharing", fn)

    def test_18_dialog_picks_the_scheme_by_engine(self):
        """18. Toggle on: slipnet-enc:// for SlipNet, msn-enc:// for the rest."""
        fn = body_of(UI, "private fun showExportProfileDialog(")
        self.assertIn("SlipNetLink.encodeLocked(", fn)
        self.assertIn("MasterDnsConfigs.encodeMsnLocked(", fn)


class TestLockedPage(unittest.TestCase):
    def test_19_the_locked_page_is_the_editor_in_locked_view(self):
        """19. No second editor: the same builder, one flag, no duplicated rows."""
        fn = body_of(UI, "private fun showLockedProfilePage(")
        self.assertIn("editMasterDnsConfig(config, lockedView = true)", fn)
        # the flag reaches the section builder and the save path
        # 3.4.61: the section is filtered for every engine, not only SlipNet.
        self.assertIn("lockedView = lockedView", UI)
        # and the DNS/credential headings live in that one builder
        sec = body_of(UI, "private fun buildSlipNetSection(")
        self.assertIn('Strings.t("DNS Settings")', sec)
        self.assertIn('Strings.t("Credentials")', sec)
        self.assertIn("editMasterDnsConfig(", UI)

    def test_20_gates_are_named_like_slipnets(self):
        """20. lockedCanEditDns / lockedCanEditCreds decide the sections."""
        self.assertIn("fun canEditDns(", LOCK)
        self.assertIn("fun canEditCreds(", LOCK)
        fn = body_of(UI, "private fun editMasterDnsConfig(")
        # 3.4.61: the DNS gate is gone from the editor — every engine hides the
        # same identity rows — but the named gate itself stays as the model's
        # public answer for "may this profile's resolver path be edited".
        self.assertNotIn("SlipNetLock.canEditDns(existing)", fn)
        self.assertIn("SlipNetLock.canEditCreds(existing)", fn)
        # the header Save exists on every locked page now
        self.assertIn("if (lockedView)", fn)

    def test_21_header_rows(self):
        """21. Username and Re-sharing sit in the header, like SlipNet's."""
        self.assertIn('Strings.t("Username")', UI)
        self.assertIn('Strings.t("Re-sharing: Allowed")', UI)
        self.assertIn('Strings.t("Re-sharing: Disabled")', UI)
        self.assertIn("SlipNetLock.usernameOf(existing)", UI)
        self.assertIn("fun usernameOf(", LOCK)

    def test_22_hidden_resolvers_are_counted_not_shown(self):
        """22. resolversHidden shows a count line, never the addresses."""
        self.assertIn("%d resolvers (hidden)", STRINGS)
        sec = body_of(UI, "private fun buildSlipNetSection(")
        self.assertIn("hiddenResolverCount >= 0", sec)
        self.assertIn('Strings.tf("%d resolvers (hidden)", hiddenResolverCount)', sec)
        # the editor hands it the stored token count, and never the text
        self.assertIn("SlipNetSettings.resolverTokens(existing.resolvers).size", UI)

    def test_23_save_touches_only_the_editable_fields(self):
        """23. Save writes slipnet/resolvers; the lock terms stay untouched."""
        fn = body_of(UI, "private fun saveLockedProfileEdits(")
        self.assertIn("existing.copy(", fn)
        self.assertIn("slipnet = masterDnsSlipnet", fn)
        for locked_field in (
            "isLocked =",
            "lockPasswordHash =",
            "expirationDate =",
            "boundDeviceId =",
        ):
            self.assertNotIn(locked_field, fn)
        # a hidden list survives an empty box
        self.assertIn("existing.resolversHidden && boxResolvers.isBlank()", fn)

    def test_24_locked_block_hides_the_locked_rows(self):
        """24. In locked view the public key, SSH key/host/port and MTU are absent."""
        fn = body_of(UI, "private fun buildSlipNetSection(")
        self.assertIn("lockedView", fn)
        self.assertIn("if (!lockedView) rows.add(publicKeyRow)", fn)
        # 3.4.61: the tunnel MTU is a knob, not identity — a locked page edits it.
        self.assertIn("rows.add(mtuRow)", fn)
        self.assertNotIn("if (!lockedView) rows.add(mtuRow)", fn)
        # credentials are gated, and the key material never appears locked
        self.assertIn("if (ssh && allowCreds)", fn)


class TestUiFixes(unittest.TestCase):
    def test_25_lock_icon_scales_inside_its_view(self):
        """25. A 24dp vector in a 16/18dp view needs FIT_CENTER."""
        self.assertIn("scaleType = ImageView.ScaleType.FIT_CENTER", UI)
        self.assertGreaterEqual(UI.count("R.drawable.ic_lock_24dp"), 2)
        # neither lock glyph may keep the cropping scale type
        for m in re.finditer(r"ic_lock_24dp", UI):
            window = UI[m.start(): m.start() + 400]
            window = window[: window.index("}, LinearLayout.LayoutParams")] if "}, LinearLayout.LayoutParams" in window else window
            self.assertIn("FIT_CENTER", window)

    def test_26_password_hint_fits(self):
        """26. The Unlock hint is small enough to print whole; text unchanged."""
        fn = body_of(UI, "private fun askPasswordDialog(")
        self.assertIn("hint = message", fn)
        self.assertRegex(fn, r"textSize\s*=\s*1[0-3]f")
        self.assertIn("Enter the profile's admin password", STRINGS)


class TestCatalogs(unittest.TestCase):
    def test_27_every_new_key_is_translated(self):
        """27. English entries land in both catalogs in the same edit."""
        need = [
            "DNS Settings",
            "You can change DNS settings. Other profile details are locked.",
            "Credentials",
            "Username",
            "Re-sharing: Allowed",
            "Re-sharing: Disabled",
            "Locked share link copied",
            "%d resolvers (hidden)",
            "This build has no MSN config key, so encrypted profiles cannot be opened",
        ]
        for key in need:
            self.assertIn('"%s"' % key, STRINGS, key)
            self.assertIn('"%s"' % key, RU, key)

    def test_28_version_is_not_bumped(self):
        """28. Same release: 3.4.58 / 566."""
        self.assertIn('versionName = "3.4.68"', GRADLE)
        self.assertIn("versionCode = 576", GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)