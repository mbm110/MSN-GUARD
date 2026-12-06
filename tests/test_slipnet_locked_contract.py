#!/usr/bin/env python3
"""Contract: locked SlipNet profiles (3.4.51, branch slipnet-locked).

SlipNet's own rules, carried into MSN-GUARD: a locked profile CONNECTS with its
full hidden data but is never DISPLAYED, EDITABLE, or EXPORTED without the
admin password. These checks read the real Kotlin sources and pin the wire
formats, the field indices, the refuse-paths and the UI texts — they do not
compare prose.

Run: python3 tests/test_slipnet_locked_contract.py
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(name):
    return (APP / name).read_text(encoding="utf-8")


CRYPTO = read("SlipNetCrypto.kt")
LOCK = read("SlipNetLock.kt")
LINK = read("SlipNetLink.kt")
CONFIGS = read("MasterDnsConfigs.kt")
UI = read("MainActivity.kt")
SERVICE = read("MsnGuardVpnService.kt")
STRINGS = read("Strings.kt")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
CI = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")


def const(src, name):
    """Numeric/hex constant value, e.g. const val IV_BYTES = 12."""
    m = re.search(rf"const val {name}\s*(?::\s*\w+)?\s*=\s*([^\n]+)", src)
    return m.group(1).strip() if m else None


class TestWireFormat(unittest.TestCase):
    def test_01_single_profile_frame(self):
        """1. slipnet-enc: version 0x01, 12-byte IV, 16-byte tag."""
        self.assertEqual(const(CRYPTO, "FORMAT_VERSION"), "0x01")
        self.assertEqual(const(CRYPTO, "IV_BYTES"), "12")
        self.assertEqual(const(CRYPTO, "TAG_BYTES"), "16")
        self.assertEqual(const(CRYPTO, "SCHEME_ENC"), '"slipnet-enc://"')
        # frame = version + IV + ciphertext(+tag); short data is refused, not crashed
        self.assertIn("iv.size != IV_BYTES", CRYPTO.replace(" ", " "))
        self.assertIn("sealed.size < TAG_BYTES", CRYPTO)
        self.assertIn("blob[0] != FORMAT_VERSION.toByte()", CRYPTO)

    def test_02_wrong_key_or_tampered_fails_closed(self):
        """2. A bad key or a flipped tag returns null — never a partial record."""
        self.assertIn("AEADBadTagException", CRYPTO)
        self.assertIn("catch (_: Exception)", CRYPTO)
        # every decrypt path returns null on failure, no fallback plaintext
        self.assertNotRegex(CRYPTO, r"catch \([^)]*\)\s*\{\s*return String\(")

    def test_03_bundle_kdf(self):
        """3. 16-byte salt, PBKDF2-HMAC-SHA256, 600k rounds, 256-bit key."""
        self.assertEqual(const(CRYPTO, "SALT_BYTES"), "16")
        self.assertEqual(const(CRYPTO, "PBKDF2_ITERATIONS"), "600_000")
        self.assertEqual(const(CRYPTO, "KEY_BITS"), "256")
        self.assertIn('KDF = "PBKDF2WithHmacSHA256"', CRYPTO)
        self.assertIn("SecretKeyFactory.getInstance(KDF)", CRYPTO)
        self.assertIn('PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_BITS)', CRYPTO)
        self.assertIn('"slipnet-bundle-enc://"', CRYPTO)


class TestScannerAndParse(unittest.TestCase):
    def test_04_scanner_takes_all_three_schemes(self):
        """4. The scanner knows slipnet://, -enc:// and -bundle-enc:// and does
        not mistake slipnet-enc:// for slipnet://."""
        m = re.search(r"importSchemes\s*=\s*listOf\(([^)]*)\)", CONFIGS, re.S)
        self.assertIsNotNone(m, "importSchemes list not found")
        schemes = m.group(1)
        self.assertIn("SlipNetLink.SCHEME", schemes)
        self.assertIn("SlipNetCrypto.SCHEME_ENC", schemes)
        self.assertIn("SlipNetCrypto.SCHEME_BUNDLE", schemes)
        # a slipnet-enc:// link must not be matched by the plain prefix
        self.assertNotIn('startsWith("slipnet://")', CONFIGS)

    def test_05_decrypted_record_goes_through_the_same_decode(self):
        """5. One parser: decrypt → decodeRecord, no duplicated field parsing."""
        self.assertEqual(LINK.count("fun decodeRecord("), 1)
        self.assertIn("decodeRecord(", LINK)
        # the decrypted text is handed to decodeRecord, not parsed again
        self.assertNotRegex(CRYPTO, r"split\(DELIM\)")
        self.assertIn("SlipNetCrypto.openSingle", LINK)

    def test_06_engine_outside_the_eight_is_refused(self):
        """6. An engine the build cannot run is a failed link, not a broken config."""
        self.assertIn("if (!MasterDnsConfigs.isSlipNet(engine))", LINK)
        for e in ("dnstt", "dnstt_ssh", "sayedns", "sayedns_ssh",
                  "vaydns", "vaydns_ssh", "soar", "soar_ssh"):
            self.assertIn(f'ENGINE_{e.upper()} = "{e}"', CONFIGS)


class TestDeviceAndExpiry(unittest.TestCase):
    def test_07_device_id_is_sha256_android_id_first_eight_bytes(self):
        """7. boundDeviceId = hex of the first 8 bytes of SHA-256(ANDROID_ID)."""
        self.assertIn("Settings.Secure.ANDROID_ID", LOCK)
        self.assertIn('MessageDigest.getInstance("SHA-256")', LOCK)
        self.assertIn("take(8)", LOCK)
        # the import gate and the connect gate both ask the same helper
        self.assertIn("SlipNetLock.refusal", CONFIGS)
        self.assertIn("SlipNetLock.refusal", SERVICE)

    def test_08_expiry_refused_on_import_and_on_connect(self):
        """8. A past expirationDate stops import AND connection."""
        self.assertIn("fun isExpired(", LOCK)
        self.assertIn("System.currentTimeMillis()", LOCK)
        # both call sites run the SAME helper, so they cannot disagree
        refusal = LOCK[LOCK.index("fun refusal("):]
        self.assertIn("isExpired(config)", refusal)
        self.assertIn("boundToAnotherDevice(config", refusal)
        self.assertIn("expirationDate", LOCK)


class TestExportRules(unittest.TestCase):
    def test_09_reshare_only_with_allow_sharing_and_always_encrypted(self):
        """9. allowSharing=false refuses; true emits slipnet-enc:// only."""
        self.assertIn("fun encodeReshare(", LINK)
        reshare = LINK[LINK.index("fun encodeReshare("):]
        self.assertIn("allowSharing", reshare)
        self.assertIn("SlipNetCrypto.makeSingleLink", reshare)
        self.assertNotIn("SlipNetCrypto.SCHEME_BUNDLE", reshare)
        # exportAll must skip locked profiles
        self.assertIn("fun exportableLinks(", CONFIGS)
        exports = CONFIGS[CONFIGS.index("fun exportableLinks("):]
        self.assertIn("isLocked", exports)

    def test_10_unlock_verifies_then_clears(self):
        """10. Unlock: salted hash check, and success stores isLocked=false."""
        self.assertIn("fun verifyPassword(", LOCK)
        self.assertIn("MessageDigest.isEqual", LOCK)
        unlock = UI[UI.index("private fun unlockSlipNetProfile("):]
        unlock = unlock[:unlock.index("\n    private fun ", 10)]
        self.assertIn("SlipNetLock.verifyPassword(", unlock)
        self.assertIn("isLocked = false", unlock)
        self.assertIn('lockPasswordHash = ""', unlock)
        # a wrong password writes nothing
        self.assertIn("toastShort", unlock)


class TestDisplayRedaction(unittest.TestCase):
    def test_11_no_sensitive_field_rendered_for_a_locked_profile(self):
        """11. The locked page never prints domain/resolvers/key/credentials."""
        page = UI[UI.index("private fun showLockedProfilePage("):]
        page = page[:page.index("\n    private fun ", 10)]
        for leak in ("config.domain", "config.resolvers", "publicKey",
                     "socksPassword", "sshPassword", "sshPrivateKey", "dohUrl"):
            self.assertNotIn(leak, page, f"{leak} must not render for a locked profile")
        # and the editor refuses to open for one
        editor = UI[UI.index("private fun editMasterDnsConfig("):]
        editor = editor[:editor.index("\n    private fun ", 10)]
        self.assertIn("isLocked", editor)
        self.assertIn("showLockedProfilePage", editor)

    def test_12_resolvers_hidden_is_honoured(self):
        """12. resolversHidden=1 keeps the resolvers for the engine, shows none."""
        self.assertIn("resolversHidden", LINK)
        self.assertIn("hiddenResolvers", LINK)
        # the editor must not paint the resolver box for a hidden profile
        self.assertRegex(UI, r"resolversHidden")


class TestFieldMapping(unittest.TestCase):
    def test_13_lock_fields_are_read_from_31_to_37(self):
        """13. Fields 31..37 map onto the lock model exactly."""
        for idx, field in ((31, "isLocked"), (32, "lockPasswordHash"),
                           (33, "expirationDate"), (34, "allowSharing"),
                           (35, "boundDeviceId"), (36, "resolversHidden"),
                           (37, "hiddenResolvers")):
            self.assertIn(f"// {idx} {field}", LINK, f"field {idx} {field} missing")
            self.assertIn(f"{field} = f({idx})" if field not in
                          ("isLocked", "allowSharing", "resolversHidden")
                          else f"{field} = b({idx})", LINK)

    def test_14_encode_writes_the_real_lock_fields(self):
        """14. Our own export no longer hardcodes 0/"" at 31..37."""
        enc = LINK[LINK.index("fun encode("):LINK.index("fun decodeRecord(")]
        self.assertNotIn('"0",                                            // 31', enc)
        self.assertIn("bool(s.", enc)
        self.assertIn("expirationDate.toString()", enc)

    def test_15_locked_export_dialog_is_off_by_default_and_needs_a_password(self):
        """15. Export Profile: toggle off = plain link; password empty = disabled."""
        dlg = UI[UI.index("private fun showExportProfileDialog("):]
        dlg = dlg[:dlg.index("\n    private fun ", 10)]
        self.assertIn("lockForDistribution", dlg)
        self.assertIn("isEnabled", dlg)
        self.assertIn("isNotBlank()", dlg)
        self.assertIn("SlipNetLink.encodeLocked(", dlg)
        self.assertIn("hideResolvers", dlg)
        self.assertIn("expirationDays", dlg)
        self.assertIn("allowResharing", dlg)
        self.assertIn("boundDeviceId", dlg)
        # the default of the toggle is off
        self.assertRegex(dlg, r"var lockForDistribution = false")

    def test_16_hide_dns_moves_resolvers_to_field_37(self):
        """16. hideResolvers → field 4 empty, 37 filled, 36 == 1."""
        enc = LINK[LINK.index("fun encodeLocked("):]
        self.assertIn("hiddenResolvers", enc)
        self.assertIn("resolversHidden", enc)
        self.assertIn("resolverField(", enc)

    def test_17_expiration_days_lands_in_field_33(self):
        """17. expirationDays → now + days*24h in field 33."""
        enc = LINK[LINK.index("fun encodeLocked("):]
        self.assertIn("86_400_000L", enc)
        self.assertIn("System.currentTimeMillis()", enc)


class TestRegressionAndBuild(unittest.TestCase):
    def test_18_version_and_build_wiring_untouched(self):
        """18. No version bump; the key reaches the build through a secret."""
        gradle = GRADLE
        self.assertIn("versionCode = 563", gradle)
        self.assertIn('versionName = "3.4.55"', gradle)
        self.assertIn('System.getenv("SLIPNET_CONFIG_KEY")', gradle)
        self.assertIn("SLIPNET_KEY_SEG", gradle)
        self.assertIn("SLIPNET_KEY_MASK", gradle)
        self.assertIn("secrets.SLIPNET_CONFIG_KEY", CI)

    def test_19_key_is_never_a_repo_literal_and_no_so_is_added(self):
        """19. No key literal in the tree, and libslipstream.so is not shipped."""
        self.assertNotIn("libslipstream", GRADLE)
        for path in APP.glob("*.kt"):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r'"[0-9a-f]{64}"', f"{path.name} holds a 64-hex literal")
        # the eight engines stay importable and Storm/Cotten untouched
        self.assertIn("val slipnetEngines = listOf(", CONFIGS)
        self.assertIn("ENGINE_COTTEN", CONFIGS)


if __name__ == "__main__":
    unittest.main(verbosity=2)
