"""3.4.85: the Device ID row lives in ABOUT, not in PROFILE.

The row was added in 3.4.61 next to the profile picker, which is where it was
*findable* at the time, not where it belongs: the id identifies the device, not
the profile, and a user hunting for it opens ABOUT. The prompt's rule is a move
and nothing else — same row, same value, same copy-on-tap, same wording — so
this file pins the move and every property it must not have changed.

  item 1 — the row is gone from PROFILE and present in ABOUT, as one row.

  item 2 — the value is still `SlipNetLock.deviceId(this)` and nothing else: no
            second source, no `Settings.Secure.ANDROID_ID`.

  item 3 — tapping still copies it to the clipboard and still says so.

  item 4 — the Export dialog's own words are untouched:
            "Device ID can be found in Settings on the target device", in every
            catalogue that carries it.
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
MAIN = (APP / "MainActivity.kt").read_text(encoding="utf-8")
STRINGS = (APP / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (APP / "RussianStrings.kt").read_text(encoding="utf-8")
LOCK = (APP / "SlipNetLock.kt").read_text(encoding="utf-8")


def block(src, marker):
    """The balanced {…} block that follows `marker`."""
    at = src.index(marker)
    start = src.index("{", at)
    depth = 0
    i = start
    while i < len(src):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start : i + 1]
        i += 1
    raise AssertionError("unbalanced block after " + marker)


PROFILE = block(MAIN, 'expandableSection(Strings.t("PROFILE"), id = "PROFILE")')
ABOUT = block(MAIN, 'expandableSection(Strings.t("ABOUT"), id = "ABOUT")')


class Item1TheRowMoved(unittest.TestCase):
    def test_profile_no_longer_shows_it(self):
        self.assertNotIn("Device ID", PROFILE)
        self.assertNotIn("deviceId", PROFILE)

    def test_about_shows_it(self):
        self.assertIn('navRow(Strings.t("Device ID"), deviceId.ifBlank { "—" })', ABOUT)

    def test_it_is_exactly_one_row(self):
        self.assertEqual(ABOUT.count('Strings.t("Device ID")'), 1)
        self.assertEqual(MAIN.count('Strings.t("Device ID")'), 1)

    def test_the_row_sits_last_in_the_section(self):
        # 3.4.86: below the coffee row, above the version label — the final row.
        self.assertGreater(ABOUT.index('Strings.t("Device ID")'), ABOUT.index("یک فنجان قهوه"))
        self.assertLess(ABOUT.index('Strings.t("Device ID")'), ABOUT.index('label("MSN-GUARD ${appVersion()}"'))
        # And it is no longer between the update check and Donate.
        self.assertGreater(ABOUT.index('Strings.t("Device ID")'), ABOUT.index('Strings.t("Donate")'))


class Item2TheValueIsUnchanged(unittest.TestCase):
    def test_same_source(self):
        self.assertIn("val deviceId = SlipNetLock.deviceId(this)", ABOUT)
        self.assertIn("fun deviceId(context: Context): String", LOCK)

    def test_no_second_source(self):
        self.assertNotIn("Settings.Secure.ANDROID_ID", MAIN)


class Item3TappingStillCopies(unittest.TestCase):
    def test_the_clipboard_write_and_its_toast(self):
        self.assertIn('setPrimaryClip(ClipData.newPlainText("Device ID", deviceId))', ABOUT)
        self.assertIn('toastShort(Strings.t("Copied to clipboard"))', ABOUT)

    def test_an_empty_id_is_not_copied(self):
        self.assertIn("if (deviceId.isBlank()) return@navRow", ABOUT)


class Item4TheExportDialogIsUntouched(unittest.TestCase):
    def test_the_dialogs_words(self):
        self.assertIn('Strings.t("Device ID can be found in Settings on the target device")', MAIN)

    def test_the_catalogues_still_carry_it(self):
        self.assertIn('"Device ID can be found in Settings on the target device" to Triple(', STRINGS)
        self.assertIn('"Device ID can be found in Settings on the target device" to "', RUSSIAN)


class VersionIdentity(unittest.TestCase):
    """3.4.85 is the only version this tree ships."""

    def test_the_pair(self):
        gradle = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn("versionCode = 599", gradle)
        self.assertIn('versionName = "3.4.91"', gradle)


if __name__ == "__main__":
    unittest.main(verbosity=2)
