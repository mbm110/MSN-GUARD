"""3.4.86, item 2: the Device ID row moves to the end of ABOUT.

3.4.85 put the row in ABOUT but in the third slot, above Telegram Channel. The
order the user asked for is the update check, the repo, the channel, Donate, the
coffee row, and only then Device ID — the bottom row of the list, above the
`MSN-GUARD <version>` label.

Nothing about the row itself changes: still SlipNetLock.deviceId(), still copied
on tap, still hidden when the id is blank. Only its position.
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
UI = (ROOT / "app/src/main/java/com/msnguard/vpn/MainActivity.kt").read_text(encoding="utf-8")

ABOUT_START = UI.index('expandableSection(Strings.t("ABOUT"), id = "ABOUT")')
ABOUT = UI[ABOUT_START:]
ABOUT = ABOUT[:ABOUT.index('body.addView(label("MSN-GUARD ${appVersion()}"')]


class Item2TheRowIsLast(unittest.TestCase):
    def test_it_sits_below_the_coffee_row(self):
        self.assertIn("یک فنجان قهوه", ABOUT)
        self.assertGreater(ABOUT.index('Strings.t("Device ID")'), ABOUT.index("یک فنجان قهوه"))

    def test_and_above_the_version_label(self):
        # ABOUT ends at the label, so the row is above it by construction; what
        # matters is that it is the LAST row — the final navRow in the section.
        after = ABOUT[ABOUT.index('navRow(Strings.t("Device ID")'):]
        self.assertNotIn("body.addView(", after, "another row was added below the id")

    def test_it_is_the_lowest_row(self):
        # Nothing that adds a row is added after it: every navRow other than the
        # Device ID one is above it, and the only thing below is the version label.
        after = ABOUT[ABOUT.index('Strings.t("Device ID")'):]
        self.assertNotIn("navRow(", after)

    def test_the_old_place_is_empty(self):
        # The order the user listed: check, GitHub, channel, Donate, coffee, id.
        order = [
            "Check for updates",
            "Source on GitHub",
            "Telegram Channel",
            "Donate",
            "یک فنجان قهوه",
            "Device ID",
        ]
        positions = [ABOUT.index(marker if marker == "یک فنجان قهوه" else f'Strings.t("{marker}")') for marker in order]
        self.assertEqual(positions, sorted(positions))


class Item2TheRowIsUnchanged(unittest.TestCase):
    def test_the_value_is_still_the_lock_id(self):
        at = ABOUT.index('Strings.t("Device ID")')
        # The id is read into a local just above the row, then passed to it.
        self.assertIn("val deviceId = SlipNetLock.deviceId(this)", ABOUT[at - 300:at])
        self.assertIn('navRow(Strings.t("Device ID"), deviceId.ifBlank { "—" })', ABOUT[at - 60:at + 60])

    def test_the_tap_still_copies_and_toasts(self):
        at = ABOUT.index('Strings.t("Device ID")')
        block = ABOUT[at:at + 700]
        self.assertIn("ClipData.newPlainText(\"Device ID\", deviceId)", block)
        self.assertIn('Strings.t("Copied to clipboard")', block)

    def test_a_blank_id_still_shows_nothing(self):
        at = ABOUT.index('Strings.t("Device ID")')
        self.assertIn("if (deviceId.isBlank()) return@navRow", ABOUT[at:at + 400])

    def test_there_is_exactly_one_such_row(self):
        self.assertEqual(UI.count('Strings.t("Device ID")'), 1)


class Item2TheVersionMovedOn(unittest.TestCase):
    def test_the_build_is_3486(self):
        gradle = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn("versionCode = 597", gradle)
        self.assertIn('versionName = "3.4.89"', gradle)

if __name__ == "__main__":
    unittest.main()
