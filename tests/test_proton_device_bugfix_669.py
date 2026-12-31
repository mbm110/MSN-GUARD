"""Device bug fixes: Proton chip, missing session toast, WARP carrier start, rail selection.

Source-level contracts for the four home-screen/Proton issues. Device behaviour
is still unproven until a phone test.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
MAIN = APP / "MainActivity.kt"
VIEWS = APP / "OrbitViews.kt"
STRINGS = APP / "Strings.kt"
RUSSIAN = APP / "RussianStrings.kt"
SERVICE = APP / "ProtonCarrierService.kt"
MANIFEST = ROOT / "app/src/main/AndroidManifest.xml"


def read(path):
    return path.read_text(encoding="utf-8")


def member(src, signature):
    """Body of one Kotlin member from its signature through its matching brace."""
    start = src.index(signature)
    brace = src.index("{", start)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start:i + 1]
    return src[start:]


class ProtonDeviceBugFixContract(unittest.TestCase):
    def test_bug1_chip_shows_proton_and_restores_the_picked_method(self):
        main = read(MAIN)
        select = member(main, "private fun onProtonCellSelected()")
        self.assertIn("chipProtocol.text", select)
        self.assertIn('"PROTON"', select)
        update = member(main, "private fun updateConnectionMode(protocol: Protocol)")
        early = update.index("if (selectedProtocol == protocol) {")
        early_block = update[early:update.index("return", early)]
        self.assertIn("chipProtocol.text = transportLabel(protocol).uppercase()", early_block,
                      "leaving Proton for the remembered page-one method must restore the chip")

    def test_bug2_missing_session_shows_toast_without_starting_setup_or_failing(self):
        main = read(MAIN)
        start = member(main, "private fun startProtonConnect()")
        toast = 'toastShort(Strings.t("Sign in or continue as guest in Proton VPN settings first."))'
        self.assertIn(toast, start)
        self.assertIn("engine.snapshot().profiles", start)
        self.assertLess(start.index("engine.snapshot().profiles"), start.index("protonConnecting = true"))
        self.assertLess(start.index(toast), start.index("protonConnecting = true"))
        self.assertNotIn("session_not_found", start)
        strings = read(STRINGS)
        self.assertIn(
            '"Sign in or continue as guest in Proton VPN settings first." to Triple('
            '"Sign in or continue as guest in Proton VPN settings first.", '
            '"ابتدا در تنظیمات Proton VPN وارد شوید یا به‌عنوان مهمان ادامه دهید.", '
            '"请先在 Proton VPN 设置中登录或以游客身份继续。"',
            strings,
        )
        russian = read(RUSSIAN)
        self.assertIn(
            '"Sign in or continue as guest in Proton VPN settings first." to '
            '"Сначала войдите или продолжите как гость в настройках Proton VPN.",',
            russian,
        )

    def test_bug3_carrier_starts_without_custom_exit_and_without_instant_refusal(self):
        main = read(MAIN)
        start = member(main, "private fun startProtonConnect()")
        self.assertNotIn(
            "if (!CoreConfig.warpExitIsCustom(this, transport)) {",
            start,
            "custom-exit-only gate must not refuse the default WARP carrier",
        )
        self.assertIn("startDirectWarpCarrier()", start)
        self.assertIn("ProtonCarrierService.isRunning", start)
        self.assertTrue(SERVICE.is_file(), "direct WARP carrier service missing")
        service = read(SERVICE)
        self.assertIn("NativeCore.startProxy(", service)
        self.assertIn("CoreConfig.applyEnv(", service)
        self.assertIn("CoreConfig.env(", service)
        self.assertIn("WarpExitManager.SOCKS_PORT", service)
        manifest = read(MANIFEST)
        self.assertIn('android:name=".ProtonCarrierService"', manifest)
        self.assertIn('android:process=":proton_carrier"', manifest)

    def test_every_android_process_name_is_valid(self):
        manifest = read(MANIFEST)
        values = re.findall(r'android:process="([^"]*)"', manifest)
        self.assertTrue(values, "expected at least one declared process")
        for value in values:
            self.assertRegex(
                value,
                r"^:?[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$",
                "android:process must be a valid process name (no hyphen)",
            )

    def test_carrier_service_declaration_parses_on_min_sdk_26(self):
        manifest = read(MANIFEST)
        start = manifest.index('android:name=".ProtonCarrierService"')
        block = manifest[manifest.rindex("<service", 0, start):manifest.index("</service>", start) + len("</service>")]
        self.assertIn('android:process=":proton_carrier"', block)
        self.assertNotIn("foregroundServiceType", block,
                         "carrier service must not declare a newer-Android foreground type")
        self.assertNotIn("<property", block,
                         "carrier service must not declare a newer-Android FGS subtype property")
        service = read(SERVICE)
        self.assertNotIn("FOREGROUND_SERVICE_TYPE_SPECIAL_USE", service)
        self.assertIn("startForeground(NOTIFICATION_ID, notification)", service)

    def test_bug4a_all_rail_labels_share_one_exact_text_size(self):
        views = read(VIEWS)
        self.assertIn("RAIL_LABEL_TEXT_SIZE = 12.5f", views)
        self.assertIn("textSize = RAIL_LABEL_TEXT_SIZE", views)
        self.assertNotIn("textSize = 12.5f", views)

    def test_bug4b_one_selection_across_pages(self):
        views = read(VIEWS)
        select = member(views, "fun select(index: Int, animate: Boolean)")
        clear = select[select.index("if (index !in labels.indices)"):select.index("return", select.index("if (index !in labels.indices)")) + len("return")]
        self.assertIn("selectedIndex = -1", clear)
        self.assertIn("thumb.visibility = View.GONE", clear)
        self.assertIn("setTextColor(palette.faint)", clear)
        main = read(MAIN)
        proton_select = member(main, "private fun onProtonCellSelected()")
        self.assertIn("transportRail.select(-1", proton_select)
        update = member(main, "private fun updateConnectionMode(protocol: Protocol)")
        self.assertIn("protonRail.select(-1", update)
        self.assertIn("transportRail.select(railProtocols.indexOf(protocol), animate = true)", update)
        dial = member(main, "private fun onMainDialTapped()")
        self.assertIn("if (protonSelectedForDial", dial)
        self.assertIn("onProtonCellTapped()", dial)


if __name__ == "__main__":
    unittest.main()
