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

    def test_carrier_service_declares_special_use_type_and_permission(self):
        manifest = read(MANIFEST)
        for perm in (
            "android.permission.FOREGROUND_SERVICE",
            "android.permission.FOREGROUND_SERVICE_SPECIAL_USE",
        ):
            self.assertIn(f'<uses-permission android:name="{perm}" />', manifest)
        start = manifest.index('android:name=".ProtonCarrierService"')
        block = manifest[manifest.rindex("<service", 0, start):manifest.index("</service>", start) + len("</service>")]
        self.assertIn('android:foregroundServiceType="specialUse"', block)
        self.assertIn('android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE"', block)
        self.assertIn('android:process=":proton_carrier"', block)
        resolver = manifest.index('android:name=".ResolverScanService"')
        resolver_block = manifest[manifest.rindex("<service", 0, resolver):manifest.index("</service>", resolver) + len("</service>")]
        self.assertIn('android:foregroundServiceType="specialUse"', resolver_block)
        self.assertIn('android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE"', resolver_block)

    def test_carrier_start_foreground_is_typed_guarded_and_never_throws(self):
        service = read(SERVICE)
        begin = service.index("private fun startForegroundCarrier(")
        end = service.index("@Suppress(\"DEPRECATION\"", begin)
        fg = service[begin:end]
        self.assertIn("Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE", fg)
        self.assertIn(
            "startForeground(\n                NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,",
            fg.replace("\r\n", "\n") + "\n",
        )
        self.assertIn("startForeground(NOTIFICATION_ID, notification)", fg)
        self.assertRegex(fg, re.compile(r"try\s*\{.*?catch\s*\(e:\s*Throwable\)", re.S))
        start = member(service, "private fun startCarrier()")
        self.assertIn("fail(token", start)

    def test_first_connect_press_shows_connecting_and_logs_setup(self):
        main = read(MAIN)
        start = member(main, "private fun startProtonConnect()")
        self.assertIn("if (protonConnecting || protonConnect != null) return", start)
        self.assertIn('showConnecting(Strings.t("Connecting through WARP…"))', start)
        self.assertIn('ConnectionLog.record("Proton: connect start', start)
        self.assertLess(start.index("showConnecting("), start.index("thread.start()"))
        self.assertLess(start.index('ConnectionLog.record("Proton: connect start'), start.index("thread.start()"))
        tap = member(main, "private fun onProtonCellTapped()")
        self.assertIn("startProtonConnect()", tap)

    def test_repeated_press_reentry_guard_and_carrier_cleanup(self):
        main = read(MAIN)
        start = member(main, "private fun startProtonConnect()")
        self.assertIn("if (protonConnecting || protonConnect != null) return", start)
        self.assertIn("stopDirectWarpCarrier()", start)
        direct = member(main, "private fun startDirectWarpCarrier()")
        self.assertIn("runCatching", direct)
        self.assertIn("ProtonCarrierService.writeFailure(context", direct)
        service = read(SERVICE)
        start_carrier = member(service, "private fun startCarrier()")
        self.assertIn("startForegroundCarrier()", start_carrier)
        self.assertIn("fail(token", start_carrier)

    def test_carrier_failure_shows_real_reason_not_only_generic(self):
        service = read(SERVICE)
        self.assertIn('const val REASON_FILE = "proton_carrier.reason"', service)
        self.assertIn("fun reason(context: Context)", service)
        self.assertIn("fun writeFailure(context: Context, reason: String)", service)
        self.assertIn("NativeCore.lastError()", service)
        self.assertIn("portAccepts(port)", service)
        main = read(MAIN)
        self.assertIn("ProtonCarrierService.reason(context)", main)
        self.assertIn("carrierFailureReason = { carrierFailure }", main)
        connect = read(APP / "proton/ProtonConnect.kt")
        self.assertIn("carrierFailureReason: () -> String? = { null }", connect)
        self.assertIn("throw ProtonFailure(reason)", connect)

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
