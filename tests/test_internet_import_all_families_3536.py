"""Bug 3 (3.5.54): the 'Import Configs From Internet' sheet must not drop the
aether:// and V2 links it carries in silence.

RED on 087e576: importMasterDnsConfigsFromInternet (MainActivity.kt ~2403-2416)
hands the whole sheet text to importMasterDnsLinks(text, openPage=false), which
reads MasterDNS links only (MainActivity.kt:6748-6766 -> MasterDnsConfigs
.importShareLinks). An aether:// or V2 link in the sheet is never routed.

The clipboard path already routes every family through DnsClipboardImport
.detectAll (MainActivity.kt:6725-6736). The fix sends the sheet text through
that same router, so the three families are handled identically.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
UI = (ROOT / "app/src/main/java/com/msnguard/vpn/MainActivity.kt").read_text(encoding="utf-8")


def body(name, stop=r"\n    (private |internal |override )?fun "):
    start = UI.index("    private fun " + name + "(") if ("    private fun " + name + "(") in UI else UI.index("    fun " + name + "(")
    m = re.compile(stop).search(UI, start + 10)
    return UI[start:m.start() if m else len(UI)]


class InternetImportRoutesEveryFamily(unittest.TestCase):

    def test_the_sheet_goes_through_the_one_router(self):
        fn = body("importMasterDnsConfigsFromInternet")
        self.assertIn("DnsClipboardImport.detectAll(text)", fn)

    def test_a_settings_link_on_the_sheet_reaches_its_card(self):
        fn = body("importMasterDnsConfigsFromInternet")
        self.assertIn("is DnsClipboardImport.Target.Settings -> showSettingsLinkCard(target.text, editing = null)", fn)

    def test_a_v2_link_on_the_sheet_reaches_the_v2_import(self):
        fn = body("importMasterDnsConfigsFromInternet")
        self.assertIn("is DnsClipboardImport.Target.V2 -> importV2Links(target.text)", fn)

    def test_nothing_is_dropped_when_no_family_reads(self):
        fn = body("importMasterDnsConfigsFromInternet")
        self.assertIn('toastShort(Strings.t("No configs found"))', fn)
        self.assertIn("if (targets.isEmpty())", fn)

    def test_the_dns_family_still_takes_the_old_path(self):
        fn = body("importMasterDnsConfigsFromInternet")
        self.assertIn("DnsClipboardImport.Target.Dns -> importMasterDnsLinks(text, openPage = false)", fn)


if __name__ == "__main__":
    unittest.main()
