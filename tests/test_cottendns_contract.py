"""Contract: CottenDNS as the second DNS engine (3.4.46).

Pins the facts a regression would break silently: the engine list, the binary
name the spawner launches, the reserved Soar exclusion, the version pins, and
the CI workflow's pinned upstream commit.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
VPN = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(p):
    return (ROOT / p).read_text(encoding="utf-8")


class CottenEngine(unittest.TestCase):
    def test_engine_list_is_storm_then_cotten(self):
        cfg = read("app/src/main/java/com/msnguard/vpn/MasterDnsConfigs.kt")
        self.assertIn('const val ENGINE_COTTEN = "cotten"', cfg)
        self.assertIn("val engines = listOf(ENGINE_STORM, ENGINE_COTTEN)", cfg)

    def test_spawner_picks_the_cotten_binary_and_root(self):
        eng = read("app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt")
        self.assertIn('"libcottendns_client.so"', eng)
        self.assertIn('"libstormdns.so"', eng)
        self.assertIn('"cottendns/${config.id}"', eng)

    def test_storm_and_cotten_roots_are_separate(self):
        eng = read("app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt")
        self.assertIn('"masterdns/${config.id}"', eng)

    def test_stop_grace_is_longer_for_cotten_only(self):
        eng = read("app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt")
        self.assertIn("1500L else 700L", eng)

    def test_editor_engine_dropdown_is_the_first_basic_field(self):
        ui = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
        engine = ui.index('Strings.t("DNS engine")')
        remark = ui.index('field("remark"')
        self.assertLess(engine, remark)

    def test_cotten_section_is_rebuilt_in_place(self):
        ui = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
        self.assertIn("rebuildCottenSection", ui)
        self.assertIn("basicBody.post { rebuildCottenSection?.invoke() }", ui)

    def test_error_text_uses_existing_palette(self):
        ui = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
        self.assertIn("setTextColor(ERROR_TEXT)", ui)

    def test_soar_is_not_in_the_app(self):
        for p in VPN.glob("*.kt"):
            self.assertNotIn("soar", p.read_text(encoding="utf-8").lower(), p.name)

    def test_range_table_matches_the_engine_bounds(self):
        ui = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
        self.assertIn('"failoverAfterMs" to 100..60000', ui)
        self.assertIn('"holdMs" to 0..1500', ui)
        self.assertIn('"sessionIdleMs" to 1000..90000', ui)
        self.assertIn('"fecDataShards" to 2..16', ui)

    def test_cotten_workflow_is_pinned_and_separate(self):
        wf = read(".github/workflows/cottendns-binary.yml")
        self.assertIn('PIN="ac8e86ed83a5006ab320468daaebe759d9574da6"', wf)
        self.assertIn("libcottendns_client.so", wf)
        self.assertIn("scripts/build-android-client.sh", wf)
        self.assertIn('ANDROID_API: \'26\'', wf)
        self.assertNotIn("libstormdns", wf)

    def test_version_is_3_4_46_everywhere(self):
        gradle = read("app/build.gradle.kts")
        self.assertIn("versionCode = 558", gradle)
        self.assertIn('versionName = "3.4.50"', gradle)


if __name__ == "__main__":
    unittest.main()
