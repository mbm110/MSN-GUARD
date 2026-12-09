"""Contract: CottenDNS as the second DNS engine (3.4.46).

Pins the facts a regression would break silently: the engine list, the binary
name the spawner launches, the Soar wiring (3.4.51 ships it as a SlipNet mode),
the version pins, and the CI workflow's pinned upstream commit.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
VPN = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(p):
    return (ROOT / p).read_text(encoding="utf-8")


class CottenEngine(unittest.TestCase):
    def test_engine_list_is_storm_then_cotten(self):
        cfg = read("app/src/main/java/com/msnguard/vpn/MasterDnsConfigs.kt")
        self.assertIn('const val ENGINE_COTTEN = "cotten"', cfg)
        # 3.4.51 appends the eight SlipNet modes AFTER these two; the order that
        # matters is Storm, Cotten, then the SlipNet block.
        engines = cfg[cfg.index("val engines = listOf("):]
        engines = engines[engines.index("(") + 1: engines.index(")")]
        # 3.4.51: 11 rows — ENGINE_MASTERDNS leads as an ALIAS of StormDNS
        # (same client), then Storm itself, so old configs keep their label.
        self.assertTrue(engines.strip().startswith("ENGINE_MASTERDNS,"))
        self.assertLess(engines.index("ENGINE_MASTERDNS"), engines.index("ENGINE_STORM"))
        self.assertLess(engines.index("ENGINE_STORM"), engines.index("ENGINE_COTTEN"))
        self.assertLess(engines.index("ENGINE_COTTEN"), engines.index("ENGINE_DNSTT"))
        self.assertEqual(len(re.findall(r"ENGINE_[A-Z_]+", engines)), 11)

    def test_spawner_picks_the_cotten_binary_and_root(self):
        eng = read("app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt")
        self.assertIn('"libcottendns_client.so"', eng)
        self.assertIn('"libstormdns.so"', eng)
        self.assertIn('"cottendns/${config.id}"', eng)

    def test_storm_and_cotten_roots_are_separate(self):
        eng = read("app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt")
        self.assertIn('"masterdns/${config.id}"', eng)

    def test_stop_grace_is_the_same_for_every_engine(self):
        # 3.4.75: one grace for every engine — Storm's 700 ms was too short for
        # the tun2proxy teardown the DNS path now runs, so 1500 ms is the rule
        # and the Storm/Cotten split is gone.
        eng = read("app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt")
        self.assertIn("private const val STOP_GRACE_MS = 1_500L", eng)
        self.assertNotIn("700L", eng)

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

    def test_soar_is_wired_through_its_own_engine_only(self):
        # 3.4.51 reverse of this guard: Soar IS shipped now, but only as one of
        # the eight SlipNet modes — through the sidecar that binds Soar's own
        # client, never by teaching another engine Soar's protocol.
        go = read("core/slipnetsvc/main.go")
        self.assertIn('"soar-mobile/soar"', go)
        self.assertIn("soar.NewClient(", go)
        self.assertNotIn("soar", read("app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt").lower())
        cfg = read("app/src/main/java/com/msnguard/vpn/MasterDnsConfigs.kt")
        self.assertIn('const val ENGINE_SOAR = "soar"', cfg)
        self.assertIn('const val ENGINE_SOAR_SSH = "soar_ssh"', cfg)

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
        self.assertIn("versionCode = 591", gradle)
        self.assertIn('versionName = "3.4.83"', gradle)


if __name__ == "__main__":
    unittest.main()