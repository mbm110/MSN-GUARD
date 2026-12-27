"""Guard the local patches that must survive a core upgrade (3.5.13).

The vendored engine is upstream source plus a set of app-facing patches. The
upgrade to 2.5.0 moved whole regions of the entry point into modules, so three
patches that used to live in `lib.rs` have to be re-homed; this contract pins
each one where it now lives, so a later re-vendor cannot drop it silently:

  1. the host log sink (an in-process library has no stdout),
  2. WoW's IPv6-first pair choice with a real candidate to choose from,
  3. both lanes of the race planned together (the old HTTP/3-to-HTTP/2 retry
     after a failed UDP scan is gone: the plan carries h3 and h2 at once).

It also pins the two scope decisions of this step: the single MASQUE name stays
the default one, and Zero Trust stays unreachable from the app.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
CORE = (ROOT / "core/aether/src/lib.rs").read_text()
GOOL = (ROOT / "core/aether/src/modes/gool.rs").read_text()
MASQUE_MODE = (ROOT / "core/aether/src/modes/masque.rs").read_text()
RACE = (ROOT / "core/aether/src/masque_race.rs").read_text()
CARGO = (ROOT / "core/aether/Cargo.toml").read_text()
GRADLE = (ROOT / "app/build.gradle.kts").read_text()
CONFIG = (APP / "CoreConfig.kt").read_text()
UI = (APP / "MainActivity.kt").read_text()


class CorePatchedPaths(unittest.TestCase):
    def test_the_core_version_is_2_5_0_and_the_output_is_3_5_10(self):
        self.assertIn('version = "2.5.0"', CARGO)
        self.assertIn("versionCode = 656", GRADLE)
        self.assertIn('versionName = "3.5.54"', GRADLE)

    def test_host_log_sink_wins_over_env_logger(self):
        # set_logger takes &'static, so the sink is a static; env_logger stays
        # for the standalone binary. The sink must be decided BEFORE the logger
        # is installed, and the version line must say which one is active.
        self.assertIn("ffi::sink_installed()", CORE)
        self.assertIn("static SINK: ffi::SinkLogger = ffi::SinkLogger;", CORE)
        self.assertIn('"Aether v{} (host log sink)"', CORE)
        self.assertLess(CORE.index("ffi::sink_installed()"), CORE.index("env_logger::Builder"))

    def test_wow_prefers_ipv6_on_both_hops_with_a_spare_candidate(self):
        # The scan is asked for two more edges than the pair needs, so the
        # IPv6-first pick has a real choice; the separate-edge rule of
        # spread_hops is re-applied per hop because the reorder changes it.
        self.assertIn("select_wg_peers(&primary, &mode_str, ip, wanted + 2, &avoid)", GOOL)
        self.assertIn("found.iter().position(|p| p.is_ipv6())", GOOL)
        self.assertIn("super::edge_network(p.ip())", GOOL)
        # The blind iterator pick is what dropped the rule: it must not come back.
        self.assertNotIn("found.next()", GOOL)

    def test_both_lanes_are_planned_together_instead_of_an_h3_to_h2_retry(self):
        # 3.5.54: the race plans both lanes from one plan (h3 from 0 ms, h2 from
        # +250 ms), so the old runtime switch — set AETHER_MASQUE_HTTP2=1 after an
        # h3 scan failure and hunt the same candidates again — is gone and must
        # not come back. Scoped to the engine body, as before.
        body = MASQUE_MODE.split("mod tests")[0]
        self.assertNotIn('crate::settings::set("AETHER_MASQUE_HTTP2", "1")', body)
        self.assertNotIn('crate::settings::remove("AETHER_MASQUE_HTTP2")', body)
        self.assertNotIn("hunt_masque_peer", body)
        # The plan itself carries both lanes, and the h2 gate is the race's own.
        self.assertIn("if policy.udp {", RACE)
        self.assertIn("if policy.tcp {", RACE)
        self.assertIn("LANE_GATE_MS", RACE)
        # The plain connect hands its shape to the race.
        self.assertIn("run_masque_race(identity, listeners, lastconn_path, shape).await", body)

    def test_masque_sni_stays_one_validated_name_on_the_old_default(self):
        # Multi-name selection is a later step: the app sends exactly one name,
        # the one the engine's own parser would accept, default chatgpt.com.
        self.assertIn('const val MASQUE_SNI_DEFAULT = "chatgpt.com"', CONFIG)
        self.assertIn(
            'out["AETHER_MASQUE_SNI"] = selected',
            CONFIG,
        )

    def test_zero_trust_has_no_button_and_no_writer(self):
        # The key is read from a pref that nothing in the app writes, so the
        # engine never receives AETHER_TEAM and the feature cannot activate.
        self.assertNotIn("zero_trust_team", UI)
        self.assertIn('text("zero_trust_team").ifBlank', CONFIG)
        self.assertIn("takeIf { it.isNotBlank() }?.let { out[\"AETHER_TEAM\"] = it }", CONFIG)


if __name__ == "__main__":
    unittest.main()