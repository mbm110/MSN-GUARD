"""Guard the local patches that must survive a core upgrade (3.5.11).

The vendored engine is upstream source plus a set of app-facing patches. The
upgrade to 2.5.0 moved whole regions of the entry point into modules, so three
patches that used to live in `lib.rs` have to be re-homed; this contract pins
each one where it now lives, so a later re-vendor cannot drop it silently:

  1. the host log sink (an in-process library has no stdout),
  2. WoW's IPv6-first pair choice with a real candidate to choose from,
  3. the HTTP/3-to-HTTP/2 retry when the UDP scan finds nothing.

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
CARGO = (ROOT / "core/aether/Cargo.toml").read_text()
GRADLE = (ROOT / "app/build.gradle.kts").read_text()
CONFIG = (APP / "CoreConfig.kt").read_text()
UI = (APP / "MainActivity.kt").read_text()


class CorePatchedPaths(unittest.TestCase):
    def test_the_core_version_is_2_5_0_and_the_output_is_3_5_10(self):
        self.assertIn('version = "2.5.0"', CARGO)
        self.assertIn("versionCode = 613", GRADLE)
        self.assertIn('versionName = "3.5.11"', GRADLE)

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

    def test_h3_scan_failure_retries_the_same_candidates_over_h2(self):
        # Scoped to the engine body: the unit-test module further down sets the
        # same variable, so a whole-file match would pass without the retry.
        body = MASQUE_MODE.split("mod tests")[0]
        self.assertIn("if !masque_h2::enabled() && crate::handoff::via().is_none() {", body)
        self.assertIn('crate::settings::set("AETHER_MASQUE_HTTP2", "1")', body)
        self.assertIn('crate::settings::remove("AETHER_MASQUE_HTTP2")', body)
        # The retry re-runs the hunt, inside the scan-failure branch.
        hunt = body.index("None => match hunt_masque_peer(")
        retry = body.index('crate::settings::set("AETHER_MASQUE_HTTP2", "1")')
        self.assertLess(hunt, retry)
        self.assertLess(retry, body.index("Err(e2) =>"))

    def test_masque_sni_stays_one_validated_name_on_the_old_default(self):
        # Multi-name selection is a later step: the app sends exactly one name,
        # the one the engine's own parser would accept, default chatgpt.com.
        self.assertIn('const val MASQUE_SNI_DEFAULT = "chatgpt.com"', CONFIG)
        self.assertIn(
            'out["AETHER_MASQUE_SNI"] = masqueSniOf(text(MASQUE_SNI_PREF, MASQUE_SNI_DEFAULT))',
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
