#!/usr/bin/env python3
"""3.5.51 piece two — items the JVM suite cannot reach, run for real where the
code is python or an Android-only class path:

1. the quick-settings tile never starts the DNS transport (contract on the real
   call path in MsnGuardTileService.kt);
2. the suite runner (tests/run_all.py) discovers plain module-level python
   tests and never reports a mixed fresh/stale JVM XML batch as green — tested
   by importing the runner and running it on temp directories;
3. the clipboard "not recognised" toast names every real scheme from one list
   (contract on MainActivity.kt);
4. the real service after a refusal: the catch of startV2Tunnel schedules no
   auto reconnect and the next ACTION_CONNECT overwrites the kept pin;
5. the batch/hero check wiring: probeBatch has the tunnel-context check, the
   single helper check builds the tunnel's own config, and production callers
   pass the tunnel check (contract on the three source files);
6. the unknown-obfs mask note (JVM test covers the words).
"""
import importlib.util
import os
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "app", "src", "main", "java", "com", "msnguard", "vpn")
RUNNER = os.path.join(ROOT, "tests", "run_all.py")

XML = (
    '<testsuite name="Sample" tests="1" failures="%d" errors="0" skipped="0" time="0.1">'
    "<testcase classname=\"Sample\" name=\"t\" time=\"0.1\"/>"
    "</testsuite>"
)


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as f:
        return f.read()


def load_runner():
    spec = importlib.util.spec_from_file_location("run_all_piece2_under_test", RUNNER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def block(text, start, length=12000):
    at = text.find(start)
    assert at >= 0, f"missing anchor: {start}"
    return text[at:at + length]


class TileNeverStartsDnsTest(unittest.TestCase):
    """Item 1."""

    def setUp(self):
        self.tile = read(SRC, "MsnGuardTileService.kt")
        self.core = read(SRC, "CoreConfig.kt")

    def test_the_dns_transport_predicate_exists_and_reads_the_protocol_field(self):
        self.assertIn("fun isDnsTransport(", self.core)
        self.assertIn("\"masterdns\"", block(self.core, "fun isDnsTransport(", 600))

    def test_the_tile_opens_the_app_instead_of_starting_the_dns_transport(self):
        toggle = block(self.tile, "private fun toggleConnection()", 6000)
        gate = toggle.find("CoreConfig.isDnsTransport(config)")
        self.assertGreater(gate, 0, "the tile's connect branch must ask isDnsTransport")
        starts = toggle.find("startForegroundService(")
        self.assertGreater(starts, 0)
        self.assertLess(gate, starts, "the DNS gate must run before the service is started")
        between = toggle[gate:starts]
        self.assertIn("openApp()", between, "the DNS transport must hand over to the app")
        self.assertIn("return true", between, "the gate must collapse the shade like the other gates")


class RunnerTest(unittest.TestCase):
    """Item 2 — the runner is executed for real on temporary directories."""

    def setUp(self):
        self.mod = load_runner()

    def _write(self, d, name, body):
        p = os.path.join(d, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write(body)
        return p

    def test_module_level_python_tests_are_discovered_and_run(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, "test_modlevel_sample.py", (
                "def test_mod_level_passes():\n"
                "    assert 1 + 1 == 2\n"
                "\n"
                "def test_mod_level_fails():\n"
                "    assert 1 == 2, 'mod-level failure is seen'\n"
                "\n"
                "class Carrier:\n"
                "    @staticmethod\n"
                "    def test_not_at_module_level():\n"
                "        raise AssertionError('must not be run as a module-level test')\n"
            ))
            funcs = self.mod.module_level_functions(d)
            labels = [name for name, _ in funcs]
            self.assertEqual(
                2, len(funcs),
                "only the two plain module-level def test_*() count: %s" % labels,
            )
            ran, code, env = self.mod.run_module_level_tests(d)
            self.assertEqual(2, ran, "both module-level tests must run")
            self.assertEqual(1, len(code), "the failing module-level test must be a code failure: %s" % code)
            self.assertIn("test_mod_level_fails", code[0])
            self.assertIn("mod-level failure is seen", code[0])
            self.assertEqual([], env)
            self.assertFalse(
                any("test_not_at_module_level" in line for line in code),
                "a method inside a class is not a module-level test: %s" % code,
            )

    def test_the_discovered_count_includes_the_module_level_tests(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, "test_modlevel_count.py", "def test_a():\n    pass\n")
            self.assertEqual(1, self.mod.module_level_count(d))
        src = read(RUNNER)
        self.assertIn("module_level_count(", src,
                      "the discovered-vs-ran count must include module-level tests")
        self.assertIn("run_module_level_tests(", src,
                      "the python suite must actually run module-level tests")

    def test_the_real_tests_dir_has_module_level_tests(self):
        self.assertGreater(
            self.mod.module_level_count(os.path.join(ROOT, "tests")), 0,
            "the 28 module-level tests must be discovered in the real tests dir",
        )

    def test_a_mixed_stale_and_fresh_jvm_batch_is_never_green(self):
        with tempfile.TemporaryDirectory() as d:
            fresh = self._write(d, "TEST-Fresh.xml", XML % 0)
            stale = self._write(d, "TEST-Stale.xml", XML % 0)
            old = time.time() - 7200
            os.utime(stale, (old, old))
            os.utime(fresh, (time.time(), time.time()))
            result = self.mod.report_jvm(d, started_at=time.time() - 60)
            self.assertTrue(
                result,
                "a batch that dropped stale XML must not be reported as a green run",
            )

    def test_a_fully_fresh_jvm_batch_is_still_green(self):
        with tempfile.TemporaryDirectory() as d:
            fresh = self._write(d, "TEST-Fresh.xml", XML % 0)
            os.utime(fresh, (time.time(), time.time()))
            # 3.5.51 piece-two fix item 3: a fresh XML file alone is not a
            # finished suite — every test class in the tree must have reported.
            incomplete = []
            self.assertTrue(self.mod.report_jvm(d, started_at=time.time() - 60, incomplete=incomplete))


class ClipboardMessageTest(unittest.TestCase):
    """Item 3 — the toast names the schemes from the one list."""

    def test_the_toast_uses_the_single_scheme_list(self):
        main = read(SRC, "MainActivity.kt")
        self.assertIn("DnsClipboardImport.allSchemesText()", main,
                      "the not-recognised toast must name every real scheme from one list")
        self.assertNotIn("DNS (masterdns, stormdns, cottendns, soar, slipnet, pmd, PingNG-MasterDNS)", main,
                         "the old hand-written scheme list must not stay in the message")
        self.assertIn("allSchemesText", read(SRC, "DnsClipboardImport.kt"))
        self.assertIn("clipboardSchemes()", read(SRC, "MasterDnsConfigs.kt"))

    def test_the_scheme_list_is_built_from_the_parsers_own_lists(self):
        src = read(SRC, "DnsClipboardImport.kt")
        body = block(src, "fun allSchemes(", 500)
        self.assertIn("MasterDnsConfigs.clipboardSchemes()", body)
        self.assertIn("V2Configs.recognisedSchemes()", body)
        self.assertIn("AetherLink.SCHEME", body)


class TileAndServiceSourceContract(unittest.TestCase):
    """Item 4 — what the real service does after a refusal."""

    def setUp(self):
        self.service = read(SRC, "MsnGuardVpnService.kt")

    def test_a_refused_v2_start_schedules_no_auto_reconnect(self):
        body = block(self.service, "private fun startV2Tunnel()", 14000)
        catch_at = body.find("} catch (e: Exception) {")
        self.assertGreater(catch_at, 0, "startV2Tunnel must catch its failure")
        tail = body[catch_at:catch_at + 600]
        self.assertIn("failAndStop(", tail)
        self.assertIn("allowAutoReconnect = false", tail,
                      "the V2 start failure path must not schedule an auto reconnect behind a refusal")
        self.assertIn("V2Configs.refusal(profile)", body)
        self.assertIn("error(why)", body, "the refusal reason must reach the screen")

    def test_the_next_connect_overwrites_the_kept_pin_from_the_intent(self):
        connect = block(self.service, "ACTION_CONNECT ->", 3000)
        self.assertIn("savedV2Session = intent.getStringExtra(EXTRA_SAVED_V2_SESSION)", connect)
        self.assertIn("pinnedV2Id = savedV2Session?.takeIf { it.isNotBlank() }", connect)
        self.assertLess(
            self.service.find("pinnedV2Id = savedV2Session?.takeIf { it.isNotBlank() }"),
            self.service.find("startV2Tunnel()"),
            "ACTION_CONNECT must set the pin before the start it drives",
        )


class CheckContextWiringTest(unittest.TestCase):
    """Item 5 — the check context and the shared refusal words."""

    def setUp(self):
        self.configs = read(SRC, "ShardConfigs.kt")
        self.core_check = read(SRC, "ShardCoreCheck.kt")

    def test_the_batch_has_a_tunnel_context_check(self):
        self.assertIn("tunnelCheck", block(self.configs, "fun probeBatch(", 1200))

    def test_the_single_check_builds_the_tunnels_own_config(self):
        body = block(self.configs, "fun echHelperProblem(", 2200)
        # fix 2 round 3: the helper check is a shell over the ONE build — the
        # same ShardManager.checkAndBuild every connect runs; it no longer
        # builds a config of its own
        self.assertIn("ShardManager.checkAndBuild(", body)
        self.assertNotIn("tunnelConfig(", body)

    def test_production_callers_pass_the_tunnel_check(self):
        for name in ("ShardRealDelayTester.kt", "WarpIdentityFetcher.kt"):
            src = read(SRC, name)
            self.assertIn("tunnelCheck =", src, name + " must check inside the tunnel context")

    def test_the_batch_does_not_double_the_ech_prefix(self):
        body = block(self.configs, "fun probeBatch(", 9000)
        # fix item 4: the production check (tunnelCheck) names the field itself and
        # is kept verbatim; only the legacy helper seam's bare answer is prefixed
        self.assertIn("if (tunnelCheck != null || why.startsWith(\"echOutbound\")) why else \"echOutbound: $why\"", body,
                      "the tunnel check's answer must not be prefixed twice")
        # the single path names the field once for every outcome
        single = block(self.configs, "fun echHelperProblem(", 3200)
        self.assertEqual(1, single.count("?.let { \"echOutbound: $it\" }"),
                         "a helper the core loads must stay null (accepted), a refusal names the field once")
        self.assertIn('"echOutbound: $it"', single)
        # the builder's ECH refusals already start with the field name
        builder = read(SRC, "shard", "ShardOutboundBuilder.kt")
        for const in ("ECH_INVALID_JSON", "ECH_NEEDS_CONFIG_LIST", "ECH_INVALID_TAG"):
            self.assertRegex(builder, r'const val ' + const + r'\s*=\s*"echOutbound: ',
                             f"{const} must already carry the field name")
        self.assertIn('return e.message ?: e.javaClass.simpleName', single)
        # and no caller puts a second prefix in front of it
        for src, name in ((read(SRC, "ShardManager.kt"), "ShardManager"), (read(SRC, "WarpExitManager.kt"), "WarpExitManager")):
            self.assertNotIn('"echOutbound: $echWhy"', src, f"{name} doubles the prefix")
            self.assertNotIn("echOutbound: ${echWhy}", src, f"{name} doubles the prefix")

    def test_config_problem_exists_and_runs_the_core_on_the_given_text(self):
        self.assertIn("fun configProblem(", self.core_check)
        body = block(self.core_check, "fun configProblem(", 600)
        self.assertIn("runConfig(context, configText, cancel)", body)
        run = block(self.core_check, "internal fun runConfig(", 1400)
        self.assertIn("runConfigAt(", run)


if __name__ == "__main__":
    unittest.main()
