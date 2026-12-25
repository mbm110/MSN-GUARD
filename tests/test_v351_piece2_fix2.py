"""3.5.51 piece two, second correction round — text pins next to the JVM tests.

Reference: patterniha/PattNG @ 5f9c8a7b. Every item says what the reference has
and where; where it has nothing, the pin asserts only this app's own promise.
"""
import os
import re
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "app", "src", "main", "java", "com", "msnguard", "vpn")


def read(*parts):
    with open(os.path.join(SRC, *parts), encoding="utf-8") as f:
        return f.read()


def block(text, start, length=12000):
    at = text.index(start)
    return text[at:at + length]


class Item1DnsSwapGuard(unittest.TestCase):
    """The swap's second half survives its own stop; other stops retire it.

    The reference has no DNS-only transport and no queued swap (QSTileService.kt:87-89
    only sends a stop), so these pins assert this app's own promise."""

    def setUp(self):
        self.main = read("MainActivity.kt")
        self.tile = read("MsnGuardTileService.kt")

    def test_the_receiver_does_not_retire_the_generation(self):
        branch = block(self.main, "if (masterDnsSwitchPending) {", 1400)
        self.assertNotIn("masterDnsSwitchSeq++", branch)
        self.assertIn("dnsSwitchGuard.takeIfStillArmed(seq)", branch)

    def test_the_stop_the_swap_asks_for_does_not_retire_it(self):
        # the swap arms its waiter, then asks for the stop of the other transport.
        # That stop must not retire the waiter it just armed, or the second half
        # of the swap can never fire (the 3.5.51 piece-two regression).
        fn = block(self.main, "private fun stopForMasterDnsDial()", 900)
        self.assertNotIn("disconnectTunnelFromUi()", fn,
                         "the swap's own stop must be a different call from the user's stop")
        self.assertNotIn("dnsSwitchGuard.retire()", fn)
        # its DISCONNECTED is told apart by the swap's own generation
        self.assertIn("val ownStop = dnsSwitchGuard.ownStop()", fn)

    def test_the_user_stop_and_the_main_dial_retire_it(self):
        stop = block(self.main, "private fun disconnectTunnelFromUi()", 900)
        self.assertIn("dnsSwitchGuard.retire()", stop)
        dial = block(self.main, "private fun onMainDialTapped()", 600)
        self.assertIn("dnsSwitchGuard.retire()", dial)
        # only the DISCONNECTED the swap itself asked for fires the second half
        receive = block(self.main, "if (masterDnsSwitchPending) {", 1200)
        # the guard decides inside onDisconnected(): the swap's own stop keeps
        # the waiter, any other stop (tile, notification, user — page open or
        # closed) retires it there
        self.assertIn("dnsSwitchGuard.onDisconnected()", receive)
        self.assertIn("if (!dnsSwitchGuard.onDisconnected()) masterDnsSwitchPending = false", receive)

    def test_a_tile_tap_never_starts_the_dns_transport(self):
        start = self.tile[self.tile.index("// Connect."):]
        self.assertIn("CoreConfig.isDnsTransport(config)", start)


class Item2AetherCut(unittest.TestCase):
    """SNI list separator, cut lookahead, quotes and brackets.

    Reference: AetherFmt.kt:429-435 (masqueSniOf) splits SNI on commas only;
    AetherFmt.kt:261-266 (normalizeDns) splits DNS on commas, semicolons and
    whitespace. The reference has no link-in-text cut."""

    def setUp(self):
        self.aether = read("AetherLink.kt")

    def test_sni_is_split_on_commas_only_like_the_reference(self):
        fn = block(self.aether, "internal fun sniOf(", 500)
        self.assertIn('.split(\',\')', fn)
        self.assertNotIn("split(';')", fn)

    def test_dns_is_split_on_commas_and_semicolons_like_the_reference(self):
        fn = block(self.aether, "fun canonicalList(", 500)
        self.assertTrue(re.search(r'split\(', fn) and (';' in fn or 'Regex' in fn),
                        "the DNS list must take a semicolon as a separator as the reference does")

    def test_a_dangling_quote_does_not_swallow_the_line(self):
        fn = block(self.aether, "private fun cutAtLinkEnd(", 2600)
        # a quote opens only inside a value; whitespace ends the link even in a quote
        self.assertIn("inQuote != 0", fn)


class Item3PinAfterRefusal(unittest.TestCase):
    """The pin after a refusal and the notification reconnect.

    Reference: none — PattNG has no session pin and no reconnect-from-notification.
    These are text pins on the service (the service itself cannot run on the JVM)."""

    def setUp(self):
        self.service = read("MsnGuardVpnService.kt")

    def test_the_refusal_keeps_the_pin(self):
        start = block(self.service, "private fun startV2Tunnel()", 5000)
        gate = start.index("V2Configs.refusal(profile)")
        pin = start.index("pinnedV2Id = V2Session.key(")
        self.assertLess(gate, pin)
        self.assertNotIn("pinnedV2Id = null", start[:pin + 200])

    def test_the_notification_reconnect_reads_the_stored_config(self):
        at = self.service.index("ACTION_RECONNECT ->")
        nxt = re.search(r"\n {12}[A-Z_]+ -> ", self.service[at + 30:])
        branch = self.service[at:at + 30 + (nxt.start() if nxt else 1500)]
        self.assertIn("startTunnel(config)", branch)
        self.assertNotIn("pinnedV2Id = null", branch)


class Item4Runner(unittest.TestCase):
    """The expected list is the test methods; a fresh XML with no tests is red.

    Reference: .github/workflows/test.yml:70-81 runs `./gradlew test` and uploads
    the reports; it has no expected list and no XML reading. Driven for real: the
    runner's own report_jvm() is called on a temporary results directory."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "run_all_under_test", os.path.join(ROOT, "tests", "run_all.py"))
        cls.runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.runner)

    def _report(self, xml_by_name):
        import tempfile
        import time
        with tempfile.TemporaryDirectory() as d:
            for name, body in xml_by_name.items():
                with open(os.path.join(d, f"TEST-{name}.xml"), "w", encoding="utf-8") as f:
                    f.write(body)
            return self.runner.report_jvm(d, started_at=0)

    def _xml(self, cls, tests, failures=0, errors=0, skipped=0):
        return (f'<testsuite name="{cls}" tests="{tests}" failures="{failures}" '
                f'errors="{errors}" skipped="{skipped}"></testsuite>')

    def test_the_expected_list_is_the_test_methods_not_only_classes(self):
        # two methods in one class: the expected list must hold both names
        with open(os.path.join(ROOT, "app", "src", "test", "java", "com", "msnguard", "vpn",
                               "V351Fix2RealPathTest.kt"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn("fun theConnectBuildsOneConfigAndTheCoreJudgesThatSameOne", src)
        self.assertIn("fun aRefusedConfigIsRefusedWithTheCoreWordsAndNeverLaunched", src)
        methods = self.runner.expected_test_methods()
        self.assertIn("com.msnguard.vpn.V351Fix2RealPathTest.theConnectBuildsOneConfigAndTheCoreJudgesThatSameOne", methods)
        self.assertIn("com.msnguard.vpn.V351Fix2RealPathTest.aRefusedConfigIsRefusedWithTheCoreWordsAndNeverLaunched", methods)

    def test_a_fresh_xml_with_zero_tests_is_not_green(self):
        # every class reports, one of them with zero tests (a crashed class)
        xml = {"A": self._xml("A", 3), "B": self._xml("B", 0)}
        self.assertNotEqual(0, self._report(xml))

    def test_a_fresh_xml_with_every_test_skipped_is_not_green(self):
        xml = {"A": self._xml("A", 3, skipped=3)}
        self.assertNotEqual(0, self._report(xml))

    def test_a_class_of_the_tree_that_reported_nothing_is_red(self):
        # the tree holds a class; the results directory has none of its XML
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "TEST-Other.xml"), "w", encoding="utf-8") as f:
                f.write(self._xml("Other", 2))
            self.assertNotEqual(0, self.runner.report_jvm(d, started_at=0, expected=["Other", "Gone"]))

    def test_an_ordinary_failure_is_a_code_failure_not_an_env_error(self):
        # the message quotes the runner's own text, which contains JAVA_HOME:
        # the classification must look at the failure's last line only
        code, env = self.runner.classify(
            "test_x", "Traceback\n  File \"run_all.py\", line 1\nAssertionError: 'x' not found in '#!/usr/bin/env python3\nJAVA_HOME'")
        self.assertEqual(1, len(code))
        self.assertEqual(0, len(env))

    def test_the_main_wiring_fails_on_a_missing_class_and_on_discovered_but_not_run(self):
        self.assertEqual(1, self.runner.exit_code(0, 0, 0, True, missing=1))
        self.assertEqual(1, self.runner.exit_code(0, 0, 0, True, missing=0, not_run=1))

    def test_the_main_wiring_fails_on_a_missing_class_and_on_discovered_but_not_run(self):
        self.assertEqual(1, self.runner.exit_code(0, 0, 0, True, missing=1))
        self.assertEqual(1, self.runner.exit_code(0, 0, 0, True, missing=0, not_run=1))

    # ---- round 3: the environment classification, on both runner paths ----

    def _classify(self, last_line):
        return self.runner.classify("t", "Traceback\n  File \"x.py\", line 1\n" + last_line)

    def test_a_network_rate_limit_is_an_environment_error_on_the_main_path(self):
        code, env = self._classify("urllib.error.HTTPError: HTTP Error 429: Too Many Requests")
        self.assertEqual(0, len(code)); self.assertEqual(1, len(env))
        for line in ("urllib.error.URLError: <urlopen error [Errno 110] Connection timed out>",
                     "urllib.error.URLError: <urlopen error [Errno -3] Temporary failure in name resolution>",
                     "urllib.error.HTTPError: HTTP Error 503: Service Unavailable",
                     "requests.exceptions.ConnectionError: HTTPSConnectionPool(host='x', port=443): Max retries exceeded",
                     "socket.timeout: timed out"):
            code, env = self._classify(line)
            self.assertEqual(0, len(code), line); self.assertEqual(1, len(env), line)

    def test_a_network_rate_limit_is_an_environment_error_on_the_module_path(self):
        # the module-level path uses the same classifier, not a whole-traceback match:
        # a module whose test raises the rate limit is an environment error
        import tempfile, textwrap
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "test_mod_rate.py"), "w", encoding="utf-8") as f:
                f.write(textwrap.dedent("""
                    import urllib.error
                    def test_fetch():
                        raise urllib.error.HTTPError("https://x", 429, "Too Many Requests", {}, None)
                """))
            ran, code, env = self.runner.run_module_level_tests(d)
        self.assertEqual(1, ran)
        self.assertEqual(0, len(code), code)
        self.assertEqual(1, len(env), env)

    def test_the_module_path_reads_only_the_last_line_like_the_main_path(self):
        # a code failure that merely mentions JAVA_HOME in its message stays a code failure
        import tempfile, textwrap
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "test_mod_code.py"), "w", encoding="utf-8") as f:
                f.write(textwrap.dedent("""
                    def test_quote():
                        raise AssertionError("'x' not found in '# JAVA_HOME'")
                """))
            ran, code, env = self.runner.run_module_level_tests(d)
        self.assertEqual(1, ran)
        self.assertEqual(1, len(code), code)
        self.assertEqual(0, len(env), env)

    def test_a_single_skipped_test_is_red(self):
        # one skipped test among passing ones is not a green suite
        xml = {"A": '<testsuite name="A" tests="3" failures="0" errors="0" skipped="1">'
                    '<testcase classname="A" name="t1"/><testcase classname="A" name="t2"/>'
                    '<testcase classname="A" name="t3"><skipped/></testcase></testsuite>'}
        self.assertNotEqual(0, self._report(xml))
        # and on the python path a skipped test is reported and fails the run
        self.assertEqual(1, self.runner.skips_are_failures(skipped=1))
        self.assertEqual(0, self.runner.skips_are_failures(skipped=0))

    def test_a_missing_test_method_is_red_even_when_its_class_reports(self):
        # the class reports two of its three methods: the third one is gone
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "TEST-A.xml"), "w", encoding="utf-8") as f:
                f.write('<testsuite name="A" tests="2" failures="0" errors="0" skipped="0">'
                        '<testcase classname="A" name="t1"/><testcase classname="A" name="t2"/></testsuite>')
            inc = []
            rc = self.runner.report_jvm(
                d, started_at=0, incomplete=inc, expected=["A"],
                expected_methods=["A.t1", "A.t2", "A.t3"],
            )
            self.assertNotEqual(0, rc)
            self.assertTrue(any("test method(s)" in x for x in inc), inc)


class Item5CheckContext(unittest.TestCase):
    """The helper check gets the connect's own config on every path.

    Reference: EchOutbound.kt:72-111 (serialize/takes) validates the ECH outbound
    against the whole final configuration and every tag in it."""

    def setUp(self):
        self.manager = read("ShardManager.kt")
        self.warp = read("WarpExitManager.kt")
        self.tester = read("ShardRealDelayTester.kt")

    def test_queue_pinned_and_warp_hand_the_same_flags_to_check_and_config(self):
        # one build on every path: the config the core checked IS the config launched
        one = block(self.manager, "private fun connectOne(", 4000)
        self.assertIn("checkAndBuild(context, node, listenHost, port, logLevel, browserDnsTcp = true)", one)
        pinned = block(self.manager, "fun startPinned(", 3000)
        self.assertIn("useCustomIp = false", pinned)
        for name, text in (("warp", self.warp), ("tester", self.tester)):
            self.assertIn("checkAndBuild(", text)
        # no path runs a second, helper-only check beside the whole-config check
        self.assertEqual(0, self.manager.count("ShardConfigs.echHelperProblem("))
        self.assertEqual(0, self.warp.count("ShardConfigs.echHelperProblem("))

    def test_smart_split_writes_its_reason_to_last_error_and_refuses_an_unfinished_check(self):
        split = block(self.manager, "private fun startSmartSplit(", 6000)
        self.assertIn("lastError = ", split)
        self.assertNotIn('startsWith("not checked:")', split)
        self.assertIn("checkAndBuild(", split)


class Item6ObfsNote(unittest.TestCase):
    """The obfs note as the reference writes it (it writes none)."""

    def setUp(self):
        self.builder = read("shard", "ShardOutboundBuilder.kt")
        self.v2 = read("V2Configs.kt")

    def test_the_builder_says_honestly_what_became_of_the_mask(self):
        notes = block(self.builder, "fun notes(", 6000)
        self.assertNotIn("wrote salamander", notes)
        # a password with no mask named: the salamander mask IS built, said honestly
        self.assertIn("the salamander mask is built from the password", notes)
        # the explicit negation with a password: no mask, and the password's fate is said
        self.assertIn("obfs=none: no mask is built; obfs-password stays in the link and is not sent", notes)

    def test_an_explicit_none_keeps_its_password_in_the_link(self):
        to_link = block(self.v2, "fun toLink(", 9000)
        self.assertIn('if (p.obfs.equals("none", ignoreCase = true)) {', to_link)
        self.assertIn('add("obfs", "none")', to_link)
        self.assertIn('add("obfs-password", p.obfsPassword)', to_link)

    def test_a_profile_without_a_mask_gets_no_note(self):
        # 3.5.55: the none pick no longer waits for a mask to be carried; the
        # reference's pick clears obfs and obfsPassword alike
        # (PattNG ServerHysteria2Activity.kt:77-78).
        editor = block(self.v2, "val obfsNonePicked = ", 400)
        self.assertIn('val obfsNonePicked = isHy2 && picks["obfs"]?.trim().equals("none", true) && !draft.obfs.equals("none", true)', editor)
        # 3.5.55: an explicit none the link already carried is kept as written
        self.assertIn('val obfsKeptNone = isHy2 && draft.obfs.equals("none", true) && picks["obfs"]?.trim().equals("none", true)', self.v2)
        self.assertNotIn("!draft.obfs.isNullOrBlank()", editor)


if __name__ == "__main__":
    unittest.main()
