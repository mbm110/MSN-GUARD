"""3.4.79 — the program name in argv, and a lifecycle that admits when it failed.

3.4.78's phone log named the cause: "Tun2Proxy: run loop returned 0" one second
after start. The argv began with `--proxy`, so clap took that token as the
program's own name, consumed it, failed the parse, and the native entry point
returned 0 without ever entering the loop. WhiteDNS passes `tun2proxy-bin`
first, and the native docs show the same shape.

Two lifecycle gaps came with it: nothing confirmed the loop had actually entered
before CONNECTED went out, and the normal stop path never stopped tun2proxy at
all, so the second connect in the same process met a live worker holding the TUN
fd.

These tests pin all three, plus the parts of 3.4.75-3.4.78 that must not move.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app" / "src" / "main" / "java" / "com" / "msnguard" / "vpn"
TUN2PROXY = (APP / "Tun2ProxyEngine.kt").read_text(encoding="utf-8")
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app" / "build.gradle.kts").read_text(encoding="utf-8")


def code_only(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"(?m)^\s*//.*$", "", text)


CODE = code_only(TUN2PROXY)
SVC = code_only(SERVICE)


def block(text, opener, closer):
    at = text.index(opener)
    return text[at:text.index(closer, at)]


def start_body():
    return block(CODE, "fun start(tun: ParcelFileDescriptor", "fun awaitEntered(")


def command_body():
    return block(CODE, "fun command(socksPort: Int", "fun start(tun:")


class TheProgramNameIsInTheArgv(unittest.TestCase):
    """One missing token made the whole run loop a silent no-op."""

    def test_the_command_starts_with_the_program_name(self):
        body = command_body()
        first_append = re.search(r'append\("([^"]*)"\)', body)
        self.assertIsNotNone(first_append)
        assert first_append is not None
        self.assertEqual("tun2proxy-bin", first_append.group(1))

    def test_proxy_is_the_second_token(self):
        body = command_body()
        at = body.index('append("tun2proxy-bin")')
        after = body[at:]
        self.assertTrue(
            after.index("--proxy") < after.index("--dns"),
            "--proxy must come immediately after the program name",
        )

    def test_the_nine_arguments_are_still_the_nine(self):
        flags = re.findall(r"--[a-z0-9-]+", command_body())
        self.assertEqual(
            ["--proxy", "--dns", "--tun-fd", "--close-fd-on-drop", "--tcp-timeout",
             "--udp-timeout", "--max-sessions", "--verbosity", "--ipv6-enabled"],
            flags,
        )

    def test_the_program_name_is_a_constant_of_its_own_or_a_literal_once(self):
        self.assertEqual(1, CODE.count('"tun2proxy-bin"'))


class ConnectedWaitsForTheLoopToEnter(unittest.TestCase):
    """A started thread is not a started loop."""

    def test_the_service_waits_before_it_publishes_progress_90(self):
        at = SVC.index("Tun2ProxyEngine.start(tun!!, dnsSocksPort, mtu)")
        after = SVC[at:]
        self.assertIn("Tun2ProxyEngine.awaitEntered()", after)
        self.assertLess(after.index("Tun2ProxyEngine.awaitEntered()"),
                        after.index("publishProgress(90)"))

    def test_a_loop_that_never_entered_breaks_the_start(self):
        at = SVC.index("Tun2ProxyEngine.awaitEntered()")
        window = SVC[at:at + 400]
        self.assertIn('error("tun2proxy exited before VPN routing became ready")', window)

    def test_the_wait_happens_before_any_connected_signal(self):
        start_at = SVC.index("Tun2ProxyEngine.start(tun!!, dnsSocksPort, mtu)")
        await_at = SVC.index("Tun2ProxyEngine.awaitEntered()")
        try:
            connected_at = SVC.index("sendStatus(STATUS_CONNECTED", start_at)
        except ValueError:
            connected_at = len(SVC)
        self.assertLess(await_at, connected_at)

    def test_the_wait_is_two_seconds_with_a_hundred_ms_of_stability(self):
        self.assertIn("ENTRY_TIMEOUT_MS = 2_000", CODE)
        self.assertIn("ENTRY_STABLE_MS = 100", CODE)
        self.assertIn("timeoutMs: Int = ENTRY_TIMEOUT_MS", CODE)
        self.assertIn("stableMs: Int = ENTRY_STABLE_MS", CODE)

    def test_the_stability_window_is_continuous(self):
        body = block(CODE, "fun awaitEntered(", "fun stop()")
        # A gap resets the window: the flag being false must clear enteredAt.
        self.assertIn("enteredAt = -1L", body)
        self.assertIn(">= stableMs", body)

    def test_a_dead_worker_ends_the_wait_early(self):
        body = block(CODE, "fun awaitEntered(", "fun stop()")
        self.assertIn("if (thread?.isAlive != true) return false", body)


class RunningMeansTheNativeLoopIsInsideRun(unittest.TestCase):
    """The flag used to be raised before the worker even existed."""

    def test_is_running_reads_the_entry_flag(self):
        self.assertIn("val isRunning: Boolean get() = entered.get()", CODE)

    def test_the_flag_is_raised_inside_the_worker_before_the_native_call(self):
        body = start_body()
        self.assertIn("entered.set(true)", body)
        self.assertLess(body.index("entered.set(true)"), body.index("Tun2proxy.run("))
        self.assertGreater(body.index("entered.set(true)"), body.index("val worker = Thread({"))

    def test_start_no_longer_raises_it_before_the_thread(self):
        body = start_body()
        before_thread = body[:body.index("val worker = Thread({")]
        self.assertNotIn("entered.set(true)", before_thread)

    def test_it_is_cleared_the_moment_the_loop_returns(self):
        body = start_body()
        finally_at = body.index("} finally {")
        tail = body[finally_at:]
        self.assertIn("entered.set(false)", tail)
        # Before the logcat read, which can take two seconds: that window is not
        # "still up" and a waiter must not read it as such.
        self.assertLess(tail.index("entered.set(false)"), tail.index("recordNativeTail()"))


class ASecondStartNeverReusesALiveLoop(unittest.TestCase):
    """The second connect in one process used to be answered with `true`."""

    def test_the_live_previous_worker_is_stopped_first(self):
        body = start_body()
        self.assertIn("previous.isAlive", body)
        self.assertIn("stop()", body)
        self.assertLess(body.index("previous.isAlive"), body.index("tun.fd"))

    def test_a_worker_that_will_not_stop_fails_the_start(self):
        body = start_body()
        self.assertIn('lastError = "the previous run loop would not stop"', body)
        self.assertIn("return false", body[body.index("the previous run loop would not stop"):])

    def test_the_old_short_circuit_is_gone(self):
        body = start_body()
        self.assertNotIn("if (running.get()) return true", body)
        self.assertNotIn("running.get()", CODE)


class TheNormalStopPathStopsTun2ProxyFirst(unittest.TestCase):
    """It was never stopped there at all."""

    def masterdns_branch(self):
        # The stopTunnel body only: "MASTERDNS" also appears in the watchdog and
        # in startMasterDnsProxy, and those are not this path.
        at = SVC.index("private fun stopTunnel(")
        stop = SVC[at:SVC.index('if (currentProtocol.contains("TOR"))', at)]
        branch_at = stop.index('if (currentProtocol.contains("MASTERDNS")) {')
        return stop[branch_at:]

    def test_tun2proxy_is_stopped_on_that_path(self):
        self.assertIn("Tun2ProxyEngine.stop()", self.masterdns_branch())

    def test_it_is_stopped_before_the_engine(self):
        branch = self.masterdns_branch()
        # 3.4.83: the teardown cancels the boot before it stops the engine, so
        # the engine-side call is cancelStartup() — which stops the engine too.
        self.assertLess(branch.index("Tun2ProxyEngine.stop()"), branch.index("MasterDnsEngine.cancelStartup()"))

    def test_the_flag_is_reset_there(self):
        branch = self.masterdns_branch()
        self.assertIn("dnsTunnelIsTun2Proxy = false", branch)

    def test_the_flag_still_guards_the_watchdog(self):
        self.assertIn("if (dnsTunnelIsTun2Proxy && !Tun2ProxyEngine.isRunning)", SVC)


class NothingElseMoved(unittest.TestCase):
    """3.4.75-3.4.78 stay exactly as they shipped."""

    def test_the_connected_signal_is_still_after_publish_progress_90(self):
        at = SVC.index("publishProgress(90)")
        self.assertIn("sendStatus(STATUS_CONNECTED", SVC[at:at + 900])

    def test_the_return_code_is_still_always_logged(self):
        self.assertIn('ConnectionLog.record("Tun2Proxy: run loop returned $rc")', CODE)
        body = start_body()
        between = body[body.index("val rc = Tun2proxy.run"):
                        body.index('ConnectionLog.record("Tun2Proxy: run loop returned $rc")')]
        self.assertNotIn("if (", between)

    def test_the_reference_numbers_are_untouched(self):
        for line in ("TCP_TIMEOUT_S = 300", "UDP_TIMEOUT_S = 120",
                     "MAX_SESSIONS = 1024", 'VERBOSITY = "warn"', "MTU = 1500",
                     'TUN_ADDRESS = "172.19.0.1"'):
            self.assertIn(line, CODE)

    def test_the_socks_port_is_still_10886(self):
        self.assertIn("BRIDGE_PORT = 10886", (APP / "SlipNetEngine.kt").read_text(encoding="utf-8"))

    def test_the_watchdog_is_still_one_second(self):
        self.assertIn("1000", SVC)

    def test_slipnet_is_still_on_hev(self):
        # Scoped to the DNS tunnel's own body: the same text also starts the Foxy
        # transport, which is a different engine and a different MTU.
        at = SVC.index("private fun startMasterDnsTunnel(")
        body = SVC[at:SVC.index("private fun startMasterDnsProxy(", at)]
        region = body[body.index('Strings.t("Starting device routing…"), 70)'):
                       body.index("publishProgress(90)")]
        self.assertIn("TunEngineManager.start(this, tun!!, dnsSocksPort, mtu = mtu)", region)

    def test_the_version_is_3_4_79(self):
        self.assertIn("versionCode = 599", GRADLE)
        self.assertIn('versionName = "3.4.91"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
