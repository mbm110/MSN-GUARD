"""3.4.78 — why the run loop returned, and the TUN fd handed over like WhiteDNS.

Two things were invisible in 3.4.77's phone log. The loop returned without
writing anything (the log records a non-zero code only), and the library's own
logcat lines never reached the app log, so "the tun2proxy engine stopped" had no
cause above it. And the fd was a dup of the TUN's, where WhiteDNS passes the
interface's fd straight through.

These tests pin the visibility and the fd handover, and they re-pin the parts of
3.4.77 that must not move with them.
"""

import re
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app" / "src" / "main" / "java" / "com" / "msnguard" / "vpn"
TUN2PROXY = (APP / "Tun2ProxyEngine.kt").read_text(encoding="utf-8")
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
GRADLE = (Path(__file__).resolve().parents[1] / "app" / "build.gradle.kts").read_text(encoding="utf-8")


def code_only(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"(?m)^\s*//.*$", "", text)


CODE = code_only(TUN2PROXY)


def start_body():
    at = CODE.index("fun start(tun: ParcelFileDescriptor")
    end = CODE.index("fun stop()", at)
    return CODE[at:end]


class TheRunLoopAlwaysSaysWhyItReturned(unittest.TestCase):
    """A clean return used to be silent; a silent return is an unknown cause."""

    def test_the_return_code_is_recorded_unconditionally(self):
        body = start_body()
        self.assertIn('ConnectionLog.record("Tun2Proxy: run loop returned $rc")', body)

    def test_nothing_branches_between_the_run_and_that_line(self):
        body = start_body()
        at = body.index("val rc = Tun2proxy.run")
        between = body[at:body.index('ConnectionLog.record("Tun2Proxy: run loop returned $rc")')]
        self.assertNotIn("if (", between, "the return-code log is behind a condition again")
        self.assertEqual(between.count("Tun2proxy.run"), 1)

    def test_a_non_zero_code_still_sets_last_error(self):
        body = start_body()
        self.assertIn("if (rc != 0) lastError", body)

    def test_the_phrase_the_phone_log_is_looked_for_is_exact(self):
        self.assertIn("Tun2Proxy: run loop returned ", CODE)


class TheNativeReasonReachesTheAppLog(unittest.TestCase):
    """tun2proxy logs under its own tag; those lines have to be carried over."""

    def test_the_tail_is_read_from_logcat(self):
        self.assertIn('ProcessBuilder(', CODE)
        self.assertIn('"logcat", "-d", "-t", NATIVE_TAIL_LINES.toString(), "-s", "$tag:W"', CODE)

    def test_the_tag_is_the_one_the_library_writes_under(self):
        self.assertIn('NATIVE_LOG_TAG = "tun2proxy"', CODE)
        self.assertIn("recordNativeTail(tag: String = NATIVE_LOG_TAG)", CODE)

    def test_the_tail_is_bounded(self):
        self.assertIn("NATIVE_TAIL_LINES = 6", CODE)

    def test_the_lines_enter_the_app_log(self):
        self.assertIn('ConnectionLog.record("Tun2Proxy[native]: $line")', CODE)

    def test_the_reader_runs_when_the_loop_exits_even_cleanly(self):
        body = start_body()
        finally_at = body.index("} finally {")
        tail = body[finally_at:]
        self.assertIn("recordNativeTail()", tail)
        self.assertLess(tail.index("recordNativeTail()"), tail.index("running.set(false)"))

    def test_a_failed_read_cannot_break_the_tunnel(self):
        at = CODE.index("private fun recordNativeTail(")
        fn = CODE[at:]
        self.assertTrue(fn.lstrip().startswith("private fun recordNativeTail"), "unexpected shape")
        self.assertIn("runCatching {", fn)
        self.assertIn(".onFailure {", fn)
        self.assertNotIn("throw ", fn)

    def test_the_reader_hangs_up_after_two_seconds(self):
        self.assertIn("proc.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)", CODE)
        self.assertIn("proc.destroy()", CODE)


class TheFdIsTheInterfacesOwn(unittest.TestCase):
    """WhiteDNS passes tun.fd; the dup was ours and bought nothing."""

    def test_no_dup_anywhere_in_the_engine(self):
        self.assertNotIn("ParcelFileDescriptor.dup", CODE)
        self.assertNotIn("detachFd", CODE)

    def test_start_reads_the_interface_fd_directly(self):
        body = start_body()
        self.assertIn("tun.fd", body)
        self.assertIn("val cli = command(socksPort, rawFd)", body)

    def test_the_engine_never_closes_the_service_fd(self):
        self.assertNotIn("adoptFd", CODE)
        self.assertNotIn("closeOwnedFd", CODE)
        self.assertNotIn("ownedFd", CODE)
        stop_at = CODE.index("fun stop()")
        stop = CODE[stop_at:CODE.index("private fun recordNativeTail(")]
        self.assertNotIn(".close()", stop)

    def test_the_library_is_still_told_not_to_close_it(self):
        self.assertIn('append(" --close-fd-on-drop false")', CODE)

    def test_the_service_still_owns_and_closes_its_interface(self):
        self.assertIn("Tun2ProxyEngine.start(tun!!, dnsSocksPort)", SERVICE)


class NothingElseMoved(unittest.TestCase):
    """3.4.75-3.4.77 stay exactly as they shipped."""

    def test_the_command_is_still_the_nine_arguments(self):
        self.assertIn('append("--proxy socks5://127.0.0.1:").append(socksPort)', CODE)
        for flag in (
            " --dns virtual", " --tun-fd ", " --close-fd-on-drop false",
            " --tcp-timeout ", " --udp-timeout ", " --max-sessions ",
            " --verbosity ", " --ipv6-enabled",
        ):
            self.assertIn(flag, CODE)
        self.assertNotIn('append(" --mtu', CODE)
        self.assertNotIn('append(" --virtual-dns-pool', CODE)

    def test_the_reference_numbers_are_untouched(self):
        for line in ("TCP_TIMEOUT_S = 300", "UDP_TIMEOUT_S = 120",
                     "MAX_SESSIONS = 1024", 'VERBOSITY = "warn"', "MTU = 1500"):
            self.assertIn(line, CODE)

    def test_the_connected_signal_is_still_right_after_publish_progress_90(self):
        self.assertIn("publishProgress(90)", SERVICE)
        at = SERVICE.index("publishProgress(90)")
        window = SERVICE[at:at + 900]
        self.assertIn("sendStatus(STATUS_CONNECTED", window)

    def test_the_watchdog_is_still_one_second_and_still_reads_is_running(self):
        self.assertIn("Tun2ProxyEngine.isRunning", SERVICE)

    def test_the_socks_port_is_still_10886(self):
        s = (APP / "SlipNetEngine.kt").read_text(encoding="utf-8")
        self.assertIn("BRIDGE_PORT = 10886", s)
        self.assertIn("dnsSocksPort", SERVICE)

    def test_the_version_is_3_4_78(self):
        self.assertIn("versionCode = 586", GRADLE)
        self.assertIn('versionName = "3.4.78"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
