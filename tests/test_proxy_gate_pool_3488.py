"""3.4.88: the SOCKS-proxy gate counts the live resolver pool, and the scan line
carries no stage counter.

Field evidence (3.4.87, SOCKS Proxy, device log 05:58:54 -> 06:01:31): the
session was ready on a cache boot — `WD_RESOLVERS active=128 valid=128` and
`Session ready — s0 listener on lo:10808 (startup: logs)` — and the dial still
sat on `Connecting… · Scanning resolvers 392 / 7629 · 1 healthy · 5/5`. Two
separate faults on one line:

  * the gate read `DnsScanProgress.current().healthy`, which the engine's FULL
    background scan rewrites from zero, so 128 cached resolvers were invisible
    and the wait was for 8 healthy out of a ~2% hit rate;
  * `sendStatus(..., 85)` carried the session's 5 connect steps, so the
    Activity appended "· 5/5" to a line that is a measurement, not a stage.

The gate now reads `MasterDnsStats.resolvers()` — the same `WD_RESOLVERS
valid=` number the DNS page's Active/Valid cards show — and the scan line goes
out with `steps = 0`. VPN mode's `startMasterDnsTunnel` is not touched: it never
calls this gate, and the contract below keeps it that way.
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICE = (ROOT / "app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").read_text(encoding="utf-8")
UI = (ROOT / "app/src/main/java/com/msnguard/vpn/MainActivity.kt").read_text(encoding="utf-8")
STATS = (ROOT / "app/src/main/java/com/msnguard/vpn/MasterDnsStats.kt").read_text(encoding="utf-8")
ENGINE = (ROOT / "app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")


def body(source, signature):
    at = source.index(signature)
    opened = source.index("{", source.index(")", at))
    depth = 0
    for cursor in range(opened, len(source)):
        if source[cursor] == "{":
            depth += 1
        elif source[cursor] == "}":
            depth -= 1
            if depth == 0:
                return source[opened:cursor + 1]
    raise AssertionError(f"unbalanced body for {signature}")


GATE = body(SERVICE, "private fun awaitDnsEarlyStart(wanted: Int)")
PROXY = body(SERVICE, "private fun startMasterDnsProxy(")
TUNNEL = body(SERVICE, "private fun startMasterDnsTunnel(")
ROSTER = body(SERVICE, "private fun dnsRosterSize(")
SEND = body(SERVICE, "private fun sendStatus(")
UI_CONNECTING = body(UI, "private fun showConnecting(")


def code_of(text):
    """A function body with its comments removed — prose is not behaviour."""
    out = []
    for line in text.splitlines():
        cut = line.find("//")
        if cut == -1:
            cut = line.find("* ")
            if cut != -1 and line.strip().startswith("*"):
                continue
        out.append(line[:cut] if cut != -1 else line)
    return "\n".join(out)


class TheGateCountsTheLivePool(unittest.TestCase):
    def test_the_counter_is_the_engines_valid_pool(self):
        # Same source the Active/Valid cards read, so the gate and the page can
        # never disagree about what a healthy resolver is.
        self.assertIn("MasterDnsStats.resolvers()", GATE)
        self.assertIn("val poolValid = pool?.valid ?: 0", GATE)

    def test_the_target_is_met_by_the_pool_not_by_the_running_scan(self):
        # The exact 3.4.87 field case: 128 pooled resolvers, 1 from the scan.
        # The pool is tested against the target in its own right, before any
        # condition that mentions the scan's progress.
        self.assertIn("if (target > 0 && (poolValid >= target || scanHealthy >= target)) return", GATE)
        at = GATE.index("poolValid >= target")
        self.assertLess(at, GATE.index("state.done >= state.total"))

    def test_a_cache_boot_does_not_wait_for_the_background_scan(self):
        # Nothing between the pool read and the pass-through may require the
        # scan to have finished: that was the whole 3.4.87 hang.
        head = GATE[:GATE.index("if (target > 0")]
        self.assertNotIn("state.done", head)
        self.assertNotIn("state.total", head)

    def test_the_scan_still_satisfies_the_target(self):
        # An engine that never prints WD_RESOLVERS keeps the 3.4.87 path, so no
        # session that used to connect can hang on the new counter.
        self.assertIn("val scanHealthy = state?.healthy ?: 0", GATE)
        self.assertIn("|| scanHealthy >= target", GATE)

    def test_an_empty_pool_after_a_finished_scan_fails(self):
        finished = GATE[GATE.index("if (state.done >= state.total)") :]
        self.assertIn("if (poolValid >= 1 || scanHealthy >= 1) return", finished)
        self.assertIn('error(Strings.t("Scan finished with no healthy resolvers"))', finished)
        self.assertNotIn("sendStatus(STATUS_CONNECTED", GATE)

    def test_the_pool_is_cleared_for_every_session(self):
        # A previous session's valid pool must not satisfy this one's gate.
        self.assertIn("MasterDnsStats.reset()", ENGINE)


class TheCounterIsTheValidList(unittest.TestCase):
    def test_valid_is_the_wd_resolvers_field(self):
        # `WD_RESOLVERS active=<list> standby=<list> valid=<list>` — the counts
        # are the list lengths, so "valid" is the pool, never a scan figure.
        self.assertIn('WD_RESOLVERS\\s+active=(\\S*)\\s+standby=(\\S*)\\s+valid=(\\S*)', STATS)
        self.assertIn("valid = count(m.groupValues[3])", STATS)
        self.assertIn("active = count(m.groupValues[1])", STATS)


class TheTargetStaysCappedByTheList(unittest.TestCase):
    def test_eight_or_the_roster_whichever_is_smaller(self):
        # 3.4.90: the target is the user's "Healthy resolvers before connect"
        # instead of a constant, and is still capped by the roster.
        self.assertIn("minOf(wanted, total)", SERVICE)
        self.assertIn("dnsEarlyStartTarget(dnsRosterSize(state, pool), wanted)", GATE)

    def test_the_roster_comes_from_the_scan_or_the_pool(self):
        self.assertIn("if (state != null && state.total > 0) return state.total", ROSTER)
        self.assertIn("return pool.active + pool.standby + pool.valid", ROSTER)

    def test_no_roster_means_no_target(self):
        self.assertIn("if (pool == null) return 0", ROSTER)
        self.assertIn("if (total <= 0) 0 else", SERVICE)


class TheScanLineHasNoStageCounter(unittest.TestCase):
    def test_the_service_sends_the_scan_line_with_zero_steps(self):
        self.assertIn("sendStatus(STATUS_CONNECTING, line, 85, steps = 0)", GATE)

    def test_send_status_honours_the_override(self):
        self.assertIn("private fun sendStatus(status: String, detail: String? = null, progress: Int = -1, steps: Int = -1)", SERVICE)
        self.assertIn("if (steps >= 0) steps else connectStepsTotal", SEND)

    def test_the_activity_appends_a_counter_only_above_zero(self):
        self.assertIn("if (steps > 0 && progress in 1..100)", UI_CONNECTING)
        counter = UI_CONNECTING[UI_CONNECTING.index("if (steps > 0") :]
        counter = counter[: counter.index("} else {")]
        self.assertIn('"$base · ${step.coerceIn(1, steps)}/$steps"', counter)

    def test_the_line_itself_is_the_vpn_mode_line(self):
        # Same label, same template as the ticker paints, so the two modes show
        # one line, not two.
        self.assertIn('Strings.t("Scanning resolvers %s / %s · %s healthy")', GATE)
        self.assertIn('Strings.t("Scanning resolvers %s / %s · %s healthy")', UI)


class VpnModeIsUntouched(unittest.TestCase):
    def test_the_tunnel_path_never_calls_the_gate(self):
        self.assertNotIn("awaitDnsEarlyStart", TUNNEL)

    def test_only_the_proxy_path_waits_on_it(self):
        calls = [
            line for line in SERVICE.splitlines()
            if "awaitDnsEarlyStart(" in line and "private fun" not in line
        ]
        self.assertEqual(calls, ["        if (!slipnet) awaitDnsEarlyStart(config.healthyResolvers)"])


class TheGateHasNoDeadline(unittest.TestCase):
    def test_the_only_wait_is_the_poll_cadence(self):
        for forbidden in ("elapsedRealtime", "deadline", "System.currentTimeMillis", "BUDGET"):
            self.assertNotIn(forbidden, code_of(GATE), f"{forbidden} is a deadline in disguise")
        self.assertIn("SystemClock.sleep(DNS_SCAN_GATE_POLL_MS)", GATE)


class TheVersion(unittest.TestCase):
    def test_the_pair(self):
        self.assertIn("versionCode = 600", GRADLE)
        self.assertIn('versionName = "3.4.92"', GRADLE)


if __name__ == "__main__":
    unittest.main()
