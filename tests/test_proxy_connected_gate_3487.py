"""3.4.87: proxy mode does not say Connected over an empty resolver pool.

Field evidence (3.4.86, device): 31 s after a proxy-mode DNS connect the MAIN
screen read "Connected · Scanning resolvers 177 / 7629 · 0 healthy". The engine
binds its SOCKS listener before it has a single healthy resolver, so
`awaitTcpListener` — a 300 ms TCP accept — proved only that a port was open. The
service sent STATUS_CONNECTED on that accept, which is why the dial went green
over a pool that could not carry a packet.

The gate added here reads the engine's own early-start target: 8 healthy for the
built-in roster, capped at the roster's own size for a custom list. It has no
deadline (3.4.83 removed the last one); the wait ends when the target is
reached, when the scan finishes with at least one healthy, when the scan
finishes with none (a failure, never Connected), when the engine dies, or when
the user cancels.

3.4.88 re-pointed WHICH counter satisfies that target — the engine's live valid
pool plus the scan — so the assertions below name the 3.4.88 form of the same
two rules; the pool-counting contract itself lives in
`test_proxy_gate_pool_3488.py`.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICE = (ROOT / "app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").read_text(encoding="utf-8")
UI = (ROOT / "app/src/main/java/com/msnguard/vpn/MainActivity.kt").read_text(encoding="utf-8")
STRINGS = (ROOT / "app/src/main/java/com/msnguard/vpn/Strings.kt").read_text(encoding="utf-8")
RU = (ROOT / "app/src/main/java/com/msnguard/vpn/RussianStrings.kt").read_text(encoding="utf-8")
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


PROXY = body(SERVICE, "private fun startMasterDnsProxy(")
GATE = body(SERVICE, "private fun awaitDnsEarlyStart(wanted: Int)")
def expression(source, signature):
    """The single expression an expression-bodied function returns."""
    at = source.index(signature)
    rest = source[at:]
    line = rest.split("\n")
    return line[1].strip() if "=" in line[0] and "{" not in line[0] else ""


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


TARGET = expression(SERVICE, "private fun dnsEarlyStartTarget(")


class TheProxyWaitsForHealthyResolvers(unittest.TestCase):
    def test_the_gate_runs_before_the_connected_signal(self):
        self.assertIn("awaitDnsEarlyStart(config.healthyResolvers)", PROXY)
        self.assertLess(PROXY.index("awaitDnsEarlyStart(config.healthyResolvers)"), PROXY.index("connected.set(true)"))
        self.assertLess(PROXY.index("awaitDnsEarlyStart(config.healthyResolvers)"), PROXY.index("sendStatus(STATUS_CONNECTED"))

    def test_the_gate_comes_after_the_listener_accept(self):
        # The accept is still the proof that the port exists; it is no longer
        # the proof that the session works.
        self.assertLess(PROXY.index("awaitTcpListener(host, port)"), PROXY.index("awaitDnsEarlyStart(config.healthyResolvers)"))

    def test_a_connect_that_never_connected_never_says_connected(self):
        # Only the gate's own pass-through reaches the Connected lines: they are
        # all below the call, and nothing between them can skip it.
        between = PROXY[PROXY.index("awaitDnsEarlyStart(config.healthyResolvers)"):PROXY.index("connected.set(true)")]
        self.assertNotIn("return", between)

    def test_slipnet_keeps_its_own_readiness(self):
        # SlipNet's bridge is the product on that path and its scan is a display
        # scan; gating it on healthy counts would hang connects that work today.
        self.assertIn("if (!slipnet) awaitDnsEarlyStart(config.healthyResolvers)", PROXY)


class TheTargetIsTheUsers(unittest.TestCase):
    # 3.4.90: the fixed 8 became the "Healthy resolvers before connect" setting
    # (8, 32 or 40). The gate now takes the number instead of reading a
    # constant, and the default moved to MasterDnsConfigs, whose value is still
    # the engine's own derivation — see test_healthy_resolvers_3490.py.

    def test_the_target_is_the_configured_number(self):
        self.assertIn("minOf(wanted, total)", TARGET)
        self.assertNotIn("DNS_EARLY_START_RESOLVERS", SERVICE)

    def test_a_short_roster_caps_the_target(self):
        # Two resolvers target two, one targets one — and a roster with no size
        # yet targets nothing, which the gate can never satisfy.
        self.assertEqual(TARGET, "if (total <= 0) 0 else minOf(wanted, total)")

    def test_the_default_is_still_eight(self):
        configs = (ROOT / "app/src/main/java/com/msnguard/vpn/MasterDnsConfigs.kt").read_text(encoding="utf-8")
        self.assertIn("const val HEALTHY_RESOLVERS_DEFAULT = 8", configs)

    def test_the_number_matches_the_engine_floor(self):
        pool = (ROOT / "engine/internal/client/mtu_pool.go").read_text(encoding="utf-8")
        self.assertRegex(pool, r"poolActiveFloor\s*=\s*8")


class TheWaysOut(unittest.TestCase):
    def test_reaching_the_target_connects(self):
        # 3.4.88: either the engine's live valid pool or the running scan
        # satisfies the target — the pool is what a cache boot already has.
        self.assertIn("if (target > 0 && (poolValid >= target || scanHealthy >= target)) return", GATE)

    def test_a_finished_scan_with_one_healthy_connects(self):
        self.assertIn("if (state.done >= state.total)", GATE)
        # 3.4.88: one valid resolver in the live pool OR one healthy in the
        # finished scan is enough; the failure case is both empty.
        self.assertIn("if (poolValid >= 1 || scanHealthy >= 1) return", GATE)

    def test_a_finished_scan_with_none_fails(self):
        finished = GATE[GATE.index("if (state.done >= state.total)"):]
        self.assertIn("error(Strings.t(\"Scan finished with no healthy resolvers\"))", finished)
        # The failure is raised, so the Connected lines below the gate are never
        # reached on this path.
        self.assertNotIn("sendStatus(STATUS_CONNECTED", GATE)

    def test_a_dead_engine_does_not_wait_forever(self):
        self.assertIn("if (!MasterDnsEngine.isRunning)", GATE)
        self.assertIn("error(\"The DNS engine stopped before a healthy resolver was found\")", GATE)

    def test_a_cancelled_connect_leaves_quietly(self):
        self.assertIn("if (stopRequested.get() || userInitiatedStop.get()) return", GATE)


class NoDeadlineWasInvented(unittest.TestCase):
    def test_the_gate_has_no_time_budget(self):
        for forbidden in ("elapsedRealtime", "deadline", "System.currentTimeMillis", "BUDGET"):
            self.assertNotIn(forbidden, code_of(GATE), f"{forbidden} is a deadline in disguise")

    def test_the_only_constant_is_a_poll_cadence(self):
        self.assertIn("DNS_SCAN_GATE_POLL_MS = 200L", SERVICE)
        self.assertIn("SystemClock.sleep(DNS_SCAN_GATE_POLL_MS)", GATE)
        self.assertRegex(SERVICE, r"DNS_SCAN_GATE_POLL_MS\s*=\s*\d+L")


class TheWaitIsVisible(unittest.TestCase):
    def test_the_service_forwards_the_scan_line(self):
        self.assertIn('Strings.t("Scanning resolvers %s / %s · %s healthy")', GATE)
        self.assertIn('Strings.t("Connecting…")', GATE)
        # 3.4.88: steps = 0 — the scan line carries no "· n/N" stage counter.
        self.assertIn("sendStatus(STATUS_CONNECTING, line, 85, steps = 0)", GATE)

    def test_the_activity_labels_the_wait_connecting(self):
        # dnsScanLabel() must say Connecting while this gate waits; the only
        # other label it can pick is Verifying, which belongs to the data-plane
        # gate that runs after Connected.
        label = UI[UI.index("private fun dnsScanLabel()"):]
        label = label[:label.index("private fun dnsScanFinished")]
        self.assertIn('else -> Strings.t("Connecting…")', label)

    def test_the_activity_starts_the_ticker_while_connecting(self):
        at = UI.index("MsnGuardVpnService.STATUS_CONNECTING -> {")
        block = UI[at:UI.index("MsnGuardVpnService.STATUS_STARTING", at)]
        self.assertIn("if (TunnelStatus.isProxyMode && isDnsSession()) startDnsScanTicker()", block)

    def test_the_ticker_paints_during_connecting_in_proxy_mode(self):
        # The proxy branch is for CONNECTED only; CONNECTING falls through to the
        # ordinary branch, which paints while Connecting.
        self.assertIn("visualState == OrbitDialView.State.CONNECTED", UI[UI.index("val proxyScan ="):][:200])


class TheStringsExist(unittest.TestCase):
    KEY = "Scan finished with no healthy resolvers"

    def test_english_persian_chinese(self):
        block = STRINGS[STRINGS.index(f'"{self.KEY}" to Triple('):]
        block = block[:block.index("),") + 2]
        self.assertIn(f'"{self.KEY}"', block)
        self.assertIn("ریزالور سالمی پیدا نشد", block)
        self.assertIn("未找到可用解析器", block)

    def test_russian(self):
        self.assertIn(f'"{self.KEY}" to', RU)
        self.assertIn("Рабочих резолверов не найдено", RU)


class TheVersion(unittest.TestCase):
    def test_the_pair(self):
        self.assertIn("versionCode = 601", GRADLE)
        self.assertIn('versionName = "3.4.93"', GRADLE)


if __name__ == "__main__":
    unittest.main()
