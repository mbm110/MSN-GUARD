"""3.4.84 — the scan's progress numbers are emitted under one lock.

The 3.4.84 APK build failed on

    SlipNetResolverScanTest > progress_reports_probed_alive_and_healthy FAILED
    java.lang.AssertionError at SlipNetResolverScanTest.kt:205

and the cause was in the production code, not the test: phase 1 read
`probed.incrementAndGet()` and then `aliveCount` as two independent steps, so
the probe that made `probed` reach the total could be the first of its batch to
count itself alive — no callback ever carried (probed=2, alive=2). Phase 2 had
the same split between `healthyCount` and its emission, so the last callback
could say "1 healthy" while the scan had found 2.

The fix is one lock around "update the counters, build the snapshot, emit it",
in both phases. These checks pin that shape, because the race is invisible in a
green run — that is exactly what made it a build blocker nobody could reproduce.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCAN = (ROOT / "app/src/main/java/com/msnguard/vpn/SlipNetResolverScan.kt").read_text(encoding="utf-8")
TEST = (ROOT / "app/src/test/java/com/msnguard/vpn/SlipNetResolverScanTest.kt").read_text(encoding="utf-8")


def test_one_lock_covers_every_counter_and_its_emission():
    assert "val progressLock = Any()" in SCAN
    # Phase 1: increment, alive bookkeeping, snapshot and emit are one step.
    phase1 = SCAN[SCAN.index("// ---- Phase 1"):SCAN.index("// ---- Phase 2")]
    body = phase1[phase1.index("pool.submit {"):]
    locked = body[body.index("synchronized(progressLock) {"):]
    locked = locked[:locked.index("\n                    }")]
    for step in ("scanned.add(target.token)", "probed.incrementAndGet()",
                 "aliveCount.incrementAndGet()", "alive.add(target)", "onProgress(progress)"):
        assert step in locked, step
    # Nothing counter-related is left outside it.
    outside = body[:body.index("synchronized(progressLock) {")]
    assert "incrementAndGet" not in outside


def test_phase_two_emits_inside_the_same_lock():
    phase2 = SCAN[SCAN.index("// ---- Phase 2"):]
    locked = phase2[phase2.index("synchronized(progressLock) {"):]
    locked = locked[:locked.index("\n                    }")]
    for step in ("scanned.add(target.token)", "healthyCount.incrementAndGet()",
                 "phase2Finished.incrementAndGet()", "onProgress("):
        assert step in locked, step


def test_the_network_probe_stays_outside_the_lock():
    # The lock may not serialise the DNS probes — that would turn a 50-thread
    # phase-1 pool into a queue.
    phase1 = SCAN[SCAN.index("// ---- Phase 1"):SCAN.index("// ---- Phase 2")]
    before = phase1[:phase1.index("synchronized(progressLock) {")]
    assert "isAlive(transportOf(target), domain, random)" in before
    phase2 = SCAN[SCAN.index("// ---- Phase 2"):]
    before2 = phase2[:phase2.index("synchronized(progressLock) {")]
    assert "tunnelChecks(transportOf(target), domain, querySize, random)" in before2


def test_the_phase_two_semantics_the_older_test_relies_on_are_kept():
    # alive still falls by one per verdict and settled still climbs in both
    # phases — the 3.4.66 test asserts both.
    assert "alive = (aliveCount.get() - finished).coerceAtLeast(0)" in SCAN
    assert "val finished = phase2Finished.incrementAndGet()" in SCAN
    assert "settled = scanned.size" in SCAN
    # The assertions that failed and the ones that must keep holding.
    assert "it.probed == 2 && it.total == 2 && it.alive == 2" in TEST
    assert "seen.last().healthy == 2" in TEST


if __name__ == "__main__":
    checks = [value for name, value in sorted(globals().items())
              if name.startswith("test_") and callable(value)]
    for check in checks:
        check()
    print(f"{len(checks)} contract checks passed")
