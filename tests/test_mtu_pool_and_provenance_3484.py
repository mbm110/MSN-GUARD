"""3.4.84 — the pool rules, both scans' parallelism, and the import changes.

The field logs behind this release (3.4.82 / 3.4.83):

    📏 Synced MTU — upload 125 / download 320        (every 60 s, every connect)
    WD_PROGRESS completed=362 total=7629 valid=3 rejected=359
    WD_RESOLVERS active=64 → 3 → 90 → 4             (363 disables, 294 re-enables)

Three facts, one cause each: the session ran at the MINIMUM MTU of the pool (one
320-byte resolver pinned every connect), the boot tested only the 128 cached
resolvers (the roster had been replaced by the cache), and the active pool was
allowed to fall to 3 before anything brought it back.

What this file pins, and where:

  1. MTU per resolver, with the cohort rule for the one number the server needs
     (engine/internal/client/{mtu_pool,resolver_runtime_state,mtu,resolver_health,
     async_runtime}.go).
  2. One "Parallel MTU tests" value reaching BOTH scans, and no fixed 32 left in
     the base or in the engine's own default.
  3. A floor of 8 active resolvers with recheck-advance + rescan compensation.
  4. A cached boot that keeps the whole roster and scans it in the background.
  5. The two 3.4.35 timeouts, restored.

Each rule also has a Go test in engine/internal/client/mtu_pool_test.go; this file
pins the wiring, the TOML and the constants those tests depend on.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENG = (ROOT / "app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt").read_text(encoding="utf-8")
TUNING = (ROOT / "app/src/main/java/com/msnguard/vpn/MasterDnsTuning.kt").read_text(encoding="utf-8")
BASE = (ROOT / "app/src/main/assets/masterdns_tuning_base.toml").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")

ENGINE = ROOT / "engine/internal/client"
POOL = (ENGINE / "mtu_pool.go").read_text(encoding="utf-8")
POOL_TEST = (ENGINE / "mtu_pool_test.go").read_text(encoding="utf-8")
MTU = (ENGINE / "mtu.go").read_text(encoding="utf-8")
RUNTIME = (ENGINE / "resolver_runtime_state.go").read_text(encoding="utf-8")
HEALTH = (ENGINE / "resolver_health.go").read_text(encoding="utf-8")
ASYNC = (ENGINE / "async_runtime.go").read_text(encoding="utf-8")
CLIENT = (ENGINE / "client.go").read_text(encoding="utf-8")
CONFIG = (ROOT / "engine/internal/config/client.go").read_text(encoding="utf-8")


# --- 1: MTU per resolver, cohort rule for the session's one download number -----

def test_the_cohort_rule_is_the_only_session_mtu_rule():
    # Eight is the engine's own early-start cohort: max(uploadSetup,
    # downloadSetup) = max(4, 8). The floor constant must BE that number.
    assert "const poolActiveFloor = 8" in POOL
    assert "func choosePoolMTU(conns []Connection, need int, download bool) int" in POOL
    assert "return values[need-1]" in POOL, "the cohort rule is 'the need-th highest'"
    assert "sort.Sort(sort.Reverse(sort.IntSlice(values)))" in POOL


def test_finalize_takes_the_cohort_instead_of_the_minimum():
    assert "uploadMTU := choosePoolMTU(valid, 1, false)" in RUNTIME
    assert "downloadMTU := choosePoolMTU(valid, need, true)" in RUNTIME
    # The old rule — return the pool's minimum — must be gone from this path.
    assert "minUpload, minDownload, minUploadChars := summarizeValidMTUConnections" not in RUNTIME
    # Bounds the request names: the probes already reject below MIN_DOWNLOAD_MTU and
    # never measure above MAX_DOWNLOAD_MTU, so the cohort value lands inside
    # [320, 4000] by construction. Pin the bounds the probe uses.
    assert "MIN_DOWNLOAD_MTU = 320" in BASE
    assert "MAX_DOWNLOAD_MTU = 4000" in BASE
    assert "c.cfg.MinDownloadMTU" in MTU and "c.cfg.MaxDownloadMTU" in MTU


def test_a_fragment_is_only_offered_to_a_resolver_that_measured_it():
    assert "func (c *Client) resolverCanCarryPayload(conn Connection, payloadLen int) bool" in POOL
    at = ASYNC.index("for _, resolverConn := range task.conns {")
    assert "c.resolverCanCarryPayload(resolverConn, len(task.payload))" in ASYNC[at:at + 600]


def test_the_background_gate_judges_each_resolver_by_itself():
    at = MTU.index("func (c *Client) shouldActivateBackgroundMTUConnection")
    body = MTU[at:at + 900]
    assert "conn.UploadMTUBytes > 0 && conn.DownloadMTUBytes > 0" in body
    assert "c.syncedUploadMTU" not in body, "the session value is back in the pool gate"


def test_rechecks_probe_at_the_resolvers_own_mtu_and_restore_it():
    at = HEALTH.index("func (c *Client) recheckResolverConnection")
    body = HEALTH[at:HEALTH.index("func (c *Client) applyRecheckedResolverMTU")]
    assert "uploadMTU := conn.UploadMTUBytes" in body
    assert "downloadMTU := conn.DownloadMTUBytes" in body
    assert "c.sendUploadMTUProbe(ctx, conn, transport, uploadMTU" in body
    assert "c.sendDownloadMTUProbe(ctx, conn, transport, downloadMTU, uploadMTU" in body
    # …and reactivation keeps its own numbers instead of stamping the session pair.
    at = HEALTH.index("func (c *Client) applyRecheckedResolverMTU")
    body = HEALTH[at:at + 1600]
    assert "conn.UploadMTUBytes > 0" in body and "conn.DownloadMTUBytes > 0" in body
    assert "c.balancer.SetConnectionMTU(serverKey, uploadMTU, uploadChars, downloadMTU)" in body


def test_the_go_tests_cover_the_cohort_and_the_routing():
    # The rule, in the engine's own test: eight capable resolvers decide, a
    # minority does not, and a big fragment never goes to the small resolver.
    assert "func TestDownloadMTUIsTheHighestSizeEightResolversSupport" in POOL_TEST
    assert "choosePoolMTU(conns, 8, true); got != 4000" in POOL_TEST
    assert "choosePoolMTU(conns[:9], 8, true); got != 512" in POOL_TEST
    assert "func TestFragmentationAndRoutingFollowEachResolversOwnMTU" in POOL_TEST
    assert "fragmentPayload(payload, big.UploadMTUBytes)" in POOL_TEST
    # The mutation the request asks for: put the single MIN back and the cohort
    # test goes red, because 320 is not what it asserts.
    assert "320" in POOL_TEST and "want 4000" in POOL_TEST


# --- 2: one parallelism value, both scans, no fixed 32 ------------------------

def test_the_user_value_reaches_both_scans():
    assert 'const val MTU_PARALLELISM_LOGS_KEY = "MTU_TEST_PARALLELISM_LOGS"' in TUNING
    at = TUNING.index("fun render(fields: List<Field>, user: Map<String, String>, mtuParallelism: Int): String")
    body = TUNING[at:TUNING.index("private fun sameValue")]
    assert 'lines.add("$MTU_PARALLELISM_KEY = $mtuParallelism")' in body
    assert 'lines.add("$MTU_PARALLELISM_LOGS_KEY = $mtuParallelism")' in body
    # The editor field and its default are untouched.
    assert "const val DEFAULT_MTU_PARALLELISM = 50" in TUNING


def test_no_fixed_32_for_logs_anywhere():
    assert not re.findall(r"(?m)^MTU_TEST_PARALLELISM_LOGS\s*=", BASE), \
        "the base still assigns the logs parallelism"
    assert "MTUTestParallelismLogs:                32" not in CONFIG
    assert "defaultIntBelow(cfg.MTUTestParallelismLogs, 1, 32)" not in CONFIG
    assert "MTUTestParallelismLogs:                50" in CONFIG
    # The engine keeps no upper clamp on this key: any value the user sets lands.
    assert "cfg.MTUTestParallelism = cfg.MTUTestParallelismLogs" in CONFIG


# --- 3: the active floor and its compensation --------------------------------

def test_the_floor_and_its_two_compensations():
    assert "const poolActiveFloor = 8" in POOL
    assert "if c.balancer.ValidCount() >= poolActiveFloor" in POOL
    assert "c.advanceResolverRechecks(now)" in POOL
    assert "go c.scanRosterInBackground(ctx, true)" in POOL
    assert "const poolCompensationCooldown = 45 * time.Second" in POOL
    # Hooked into the health loop, before the recheck batch it advances.
    at = HEALTH.index("func (c *Client) runResolverHealthLoop")
    body = HEALTH[at:HEALTH.index("func (c *Client) nextResolverHealthWait")]
    assert body.index("c.compensateLowPool(ctx, now)") < body.index("c.runResolverRecheckBatch(ctx, now)")
    # It never stops the tunnel: no session/stream teardown in this path.
    at = POOL.index("func (c *Client) compensateLowPool")
    body = POOL[at:POOL.index("func (c *Client) runMTUProbeWorkers")]
    for forbidden in ("StopAsyncRuntime", "cancel()", "sessionReady = false"):
        assert forbidden not in body, forbidden


def test_the_floor_has_a_go_test():
    assert "func TestLowPoolAdvancesRechecksAndStartsAScan" in POOL_TEST
    assert "func TestHealthyPoolIsNotRescanned" in POOL_TEST


# --- 4: the whole roster, in the background ----------------------------------

def test_a_cached_boot_keeps_the_whole_roster():
    # The cache must PRE-FILL the roster, not replace it — that replacement is
    # what made the field log's total=128 a complete scan of a truncated list.
    assert "overrides.Resolvers = resolvers" not in CLIENT
    at = CLIENT.index("func BootstrapFromLogs")
    body = CLIENT[at:CLIENT.index("// buildResolverCacheMTULookup")]
    assert "c.connectionsHavePreknownMTU = true" in body
    assert "conn.UploadMTUBytes = e.UploadMTU" in body, "the cache no longer pre-fills"


def test_a_short_cache_skips_the_fast_start_and_a_full_one_scans_behind():
    at = MTU.index("func (c *Client) applyPreknownMTUsFromLog")
    body = MTU[at:MTU.index("func (c *Client) encodedCharsForPacketPayload")]
    assert "target := c.initialMTUEarlyStartTarget(len(c.connections))" in body
    assert "if len(validConns) < target {" in body
    assert "return c.RunInitialMTUTests(ctx)" in body, "a thin cache must scan the roster now"
    assert "go c.scanRosterInBackground(ctx, c.logBasedMTUVerify)" in body
    # The progress line's total is the whole roster, not the cached subset.
    assert "c.logMTUProgress(counters, len(c.connections))" in POOL


def test_the_cached_boot_no_longer_depends_on_log_based_mtu_verify():
    at = CLIENT.index("if !c.successMTUChecks {")
    body = CLIENT[at:at + 2200]
    assert "if c.connectionsHavePreknownMTU {" in body
    assert "c.connectionsHavePreknownMTU && !c.logBasedMTUVerify" not in body, \
        "LOG_BASED_MTU_VERIFY still decides whether the cache is used at all"


# --- 5: the two 3.4.35 values ------------------------------------------------

def test_the_two_timeouts_are_3_4_35s():
    assert "AUTO_DISABLE_TIMEOUT_WINDOW_SECONDS = 30.0" in BASE
    assert "LOCAL_HANDSHAKE_TIMEOUT_SECONDS = 30.0" in BASE
    assert "AUTO_DISABLE_TIMEOUT_WINDOW_SECONDS = 20.0" not in BASE
    assert "LOCAL_HANDSHAKE_TIMEOUT_SECONDS = 5.0" not in BASE


# --- the version, and the engine that now travels with the repo --------------

def test_the_version_and_the_vendored_engine():
    assert "versionCode = 601" in GRADLE
    assert 'versionName = "3.4.93"' in GRADLE
    assert (ROOT / "engine/VENDORED.md").is_file()
    assert "74385bc9854d4f4aab9cb7d78dc8c90de75860bd" in (ROOT / "engine/VENDORED.md").read_text(encoding="utf-8")
    wf = (ROOT / ".github/workflows/masterdns-binary.yml").read_text(encoding="utf-8")
    assert "cd engine" in wf
    assert "git clone" not in wf
    # The Go tests run before the binary is built.
    assert "go test ./internal/client/" in wf


if __name__ == "__main__":
    # Plain functions, run in definition order — every one of them is an
    # assertion about the shipped source, so "nothing raised" is the verdict.
    checks = [value for name, value in sorted(globals().items())
              if name.startswith("test_") and callable(value)]
    for check in checks:
        check()
    print(f"{len(checks)} contract checks passed")
