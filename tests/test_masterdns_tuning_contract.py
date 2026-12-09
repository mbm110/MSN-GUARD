"""3.4.34: MasterDNS tuning rides the StormDNS fork's schema.

The user's DNS-client settings list (captured from a rival client, method
mined not copied) maps
to StormDNS's client schema — the MasterDnsVPN fork that splits
upload/download packet duplication and adds the TX channel, the resolver
UDP pool, queue capacities, the DNS fragment store, the ping watchdog and a
separate logs-phase MTU scan. This contract pins: the tuning base carries
those keys with the user's values, stock-only keys are gone, identity keys
stay outside the base, TOML ordering is identity -> tuning -> advanced, the
provenance names the fork, and the binary workflow pins the same commit.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
ENGINE = (ROOT / "app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt").read_text()
BASE = (ROOT / "app/src/main/assets/masterdns_tuning_base.toml").read_text()
PROV = (ROOT / "app/src/main/jniLibs/MASTERDNS_PROVENANCE.txt").read_text()

# 1) the decisive knobs — the user's values on StormDNS keys
for needle in (
    "MTU_TEST_PARALLELISM_RESOLVERS = 50",
    "MTU_TEST_RETRIES_RESOLVERS = 3",
    "MTU_TEST_TIMEOUT_RESOLVERS = 1.5",
    "MTU_TEST_RETRIES_LOGS = 3",
    "MTU_TEST_TIMEOUT_LOGS = 1.5",
    "MAX_DOWNLOAD_MTU = 4000",
    "MAX_UPLOAD_MTU = 200",
    "MIN_UPLOAD_MTU = 120",
    "MIN_DOWNLOAD_MTU = 320",
    "RESOLVER_BALANCING_STRATEGY = 3",
    "UPLOAD_PACKET_DUPLICATION_COUNT = 4",
    "DOWNLOAD_PACKET_DUPLICATION_COUNT = 8",
    "UPLOAD_COMPRESSION_TYPE = 3",
    "DOWNLOAD_COMPRESSION_TYPE = 3",
    "TUNNEL_PROCESS_WORKERS = 4",
    "TUNNEL_PACKET_TIMEOUT_SECONDS = 4.0",
    "DISPATCHER_IDLE_POLL_INTERVAL_SECONDS = 0.03",
    "RX_CHANNEL_SIZE = 1024",
    "TX_CHANNEL_SIZE = 1024",
    "RESOLVER_UDP_CONNECTION_POOL_SIZE = 128",
    "STREAM_QUEUE_INITIAL_CAPACITY = 256",
    "ORPHAN_QUEUE_INITIAL_CAPACITY = 128",
    "DNS_RESPONSE_FRAGMENT_STORE_CAPACITY = 512",
    "PING_WATCHDOG_TIMEOUT_SECONDS = 60.0",
):
    assert needle in BASE, f"tuning base lost: {needle}"

# 1b) field log 8: STARTUP_MODE must exist ONLY in the identity block.
#     Burnt TOML rejects duplicate keys — a copy in the base made the whole
#     config unparseable and the engine died at startup with the fork's
#     interactive prompt.
base_startup = re.findall(r"(?m)^STARTUP_MODE = ", BASE)
assert not base_startup, "STARTUP_MODE duplicated in the tuning base (field log 8)"

# 2) stock-only keys must NOT remain (they do nothing on the StormDNS schema
#    and only mislead) — duplication was split, the MTU scan was split.
#    Match the line START so the check does not false-fire on the split keys
#    (UPLOAD_PACKET_... contains PACKET_DUPLICATION_COUNT as a substring).
for stale in ("PACKET_DUPLICATION_COUNT =", "MTU_TEST_PARALLELISM =",
              "MTU_TEST_RETRIES =", "MTU_TEST_TIMEOUT ="):
    assert not re.search(rf"(?m)^{re.escape(stale)}", BASE), \
        f"stock-only key still in the StormDNS base: {stale}"

# 3) identity keys never live in the base (the app prepends its own)
for owned in ("DOMAINS =", "ENCRYPTION_KEY =", "LISTEN_PORT =", "SOCKS5_AUTH ="):
    assert owned not in BASE, f"identity key leaked into the tuning base: {owned}"

# 4) no duplicate keys (last-one-wins would silently mask earlier values)
keys = re.findall(r"(?m)^([A-Z_0-9]+) =", BASE)
dupes = sorted({k for k in keys if keys.count(k) > 1})
assert not dupes, f"duplicate tuning keys: {dupes}"

# 5) the start path loads the asset and pins STARTUP_MODE as identity.
#    3.4.35: the pin is DYNAMIC — "logs" (fast start from the last session's
#    proven resolvers) when a fresh cache exists, "resolvers" (full scan)
#    otherwise. That is the user's requested scan behavior, expressed in the
#    engine's own mechanism.
assert 'assets.open("masterdns_tuning_base.toml")' in ENGINE, \
    "engine no longer reads the tuning base asset"
assert "hasFreshResolverCache(root)" in ENGINE, \
    "engine lost the fresh-cache check that picks the startup mode"
#    3.4.81: the boot is always "resolvers"; the fresh cache is the FALLBACK
#    attempt after 60 s, not the default.
assert "STARTUP_RESOLVERS = \"resolvers\"" in ENGINE, \
    "the full-scan mode constant is gone"
assert "attempt(firstMode, whatFor(firstMode))" in ENGINE, \
    "the connect no longer boots from the mode the freshness rule chose"
assert "val firstMode = if (freshCache) STARTUP_LOGS else STARTUP_RESOLVERS" in ENGINE, \
    "the boot stopped being dynamic again (3.4.82 work 1)"
assert '"STARTUP_MODE",' in ENGINE, \
    "STARTUP_MODE left the reserved-key set — user TOML could flip the fork into interactive mode"
assert "LOG_TO_FILE = true" in BASE, \
    "engine no longer writes the resolver cache the fast start reads"

# 6) ordering: identity block, then tuning base, then advanced override
BS = chr(92)  # the TOML line is written with escaped quotes
identity = ENGINE.index('appendLine("STARTUP_MODE = ' + BS + '"$startupMode' + BS + '"")')
# 3.4.46: Cotten keys join the override set. 3.4.64: the scan-only block joins
# it too, so no key is ever defined twice in the scan's TOML. 3.4.75: the four
# override sources are joined and filtered in ONE pass — the base is stripped of
# every key the app writes, and the override text is emitted afterwards.
tuned = ENGINE.index('append(mergeTuningBase(tuningBase, listOf(advanced, cottenBlock, scanBlock, logOverride).joinToString("' + BS + 'n")))')
adv = ENGINE.index("append(advanced)", tuned)
scan_last = ENGINE.index("append(scanBlock)", adv)
assert "fun mergeTuningBase(" in ENGINE, "duplicate-key guard (mergeTuningBase) is gone"
assert identity < tuned < adv < scan_last, "TOML section order broke: identity, merged base, advanced, scan block"

# 7) provenance names the StormDNS fork and the pinned commit
assert "iampedii/StormDNS" in PROV, "provenance does not name the StormDNS fork"
assert "74385bc9854d4f4aab9cb7d78dc8c90de75860bd" in PROV, "provenance lost the pinned commit"

# 8) the binary is built from the VENDORED tree, at that same commit.
#    3.4.84 forked the engine, so the workflow no longer clones upstream: the
#    exact source of the shipped binary is the source in `engine/`, and the note
#    that records what the fork changed must carry the pin.
WF = (ROOT / ".github/workflows/masterdns-binary.yml").read_text()
assert "cd engine" in WF, "binary workflow no longer builds the vendored engine"
assert "git clone" not in WF, "binary workflow still clones upstream"
VENDORED = (ROOT / "engine/VENDORED.md").read_text()
assert "74385bc9854d4f4aab9cb7d78dc8c90de75860bd" in VENDORED, \
    "engine/VENDORED.md lost the pinned commit"

# 9) the WARP poller must not fabricate zeros while MasterDNS runs
SERVICE = (ROOT / "app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").read_text()
warp_poll = SERVICE.split("fun startWarpTrafficPolling", 1)[1]
lantern_guard = warp_poll.index("if (LanternEngine.isRunning) return@scheduleAtFixedRate")
mdns_guard = warp_poll.index("if (MasterDnsEngine.isRunning || SlipNetEngine.isRunning) return@scheduleAtFixedRate")
assert lantern_guard < mdns_guard, "WARP poller lost its MasterDNS zero-fabrication guard"

print("PASS masterdns StormDNS tuning base contracts")
