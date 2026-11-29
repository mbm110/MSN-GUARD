"""3.4.32: the MasterDNS engine must not run on stock engine defaults.

Field log 7: an 8-key TOML left MTU_TEST_PARALLELISM=16 (engine default) and
the Iranian-carrier resolver scan (0.05% of 7629 answering) built a 4-resolver
pool while the 30s AUTO_DISABLE window culled it — the reference app (PingNG)
ships the same engine with a tuned TOML and the user's identical resolvers
connect fine. The contract: the tuning base asset exists, is actually loaded
in the start path, identity keys stay outside it, and the ordering is
identity -> tuning base -> advanced (advanced wins).
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGINE = (ROOT / "app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt").read_text()
BASE = ROOT / "app/src/main/assets/masterdns_tuning_base.toml"

# 1) the asset exists and carries the decisive knobs — 3.4.33's values
text = BASE.read_text()
for needle in (
    "MTU_TEST_PARALLELISM = 50",
    "MAX_DOWNLOAD_MTU = 4000",
    "MIN_UPLOAD_MTU = 120",
    "PACKET_DUPLICATION_COUNT = 4",
    "RESOLVER_BALANCING_STRATEGY = 3",
    "UPLOAD_COMPRESSION_TYPE = 3",
    "DOWNLOAD_COMPRESSION_TYPE = 3",
    "TUNNEL_PACKET_TIMEOUT_SECONDS = 4.0",
    "DISPATCHER_IDLE_POLL_INTERVAL_SECONDS = 0.03",
    "RX_CHANNEL_SIZE = 1024",
    "MTU_TEST_RETRIES = 3",
    "MAX_UPLOAD_MTU = 200",
    "MIN_DOWNLOAD_MTU = 320",
    "TUNNEL_PROCESS_WORKERS = 4",
):
    assert needle in text, f"tuning base lost: {needle}"

# 2) identity keys never live in the base (the app prepends its own)
for owned in ("DOMAINS =", "ENCRYPTION_KEY =", "LISTEN_PORT =", "SOCKS5_AUTH ="):
    assert owned not in text, f"identity key leaked into the tuning base: {owned}"

# 3) the start path actually loads the asset
assert 'assets.open("masterdns_tuning_base.toml")' in ENGINE, \
    "engine no longer reads the tuning base asset"

# 4) ordering: identity block, then tuning base, then advanced override
identity = ENGINE.index('appendLine("SOCKS5_AUTH = false")')
tuned = ENGINE.index("append(tuningBase)")
adv = ENGINE.index("append(advanced)")
assert identity < tuned < adv, "TOML section order broke: identity, tuning, advanced"

# 5) the WARP poller must not fabricate zeros while MasterDNS runs (field log
#    shows warp stats: up=0 down=0 interleaved with a live session)
SERVICE = (ROOT / "app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").read_text()
warp_poll = SERVICE.split("fun startWarpTrafficPolling", 1)[1]
lantern_guard = warp_poll.index("if (LanternEngine.isRunning) return@scheduleAtFixedRate")
mdns_guard = warp_poll.index("if (MasterDnsEngine.isRunning) return@scheduleAtFixedRate")
assert lantern_guard < mdns_guard, "WARP poller lost its MasterDNS zero-fabrication guard"

print("PASS masterdns tuning base + poller guard contracts")
