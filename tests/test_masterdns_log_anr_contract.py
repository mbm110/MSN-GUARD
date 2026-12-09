"""3.4.36 (field log 11): the MasterDNS log path must not ANR the Log screen.

The engine's WD_RESOLVERS lines carry the full active pool — 18,000 chars on
a 700-resolver session, eleven of them in one field export. Fed whole into
ConnectionLog they made opening the Log page while MasterDNS ran freeze the
UI thread into ANR ("MSN-GUARD isn't responding"); every other transport was
fine because nothing else emits monster lines.

Pinned here: (1) every engine line passes a per-line clamp BEFORE either
buffer, (2) the failure path snapshots the engine's own last lines into
ConnectionLog so a failed connect stays diagnosable (the second connect in
field log 11 lost its evidence to the export window), (3) the clamp lives
only inside MasterDnsEngine — other transports' log paths are untouched.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGINE = (ROOT / "app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt").read_text()
SERVICE = (ROOT / "app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").read_text()

# 1) record() clamps every engine line before both buffers
assert "MAX_LOG_LINE" in ENGINE, "engine lost the per-line clamp constant"
assert "logged.length > MAX_LOG_LINE" in ENGINE, \
    "record() no longer tests the clamp before storing"
# 3.4.81: the clamp now runs on the pooled summary (work 2), so the order is
# summary -> clamp -> buffers, and the raw line still reaches the readers first.
assert ENGINE.index("val logged = summarizePool(line)") < ENGINE.index("logged.length > MAX_LOG_LINE"), \
    "the pool summary must run before the clamp"
assert "ConnectionLog.record(\"MasterDNS: $clamped\")" in ENGINE, \
    "the unclamped line still reaches ConnectionLog"
assert "logLines.addLast(clamped)" in ENGINE, \
    "the unclamped line still reaches the bounded ring"
assert "internal const val MAX_LOG_LINE = 2_000" in ENGINE, \
    "clamp budget changed without updating this contract"

# 2) the clamp summary keeps the dropped size visible
assert '"…(+"' in ENGINE and " chars)\"" in ENGINE, \
    "clamp summary no longer reports how much was dropped"

# 3) the failure path snapshots the engine's own last lines
fail_branch = SERVICE.split("MasterDNS start failed:", 1)[1][:900]
assert "MasterDnsEngine.lastEngineLines()" in fail_branch, \
    "service failure path no longer snapshots the engine tail"
assert "lastEngineLines" in ENGINE, \
    "engine lost the snapshot accessor"

# 4) scope: the clamp lives ONLY in MasterDnsEngine — ConnectionLog itself
#    (an object inside MsnGuardVpnService.kt) and the shared log screen stay
#    untouched
connlog_obj = SERVICE.split("object ConnectionLog", 1)[1][:4000]
assert "MAX_LOG_LINE" not in connlog_obj, \
    "clamp leaked into the shared ConnectionLog — out of scope"
assert "WD_RESOLVERS" not in connlog_obj, \
    "transport-specific filtering does not belong in the shared log"

print("PASS masterdns log-clamp + failure-snapshot contracts")
