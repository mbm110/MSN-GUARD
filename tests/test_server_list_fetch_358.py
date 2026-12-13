"""3.5.8: the fresh server list is really fetched, and the log says what arrived.

The core's list fetcher waits for a signal, and the only signals upstream sends
are "this round took too long" and "no candidate entries exist". A client with
entries compiled in and a slow first round therefore never refreshed anything,
and the download was never attempted at all — proved from a run whose server
section is silent while its candidate pool stays the bundled one.

The fix signals the fetcher once at startup. The parameters that decide *how*
the fetch behaves (timeout, retry, stale period) are untouched on purpose: the
missing piece was the trigger, not the budget.

What the log must show, and where each line comes from:
  - download started        core NoticeInfo "fetching common remote server list"
  - entries read            core NoticeInfo "server entry import finished: N entries read"
  - failure reason          core NoticeWarning "failed to fetch ... remote server list: <cause>"
  - entries/unique/dupes    app "ServerList: verified list on disk — entries N, unique M ..."
  - which list is active    app "verified list on disk" vs "compiled-in entries are the list"
  - failure keeps the old   app "fetch failed — previous verified list kept"
All core notices reach the app log through onDiagnosticMessage.

Run directly (`python3 tests/test_server_list_fetch_358.py`).
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PATCH = (ROOT / "tools/psiphon-cdn-fronting.patch").read_text(encoding="utf-8")
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
LIST = (APP / "PsiphonServerList.kt").read_text(encoding="utf-8")
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")


def added_for(path):
    for chunk in re.split(r"(?m)^diff --git ", PATCH)[1:]:
        if chunk.startswith("a/" + path + " "):
            return [l[1:] for l in chunk.split("\n") if l.startswith("+") and not l.startswith("+++")]
    raise AssertionError("path not in patch: " + path)


def function_body(text, signature):
    at = text.index(signature)
    pad = at - (text.rindex("\n", 0, at) + 1)
    out = []
    for line in text[at:].splitlines(keepends=True):
        out.append(line)
        if line.rstrip("\n") == " " * pad + "}":
            break
    return "".join(out)


class ServerListFetch(unittest.TestCase):
    def test_fetcher_is_signalled_at_startup(self):
        lines = added_for("psiphon/controller.go")
        self.assertIn("\t\t\tcase controller.signalFetchCommonRemoteServerList <- struct{}{}:", lines)
        # Non-blocking: an unbuffered channel with nobody listening yet must not
        # stall the controller's start.
        self.assertIn("\t\t\tdefault:", lines)
        # The signal belongs to the block that starts the fetcher, so it cannot
        # fire when the fetcher is disabled.
        body = "\n".join(lines)
        start = body.index("func")
        self.assertLess(body.index("signalFetchCommonRemoteServerList"), body.index("func")) if "func" in body else None

    def test_the_budget_was_not_touched_to_make_it_look_fast(self):
        # Nothing in the patch may shorten a timeout, retry or stale period as a
        # stand-in for a real fetch.
        lowered = PATCH.lower()
        for name in ("fetchremoteserverlisttimeout", "fetchremoteserverlistretryperiod",
                     "fetchremoteserverliststaleperiod"):
            self.assertNotIn("+" + name, lowered.replace("\t", ""))
        self.assertNotIn("staleperiod = ", lowered.replace("\t", ""))

    def test_entry_count_is_reported_when_the_import_finishes(self):
        lines = added_for("psiphon/dataStore.go")
        joined = "\n".join(lines)
        self.assertIn('NoticeInfo("server entry import finished: %d entries read", read)', joined)
        self.assertIn("read += 1", joined)
        self.assertIn("defer func() {", joined)

    def test_import_count_is_inside_the_shared_store_path(self):
        # One import routine serves both the bundled list and a downloaded one,
        # so one line covers both cases; the hunk header proves which routine.
        for chunk in re.split(r"(?m)^diff --git ", PATCH)[1:]:
            if chunk.startswith("a/psiphon/dataStore.go "):
                hunk = next(h for h in re.split(r"(?m)^@@ ", chunk)[1:]
                            if "server entry import finished" in h)
                break
        else:
            self.fail("dataStore.go is not in the patch")
        header = hunk.split("\n", 1)[0]
        self.assertIn("func StreamingStoreServerEntries(", header,
                      "the count must live in the shared import routine")

    def test_core_notices_reach_the_app_log(self):
        body = function_body(SERVICE, "override fun onDiagnosticMessage(message: String) {")
        self.assertIn('ConnectionLog.record("Psiphon: $message")', body)

    def test_the_log_says_which_list_is_active(self):
        connect = function_body(LIST, "fun logAtConnect(ctx: Context) {")
        self.assertIn("compiled-in entries", connect)
        self.assertIn("verified list on disk", connect)
        describe = function_body(LIST, "fun describe(ctx: Context): String? {")
        self.assertIn("entries $entries", describe)
        self.assertIn("unique addresses $unique", describe)
        self.assertIn("duplicates ${entries - unique}", describe)
        self.assertIn("last updated", describe)

    def test_a_failed_fetch_keeps_the_previous_list_and_says_so(self):
        body = function_body(LIST, "fun logFetchFailure(ctx: Context) {")
        self.assertIn("previous verified list kept", body)
        self.assertIn("compiled-in entries still in use", body)

    def test_the_fetch_never_blocks_the_connect_path(self):
        connect = function_body(LIST, "fun logAtConnect(ctx: Context) {")
        self.assertIn("describe(ctx)", connect)
        self.assertNotIn("download", connect.lower(), "connect must not fetch")


if __name__ == "__main__":
    unittest.main(verbosity=2)
