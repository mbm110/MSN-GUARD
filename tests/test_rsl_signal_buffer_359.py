"""3.5.9: the server-list fetch signal survives being sent before the fetcher runs.

The core starts the common-list fetcher as a goroutine and then waits:

    remoteServerListFetcher:  select { case <-signal: ... }   (controller.go:1015)
    constructor:              make(chan struct{})             (controller.go:187)

An unbuffered channel with no receiver ready yet, plus the signal we send at
startup with a non-blocking `select { case ch <- struct{}{}: default: }`, is a
drop every time: the fetcher only reaches its select after the constructor has
already returned. The only other trigger is `triggerFetches`, which fires when a
round of establishment exceeds EstablishTunnelWorkTime (60 s) or finds no
candidates — a client that connects on the first round never trips it.

So the 3.5.8 device log shows the fetcher starting and exiting at every session
end (`exiting common remote server list fetcher`) with no `fetching common
remote server list` in between, and `ServerList: no verified list on disk yet`
in all eight sessions. The upstream source says the same thing in the TODO above
that constructor field: "Add a buffer of 1 so we don't miss a signal while
receiver is starting?" — 3.5.9 takes that TODO.

Run directly (`python3 tests/test_rsl_signal_buffer_359.py`) or under unittest.
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PATCH = (ROOT / "tools/psiphon-cdn-fronting.patch").read_text(encoding="utf-8")

BUFFERED = "\t\tsignalFetchCommonRemoteServerList: make(chan struct{}, 1),"
UNBUFFERED = "\t\tsignalFetchCommonRemoteServerList: make(chan struct{}),"


def added_lines(patch):
    return [line[1:] for line in patch.splitlines() if line.startswith("+") and not line.startswith("+++")]


def removed_lines(patch):
    return [line[1:] for line in patch.splitlines() if line.startswith("-") and not line.startswith("---")]


class SignalChannelIsBuffered(unittest.TestCase):
    def test_the_common_list_channel_is_buffered_by_one(self):
        self.assertIn(BUFFERED, added_lines(PATCH))

    def test_the_unbuffered_form_is_gone(self):
        self.assertNotIn(UNBUFFERED, added_lines(PATCH))
        self.assertIn(UNBUFFERED, removed_lines(PATCH), "the old line must be replaced, not duplicated")

    def test_no_other_fetcher_channel_is_disturbed(self):
        context = [l[1:] for l in PATCH.splitlines() if l.startswith(" ")]
        for other in (
            "\t\tsignalFetchObfuscatedServerLists:  make(chan struct{}),",
            "\t\tsignalUntunneledDSLFetch:          make(chan struct{}),",
            "\t\tsignalTunneledDSLFetch:            make(chan struct{}),",
        ):
            self.assertIn(other, context, "untouched context line expected")
            self.assertNotIn(other, removed_lines(PATCH))

    def test_the_startup_signal_is_still_sent(self):
        self.assertIn(
            "Signal the common-list fetcher once at startup",
            PATCH,
            "the buffered channel only helps if something is sent into it",
        )
        self.assertTrue(
            any("case controller.signalFetchCommonRemoteServerList" in l for l in added_lines(PATCH)),
            "the startup send must still be in the patch",
        )

    def test_the_reason_is_written_where_the_channel_is_made(self):
        added = added_lines(PATCH)
        at = added.index(BUFFERED)
        block = "\n".join(added[max(0, at - 8) : at])
        self.assertIn("Buffer of 1", block)
        self.assertIn("fetcher", block)
        self.assertTrue(
            any("TODO: Add a buffer of 1" in l for l in removed_lines(PATCH)),
            "the TODO this fixes is removed rather than left standing",
        )


if __name__ == "__main__":
    unittest.main()
