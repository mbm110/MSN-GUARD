"""The missed-connection edge on resume: one fix, and what replaced it in 3.5.26.

The field bug (3.4.23): tap Connect, turn the screen off while the dial still
reads Connecting. The service connects fine in the background, but
STATUS_CONNECTED was broadcast while the activity's receiver was unregistered
(onStop), so nothing republished the state and the dial sat on Connecting over a
working tunnel.

3.4.23 answered that by REPLAYING the missed edge through the whole verification
gate — a fresh probe race, seconds long, on a session that was already up. The
3.5.26 field report called that out: on every return the display fell behind
reality and the log printed a replay line for a state that was never in doubt.

The rule now, pinned here:
- the service stamps its last broadcast status where it broadcasts
  (TunnelStatus.lastServiceStatus) — still the same fact the UI missed;
- on resume, a screen still painted CONNECTING over a service that is CONNECTED
  and whose data path is active shows that live state at once, and the health
  poller takes over from there — it re-probes latency and the exit IP and paints
  DEGRADED by itself if the tunnel is not really carrying traffic;
- the gate is NOT re-run, and the replay line is gone;
- a gate that is already mid-flight keeps the paint: it finishes in seconds and a
  second paint over it is exactly the blind green the gate exists to prevent;
- nothing here restarts a connect: the session is left as the service has it.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAIN = (ROOT / "app/src/main/java/com/msnguard/vpn/MainActivity.kt").read_text()
SVC = (ROOT / "app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").read_text()
STATUS = (ROOT / "app/src/main/java/com/msnguard/vpn/TunnelStatus.kt").read_text()

ADOPT_LOG = 'ConnectionLog.record(\n                "UI resume: the service is CONNECTED and its data path is up; "'


class MissedConnectedEdgeContract(unittest.TestCase):

    def test_service_stamps_last_status_where_it_broadcasts(self):
        self.assertIn("TunnelStatus.lastServiceStatus = status", SVC)
        bcast = SVC.find("sendBroadcast(Intent(ACTION_STATUS)")
        stamp = SVC.find("TunnelStatus.lastServiceStatus = status")
        self.assertGreater(bcast, 0)
        self.assertGreater(stamp, bcast, "the stamp must live where the edge is broadcast")

    def test_the_field_is_the_shared_truth_not_a_guess(self):
        self.assertIn("@Volatile", STATUS)
        self.assertIn('var lastServiceStatus: String = ""', STATUS)
        self.assertIn("internal set", STATUS)

    def test_resume_shows_the_live_state_instead_of_replaying(self):
        record = MAIN.find(ADOPT_LOG)
        self.assertGreater(record, 0, "the adoption log line is missing")
        self.assertNotIn(
            'ConnectionLog.record("UI resume: replaying the CONNECTED edge',
            MAIN,
            "the replay line is what this build removes",
        )
        block = MAIN[record - 1600:record + 700]
        self.assertIn("!verifyInFlight", block)
        self.assertIn("visualState == OrbitDialView.State.CONNECTING", block)
        self.assertIn("TunnelStatus.lastServiceStatus == MsnGuardVpnService.STATUS_CONNECTED", block)
        self.assertIn("TunnelStatus.isActive()", block)
        # The live state is painted from the service, and the poller picks it up.
        after = MAIN[record:record + 700]
        self.assertIn("showConnected(restored = true)", after)
        self.assertIn("startAutoPing()", after)
        self.assertIn("pingConnection()", after)
        # Never the gate: that is the multi-second replay this build drops.
        self.assertNotIn("beginVerification()", after)

    def test_a_gate_mid_flight_keeps_the_paint(self):
        record = MAIN.find(ADOPT_LOG)
        guard = MAIN[record - 1600:record]
        self.assertIn("!verifyInFlight &&", guard,
                      "an in-flight gate owns the paint until it answers")

    def test_adoption_lives_on_the_resume_path(self):
        adopt = MAIN.find("adoptRunningTunnel()")
        record = MAIN.find(ADOPT_LOG)
        self.assertGreater(adopt, 0)
        self.assertGreater(record, adopt,
                           "adoption must follow adoptRunningTunnel on resume")

    def test_nothing_restarts_the_connect_from_the_resume_path(self):
        record = MAIN.find(ADOPT_LOG)
        block = MAIN[record:record + 700]
        # No service action, no connect call: the session is left alone.
        self.assertNotIn("startService(", block)
        self.assertNotIn("connect(", block)

    def test_recreate_path_is_covered_too(self):
        # A rebuilt activity (config change / process death) reaches the same
        # decision through the shared field, so a connect that finished while the
        # process was dead cannot leave the dial on Connecting.
        self.assertIn("TunnelStatus.lastServiceStatus", MAIN)
        self.assertIn("adoptRunningTunnel()", MAIN)


if __name__ == '__main__':
    unittest.main()
