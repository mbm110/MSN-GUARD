"""3.5.49 items 27 and 28: the V2 session owns its config while connected.

Item 27 — auto-reconnect keeps the config the session was started with. Editing
or deleting the card while connected must not change the reconnect target.
Item 28 — deleting the connected card ends the session; editing the connected
card keeps session ownership so card and bar still show the same tunnel.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


SVC = read("app", "src", "main", "java", "com", "msnguard", "vpn", "MsnGuardVpnService.kt")
MAIN = read("app", "src", "main", "java", "com", "msnguard", "vpn", "MainActivity.kt")


def fn_body(src, signature, span=2500):
    i = src.index(signature)
    return src[i:i + span]


class Item27ReconnectKeepsPinnedConfig(unittest.TestCase):
    def test_service_holds_the_pinned_v2_link(self):
        self.assertRegex(SVC, r"private var pinnedV2Id: String\?")

    def test_start_v2_tunnel_prefers_pinned_link_over_selection(self):
        body = fn_body(SVC, "private fun startV2Tunnel()")
        self.assertIn("pinnedV2Id", body)
        self.assertIn("V2Session.reconnectLink(pinned, selectedEntry?.link)", body)

    def test_connect_intent_pins_the_session_the_activity_sent(self):
        # 3.5.51 item 1: a fresh user start pins the tapped card's key, so a
        # reconnect starts that link instead of re-reading the selection.
        # 3.5.59 item 2: only a start carrying the session extra (the activity)
        # may move the pin — the quick-settings tile sends none and keeps it.
        body = fn_body(SVC, "ACTION_CONNECT -> intent.getStringExtra(EXTRA_CONFIG)", 1200)
        self.assertIn("V2Session.connectMovesPin(intent.hasExtra(EXTRA_SAVED_V2_SESSION))", body)
        self.assertIn("pinnedV2Id = savedV2Session?.takeIf { it.isNotBlank() }", body)

    def test_stop_keeps_the_pin(self):
        # 3.5.51 item 1: a stop keeps the pinned start link; a reconnect reads it.
        body = fn_body(SVC, "private fun stopTunnel(", 400)
        self.assertNotIn("pinnedV2Id = null", body)


class Item28CardAndSession(unittest.TestCase):
    def test_delete_of_connected_card_disconnects(self):
        body = fn_body(MAIN, "private fun confirmDeleteV2Config(", 1400)
        self.assertIn("ownsV2Session(entry)", body)
        self.assertIn("disconnectTunnelFromUi()", body)

    def test_edit_of_connected_card_keeps_session_ownership(self):
        # Ownership is by card id, so the edit path needs no re-key.
        self.assertIn("V2Session.owns(MsnGuardVpnService.savedV2Session, entry.id, entry.link)", MAIN)

    def test_session_key_survives_an_edit_of_the_same_card(self):
        # Ownership is compared against the id-only part of the key too.
        self.assertRegex(MAIN, re.compile(r"private fun ownsV2Session[\s\S]{0,200}id"))


if __name__ == "__main__":
    unittest.main()
