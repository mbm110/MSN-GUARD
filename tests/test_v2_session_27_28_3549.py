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
        self.assertRegex(SVC, r"private var pinnedV2Link: String\?")

    def test_start_v2_tunnel_prefers_pinned_link_over_selection(self):
        body = fn_body(SVC, "private fun startV2Tunnel()")
        self.assertIn("pinnedV2Link", body)
        # The selection is read only when nothing was pinned yet.
        self.assertRegex(body, r"pinnedV2Link\s*\?:[\s\S]*SELECTED_KEY")

    def test_connect_intent_resets_the_pin_before_a_fresh_start(self):
        body = fn_body(SVC, "ACTION_CONNECT -> intent.getStringExtra(EXTRA_CONFIG)", 800)
        self.assertIn("pinnedV2Link = null", body)

    def test_stop_clears_the_pin(self):
        body = fn_body(SVC, "private fun stopTunnel(", 400)
        self.assertIn("pinnedV2Link = null", body)


class Item28CardAndSession(unittest.TestCase):
    def test_delete_of_connected_card_disconnects(self):
        body = fn_body(MAIN, "private fun confirmDeleteV2Config(", 900)
        self.assertIn("ownsV2Session(entry)", body)
        self.assertIn("disconnectTunnelFromUi()", body)

    def test_edit_of_connected_card_keeps_session_ownership(self):
        # The save path re-keys the running session to the edited link, so
        # ownsV2Session stays true and the bar keeps showing this tunnel.
        i = MAIN.index("if (!V2Configs.update(this, current.id, link, out.remarks))")
        body = MAIN[i:i + 900]
        self.assertIn("MsnGuardVpnService.savedV2Session", body)
        self.assertRegex(body, r"savedV2Session\s*=\s*v2SessionKey")

    def test_session_key_survives_an_edit_of_the_same_card(self):
        # Ownership is compared against the id-only part of the key too.
        self.assertRegex(MAIN, re.compile(r"private fun ownsV2Session[\s\S]{0,200}id"))


if __name__ == "__main__":
    unittest.main()
