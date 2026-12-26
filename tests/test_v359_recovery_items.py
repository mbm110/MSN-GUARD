"""3.5.59 — the five recovery items.

  1. applying an aether settings link leaves the user's previous (V2) selection
     in place, so there is a way back to that config;
  2. a quick-settings tile tap (ACTION_CONNECT with no session extras) does not
     move the session or wipe the V2 pin of a start that is still connecting;
  3. a refused V2 start keeps its notification up with a Back action that drops
     the refused pin and returns the UI to the state before the start;
  4. a Smart Split no-profile record never deletes the healthy profile already
     stored for the same network;
  5. the user's own config address is not replaced by the custom Cloudflare IP
     on the WARP-exit or Smart Split paths.

Reference: patterniha/PattNG has no settings-link selection, no V2 session pin,
no reconnect-from-notification, no Smart Split and no custom Cloudflare IP.
Nothing here is copied from it; every pin is on this app's own promise.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(name):
    return (SRC / name).read_text(encoding="utf-8")


def block(text, start, end):
    i = text.index(start)
    if isinstance(end, int):
        return text[i:i + end]
    return text[i:text.index(end, i)]


class Item1AetherKeepsThePreviousSelection(unittest.TestCase):
    def setUp(self):
        self.main = read("MainActivity.kt")

    def test_selecting_the_aether_link_keeps_the_v2_selection(self):
        fn = block(self.main, "private fun selectSettingsLink(", "private fun onSettingsLinkDialTapped")
        self.assertIn("putString(SETTINGS_LINK_SELECTED, id)", fn)
        self.assertNotIn(
            "remove(V2Configs.SELECTED_KEY)", fn,
            "applying an aether link must leave the user's previous config selected: the way back",
        )

    def test_the_bar_still_lets_the_v2_card_come_back(self):
        # the way back: selecting a V2 card must still clear the settings link,
        # so the user can return to the config the aether link did not delete.
        fn = block(self.main, "private fun selectV2Config(id: String)", "private fun v2ConfigRow")
        self.assertIn("remove(SETTINGS_LINK_SELECTED)", fn)

    def test_the_transport_label_prefers_the_settings_link(self):
        fn = block(self.main, "private fun transportLabel(", "private fun renderMasterDnsBar")
        self.assertIn("selectedSettingsLink() == null", fn)
        guard = fn.index("selectedSettingsLink() == null")
        self.assertLess(
            guard, fn.index("selectedV2Config()?.let"),
            "a selected settings link owns the bar; the kept V2 selection must not name the transport",
        )


class Item2TileTapKeepsThePin(unittest.TestCase):
    def setUp(self):
        self.service = read("MsnGuardVpnService.kt")

    def test_the_tile_sends_no_session_extras(self):
        tile = read("MsnGuardTileService.kt")
        self.assertIn("MsnGuardVpnService.ACTION_CONNECT", tile)
        self.assertNotIn("EXTRA_SAVED_V2_SESSION", tile)
        self.assertNotIn("EXTRA_SAVED_SETTINGS_SESSION", tile)

    def test_connect_only_moves_the_session_and_pin_under_the_guard(self):
        connect = block(self.service, "ACTION_CONNECT -> intent.getStringExtra(EXTRA_CONFIG)", 1200)
        self.assertIn(
            "V2Session.connectMovesPin(intent.hasExtra(EXTRA_SAVED_V2_SESSION))", connect,
            "the tile's ACTION_CONNECT sends no session extra and must not move the pin",
        )
        guard = connect.index("V2Session.connectMovesPin(intent.hasExtra(EXTRA_SAVED_V2_SESSION))")
        self.assertIn("savedV2Session = intent.getStringExtra(EXTRA_SAVED_V2_SESSION)", connect)
        self.assertIn("pinnedV2Id = savedV2Session?.takeIf { it.isNotBlank() }", connect)
        saved = connect.index("savedV2Session = intent.getStringExtra(EXTRA_SAVED_V2_SESSION)")
        pin = connect.index("pinnedV2Id = savedV2Session?.takeIf { it.isNotBlank() }")
        self.assertLess(guard, saved, "the V2 session write sits inside the guard")
        self.assertLess(guard, pin, "the pin write sits inside the guard")
        self.assertIn("intent.hasExtra(EXTRA_SAVED_SETTINGS_SESSION)", connect,
                      "the settings session write needs its own guard for the same reason")
        settings_guard = connect.index("intent.hasExtra(EXTRA_SAVED_SETTINGS_SESSION)")
        settings_saved = connect.index("savedSettingsSession = intent.getStringExtra(EXTRA_SAVED_SETTINGS_SESSION)")
        self.assertLess(settings_guard, settings_saved, "the settings session write sits inside its guard")


class Item3RefusalNotificationHasABack(unittest.TestCase):
    def setUp(self):
        self.service = read("MsnGuardVpnService.kt")

    def test_the_refusal_is_remembered_after_the_pin_is_kept(self):
        start = block(self.service, "private fun startV2Tunnel()", "private fun startShardTunnel")
        gate = start.index("V2Configs.refusal(profile)")
        tail = start[gate:gate + 1500]
        self.assertIn("pinnedV2Id = V2Session.pinAfterRefusal(", tail)
        self.assertIn("v2RefusalReason = why", tail)
        pin = tail.index("pinnedV2Id = V2Session.pinAfterRefusal(")
        why = tail.index("v2RefusalReason = why")
        self.assertLess(pin, why, "the pin is kept first, then the refusal is named for the notification")
        self.assertLess(why, tail.index("error(why)"))

    def test_the_main_activity_always_sends_the_session_extra(self):
        # the guard in item 2 must not cost MainActivity its pin: the activity
        # puts both extras on every start (the tile is the only sender that does not)
        main = read("MainActivity.kt")
        start = block(main, "startForegroundService(Intent(this, MsnGuardVpnService::class.java)", "pendingSettingsSession = null")
        self.assertIn(".putExtra(MsnGuardVpnService.EXTRA_SAVED_SETTINGS_SESSION, pendingSettingsSession)", start)
        self.assertIn(".putExtra(MsnGuardVpnService.EXTRA_SAVED_V2_SESSION, pendingV2Session)", start)

    def test_the_settings_link_click_is_wired_to_select_settings_link(self):
        main = read("MainActivity.kt")
        self.assertIn("setOnClickListener { selectSettingsLink(entry.id) }", main)

    def test_the_notification_offers_back_and_disconnect_on_a_refusal(self):
        notice = block(self.service, "private fun notification(): Notification {", "private fun prettyProtocol")
        self.assertIn("ACTION_V2_REFUSAL_BACK", notice)
        self.assertIn('Strings.t("Back")', notice)
        self.assertIn("val refusal = v2RefusalReason", notice)
        self.assertIn("refusal != null", notice)
        # the Back button is actually added in the refusal branch, next to Disconnect
        at = notice.index("if (refusal != null) {")
        branch = notice[at:notice.index("} else {", at)]
        self.assertIn('Strings.t("Back")', branch)
        self.assertIn("backPendingIntent", branch)
        self.assertIn("builder.addAction(", branch)
        self.assertIn('Strings.t("Disconnect")', branch)
        self.assertNotIn('Strings.t("Reconnect")', branch)

    def test_the_back_branch_drops_the_refused_pin_and_tells_the_ui(self):
        self.assertIn("ACTION_V2_REFUSAL_BACK ->", self.service)
        at = self.service.index("ACTION_V2_REFUSAL_BACK ->")
        branch = self.service[at:at + 1200]
        self.assertIn("pinnedV2Id = V2Session.pinAfterBack()", branch)
        self.assertIn("savedV2Session = null", branch)
        self.assertIn("v2RefusalReason = null", branch)
        self.assertIn("sendStatus(STATUS_DISCONNECTED)", branch)
        self.assertIn("stopForeground(STOP_FOREGROUND_REMOVE)", branch)
        self.assertNotIn("pinnedV2Id = null", branch)

    def test_a_refusal_keeps_the_row_instead_of_stopping_the_service(self):
        fail = block(self.service, "private fun failAndStop(", "private fun stopPsiphonTunnel")
        self.assertIn("v2RefusalReason", fail)
        self.assertIn("repostNotification()", fail)
        # the teardown decision itself: a refused start must not end the service
        self.assertIn("teardownService = !sealing && refused == null", fail)
        self.assertIn("val refused = v2RefusalReason", fail)

    def test_the_refusal_tail_reposts_before_the_service_can_stop(self):
        fail = block(self.service, "private fun failAndStop(", "private fun stopPsiphonTunnel")
        tail_at = fail.index("if (refused != null) {")
        tail = fail[tail_at:]
        self.assertIn("repostNotification()", tail)
        # the tail branch sits after the auto-reconnect branch and before the stop
        self.assertGreater(tail_at, fail.rindex("if (mayRetry) {"))
        self.assertLess(tail_at, fail.index("stopForeground(STOP_FOREGROUND_REMOVE)"))
        body = tail[:tail.index("return")]
        self.assertIn("repostNotification()", body)

    def test_a_refused_quick_reconnect_also_reposts_the_back_row(self):
        fail = block(self.service, "private fun failAndStop(", "private fun stopPsiphonTunnel")
        rc = fail.index("reconnectRequested.compareAndSet(true, false)")
        branch = fail[rc:]
        self.assertIn("if (refused != null) repostNotification()", branch)

    def test_a_new_start_forgets_the_previous_refusal(self):
        start = block(self.service, "private fun startTunnel(", "currentProtocol = ")
        self.assertIn("v2RefusalReason = null", start)

    def test_the_back_label_is_translated(self):
        strings = read("Strings.kt")
        russian = read("RussianStrings.kt")
        self.assertIn('"Back" to Triple("Back", ', strings)
        self.assertIn('"Back" to "', russian)


class Item4NoProfileNeverDeletesTheHealthyOne(unittest.TestCase):
    def setUp(self):
        self.split = read("SmartSplit.kt")

    def test_record_no_profile_asks_for_a_healthy_profile_first(self):
        fn = block(self.split, "fun recordNoProfile(context: Context)", "fun forgetMeasurements(")
        self.assertIn("cachedProfile(context) != null", fn)
        write = ".putString(PROFILE_PREFIX + networkKey(context), NO_PROFILE)"
        self.assertIn(write, fn)
        self.assertLess(
            fn.index("cachedProfile(context) != null"), fn.index(write),
            "a stored healthy profile is kept; only a network without one is recorded as unavailable",
        )

    def test_the_connect_path_still_records_the_unavailable_network(self):
        mgr = read("ShardManager.kt")
        self.assertEqual(1, mgr.count("SmartSplit.recordNoProfile(context)"))


class Item5TheUsersAddressIsNotReplaced(unittest.TestCase):
    def test_the_warp_exit_passes_the_users_own_address(self):
        warp = read("WarpExitManager.kt")
        call = block(warp, "val checked = ShardManager.checkAndBuild(", "if (cancelled())")
        self.assertIn("useCustomIp = false", call)

    def test_the_smart_split_build_passes_the_users_own_address(self):
        mgr = read("ShardManager.kt")
        split = block(mgr, "private fun startSmartSplit(", "private fun awaitListener(")
        self.assertIn("useCustomIp = false", split)


if __name__ == "__main__":
    unittest.main()
