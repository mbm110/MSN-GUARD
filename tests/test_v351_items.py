"""3.5.51 items 1, 4, 5, 6 (wiring), 12, 14 — contract pins against the real
sources. Each pin names a line the fix added, so on the old code every class
here fails; the JVM tests cover what can be run, these cover the Android UI and
service wiring that a JVM test cannot reach."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / "app/src/main/java/com/msnguard/vpn"


def src(name):
    return (MAIN / name).read_text(encoding="utf-8")


def block(text, start, end):
    i = text.index(start)
    j = text.index(end, i)
    return text[i:j]


class Item1PinnedSession(unittest.TestCase):
    """A stop or a refusal keeps the pin; the tapped card is the start link."""

    def test_action_connect_pins_the_sent_session(self):
        service = src("MsnGuardVpnService.kt")
        self.assertIn("pinnedV2Id = savedV2Session?.takeIf { it.isNotBlank() }", service)

    def test_stop_does_not_clear_the_pin(self):
        service = src("MsnGuardVpnService.kt")
        fn = block(service, "private fun stopTunnel(", "stopRequested.set(true)")
        self.assertNotIn("pinnedV2Id = null", fn)
        self.assertIn("savedV2Session = null", fn)

    def test_a_refused_start_keeps_the_pin_and_writes_it_after_the_gate(self):
        # 3.5.51 piece one item 1: the refusal does not clear the pin of the
        # start link; the pin is written only after the refusal gate.
        service = src("MsnGuardVpnService.kt")
        fn = block(service, "private fun startV2Tunnel()", "pinnedV2Id = V2Session.key(")
        self.assertIn("V2Configs.refusal(profile)", fn)
        self.assertNotIn("pinnedV2Id = null", fn)

    def test_live_card_swap_arms_its_target_after_the_stop(self):
        main = src("MainActivity.kt")
        fn = block(main, "private fun onV2DialTapped()", "private fun renderV2ConfigBar(")
        self.assertIn("val own = ownsV2Session(entry)", fn)
        self.assertLess(fn.index("disconnectTunnelFromUi()"), fn.index("v2ConfigSwitchId = entry.id"))
        self.assertNotIn("else v2ConfigSwitchId = null\n            disconnectTunnelFromUi()", fn)

    def test_deleting_a_pending_target_sends_the_stop(self):
        main = src("MainActivity.kt")
        fn = block(main, "private fun confirmDeleteV2Config(", "private fun onV2DialTapped(")
        self.assertIn("val wasPendingStart = pendingV2Session?.substringBefore(':') == entry.id", fn)
        self.assertIn("if (wasConnected || wasPendingStart) disconnectTunnelFromUi()", fn)


class Item4ImportReasons(unittest.TestCase):
    """inputProblem's refusals reach the log and the screen in words."""

    def test_import_result_carries_reasons(self):
        v2 = src("V2Configs.kt")
        self.assertIn("val reasons: List<String> = emptyList(),", v2)
        self.assertIn("return ImportResult(true, added, duplicates, failed, reasons)", v2)

    def test_import_loop_consults_input_problem(self):
        v2 = src("V2Configs.kt")
        fn = block(v2, "fun importText(context: Context, text: String)", "private fun schemeLines(")
        self.assertIn("val problem = inputProblem(profile)", fn)
        self.assertIn('ConnectionLog.record("V2 import refused: $why")', fn)
        # 3.5.56: the reason is named by parseWithReason, never by the link text.
        self.assertIn("val parsed = parseWithReason(line)", fn)
        self.assertIn("val why = parsed.why ?: \"unreadable link\"", fn)
        self.assertNotIn("line.take(64)", fn)

    def test_builder_keeps_one_source_for_the_unknown_values(self):
        builder = src("shard/ShardOutboundBuilder.kt")
        self.assertIn("fun inputProblem(p: ShardProfile): Pair<String, String>?", builder)
        self.assertIn('inputProblem(p)?.let { (_, why) -> throw Unsupported("$why; connect refused") }', builder)
        v2 = src("V2Configs.kt")
        # 3.5.56: only a corrupt size text blocks the import; the unknown values
        # and socks4 are the connect's to refuse (ShardOutboundBuilder.inputProblem).
        self.assertIn("com.msnguard.vpn.shard.ShardOutboundBuilder.sizeTextProblem(p)?.let { return it }", v2)
        self.assertNotIn("com.msnguard.vpn.shard.ShardOutboundBuilder.inputProblem(p)?.let { return it }", v2)

    def test_the_screen_shows_every_reason(self):
        main = src("MainActivity.kt")
        fn = block(main, "private fun importV2Links(text: String)", "private fun v2FieldLabel(")
        # 3.5.56: a toast showed only the first reason; the dialog lists them all.
        self.assertIn("showV2ImportReasons(result.reasons)", fn)
        self.assertNotIn("result.reasons.firstOrNull()?.let { toastShort(it) }", fn)
        self.assertIn("private fun showV2ImportReasons(reasons: List<String>)", fn)
        self.assertIn('reasons.joinToString("\\n")', fn)
        self.assertIn('Strings.t("Import refused")', fn)

    def test_an_unreadable_link_names_its_cause_without_the_link(self):
        v2 = src("V2Configs.kt")
        self.assertIn("fun parseWithReason(line: String): Parsed", v2)
        self.assertIn("fun parseLine(line: String): ShardProfile? = parseWithReason(line).profile", v2)
        fn = block(v2, "private fun unreadableReason(type: ShardType, line: String)", "fun importText(")
        self.assertIn('missing or invalid port', fn)
        self.assertIn('missing id or password', fn)
        self.assertIn('the scheme is not recognised', v2)
        self.assertNotIn("line.take(", fn)


class Item5PreflightCancel(unittest.TestCase):
    """Both 12-second preflights see a cancel each round and leave at once."""

    def test_attach_preflight_watches_the_epoch(self):
        warp = src("WarpExitManager.kt")
        fn = block(warp, "fun attachToWarp(context: Context, dialViaPort: Int)", "private fun binary(")
        self.assertIn("val epoch = startEpoch.get()", fn)
        self.assertIn("if (startEpoch.get() != epoch) {", fn)
        self.assertIn('ConnectionLog.record("$TAG attach cancelled during TCP preflight")', fn)
        self.assertLess(fn.index("if (startEpoch.get() != epoch) {"), fn.index("probeTcpThroughExit"))

    def test_reverse_chain_preflight_watches_cancelled(self):
        warp = src("WarpExitManager.kt")
        fn = block(warp, "if (reverseChain) {", 'lastError = "reverse Exit outbound did not pass TCP preflight"')
        self.assertIn("if (cancelled()) {", fn)
        self.assertLess(fn.index("if (cancelled()) {"), fn.index("probeTcpThroughExit"))
        self.assertIn('ConnectionLog.record("$TAG connect cancelled during reverse-chain preflight")', fn)


class Item6WarpFastBatchWiring(unittest.TestCase):
    """The fast path uses the executable pieces of WarpFastBatch."""

    def test_the_fast_path_waits_with_cancel_and_logs_drops(self):
        fetcher = src("WarpIdentityFetcher.kt")
        fn = block(fetcher, "private fun tryFastShard(", "\n    private fun ")
        self.assertIn("WarpFastBatch.awaitPort(ports[live.first()], 4000) { cancelled(token) }", fn)
        self.assertIn('WarpFastBatch.dropLine(xray[i].key, batch.buildErrors[i] ?: "not built")', fn)

    def test_warp_fast_batch_object_exists_with_both_pieces(self):
        text = src("WarpFastBatch.kt")
        self.assertIn("fun awaitPort(port: Int, timeoutMs: Int, cancelled: () -> Boolean = { false }): Boolean", text)
        self.assertIn("fun dropLine(nodeKey: String, why: String): String", text)


class Item12RefusedConsent(unittest.TestCase):
    """A refused VPN consent drops every pending start id."""

    def test_the_refusal_branch_clears_all_pending_ids(self):
        main = src("MainActivity.kt")
        fn = block(main, "if (requestCode == VPN_REQUEST && resultCode == RESULT_OK)", "pendingConfig = null")
        for pin in (
            "pendingV2Session = null",
            "pendingV2Origin = false",
            "pendingSettingsSession = null",
            "v2ConfigSwitchId = null",
            "v2ConfigSwitchGeneration++",
            "settingsLinkSwitchId = null",
            "settingsLinkSwitchGeneration++",
            "masterDnsSwitchPending = false",
            "dnsSwitchGuard.retire()",
        ):
            self.assertIn(pin, fn)

    def test_the_v2_marker_follows_the_tap_not_a_stale_session(self):
        main = src("MainActivity.kt")
        self.assertIn("private var pendingV2Origin = false", main)
        self.assertIn("if (pendingV2Session != null && pendingV2Origin) {", main)
        dial = block(main, "private fun onV2DialTapped()", "private fun renderV2ConfigBar(")
        self.assertIn("pendingV2Origin = true", dial)

    def test_the_dns_tile_clears_other_dials_pending_ids(self):
        main = src("MainActivity.kt")
        fn = block(main, "private fun onMasterDnsDialTapped()", "private fun stopForMasterDnsDial(")
        tail = fn[fn.index("else -> {"):]
        self.assertIn("pendingV2Session = null", tail)
        self.assertIn("pendingV2Origin = false", tail)
        self.assertIn("pendingSettingsSession = null", tail)

    def test_the_main_dial_clears_the_v2_origin_too(self):
        main = src("MainActivity.kt")
        fn = block(main, "private fun onMainDialTapped()", "private fun toggleTunnel()")
        self.assertIn("pendingV2Session = null", fn)
        self.assertIn("pendingV2Origin = false", fn)


class Item14PinnedServicePath(unittest.TestCase):
    """The service side of the pinned start: the activity's key is the pin."""

    def test_reconnect_reads_the_pin_not_the_selection(self):
        service = src("MsnGuardVpnService.kt")
        fn = block(service, "private fun startV2Tunnel()", "pinnedV2Id = V2Session.key(")
        self.assertIn("val pinned = pinnedV2Id?.takeIf { it.isNotBlank() }", fn)
        self.assertIn("V2Session.reconnectLink(pinned, selectedEntry?.link)", fn)
        self.assertIn("pinnedV2Id = V2Session.key(cardId.orEmpty(), link)", service)


if __name__ == "__main__":
    unittest.main()
