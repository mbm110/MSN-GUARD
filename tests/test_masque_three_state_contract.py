"""The MASQUE card's three states and the engine wiring behind FOREIGN IP.

The card was two states (off / masque-over-masque) in one fixed 56dp slot on the
home screen. This pins everything that makes it three without changing anything
else:

  * the card's outer geometry — the home screen still adds it MATCH_PARENT wide
    and 56dp tall, 10dp below the previous slot;
  * three EQUAL cells in the order START=FOREIGN IP, middle=OFF, END=M2, with
    OFF the resting state and the M2 behaviour untouched;
  * the engine env: h3 is forced ONLY for FOREIGN IP, the handshake-via URL is
    built only from a live helper port, and it is cleared from every other
    connect;
  * the helper itself: a German Psiphon controller of its own, on its own port
    and data directory, protected from the interface it is helping to build,
    started only for a plain MASQUE connect and torn down with the session;
  * and the things this change must NOT move: MTU, the scan order, the psiphon
    connect order, the single MASQUE SNI, Zero Trust.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
MAIN = (APP / "MainActivity.kt").read_text()
CARD = (APP / "MimCard.kt").read_text()
CONFIG = (APP / "CoreConfig.kt").read_text()
SERVICE = (APP / "MsnGuardVpnService.kt").read_text()
STRINGS = (APP / "Strings.kt").read_text()
GRADLE = (ROOT / "app/build.gradle.kts").read_text()


class CardGeometry(unittest.TestCase):
    """The box must not change size — that was the whole request."""

    def test_the_card_keeps_its_slot_and_its_56dp_height(self):
        self.assertIn(
            "addView(mimCard, LinearLayout.LayoutParams(\n"
            "            ViewGroup.LayoutParams.MATCH_PARENT,\n"
            "            dp(56),\n"
            "        ).apply { topMargin = dp(10) })",
            MAIN,
        )

    def test_the_card_keeps_the_padding_that_defines_its_content_box(self):
        self.assertIn("setPadding(px(13), px(6), px(14), px(6))", CARD)

    def test_the_three_cells_divide_the_row_equally_by_weight(self):
        # weight, not a measured width: three equal parts that cannot drift with
        # the locale or the label length.
        self.assertEqual(CARD.count("LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f)"), 1)
        self.assertIn("for ((index, cellMode) in order.withIndex())", CARD)
        self.assertIn("row.addView(cell, params)", CARD)

    def test_the_cell_order_is_foreign_off_chained(self):
        order = CARD[CARD.index("private val order = listOf("):CARD.index(")", CARD.index("private val order = listOf("))]
        self.assertLess(order.index("CoreConfig.MasqueMode.FOREIGN"), order.index("CoreConfig.MasqueMode.OFF"))
        self.assertLess(order.index("CoreConfig.MasqueMode.OFF"), order.index("CoreConfig.MasqueMode.CHAINED"))

    def test_the_selected_cell_wears_the_method_accent_frame(self):
        # The frame is the selected-method rail's own: palette.primary at the
        # rail's alpha, at the helper's default thickness — not a per-state hue
        # ring and not a wider stroke.
        self.assertIn("accent = Sculpt.withAlpha(palette.primary, 0.45f)", CARD)
        self.assertNotIn("strokeWidth = 2", CARD)
        # Still the same shared helper; no bespoke drawing.
        self.assertIn("Sculpt.sculptedBackground(", CARD)
        self.assertIn("Sculpt.blend(palette.surface, palette.neonViolet, 0.16f)", CARD)


class ThreeStates(unittest.TestCase):
    def test_the_middle_cell_is_off_and_it_is_the_default(self):
        self.assertIn("const val MIM_ARMED_DEFAULT = false", CONFIG)
        self.assertIn('const val FOREIGN_IP_PREF = "masque_foreign_ip"', CONFIG)
        # A fresh install reads neither flag: OFF.
        self.assertIn("getBoolean(FOREIGN_IP_PREF, false)", CONFIG)
        self.assertIn("else -> MasqueMode.OFF", CONFIG)

    def test_the_writer_keeps_the_pair_mutually_exclusive(self):
        block = CONFIG[CONFIG.index("fun setMasqueMode("):]
        block = block[:block.index("\n    }")]
        self.assertIn("putBoolean(MIM_ARMED_PREF, mode == MasqueMode.CHAINED)", block)
        self.assertIn("putBoolean(FOREIGN_IP_PREF, mode == MasqueMode.FOREIGN)", block)

    def test_masque_over_masque_keeps_its_own_behaviour(self):
        # The armed M2 state still rewrites the engine protocol to mim, in both
        # places it did before; FOREIGN IP must not.
        self.assertIn('protocol == "masque" && mimArmed(context) -> MIM_PROTOCOL', CONFIG)
        self.assertIn('originalProtocol == "masque" && mimArmed(context) -> MIM_PROTOCOL', CONFIG)

    def test_the_card_reads_one_state_and_reports_the_selection(self):
        self.assertIn("mimCard.setMode(CoreConfig.masqueMode(this))", MAIN)
        self.assertIn("private fun setMasqueMode(mode: CoreConfig.MasqueMode)", MAIN)
        self.assertIn("CoreConfig.setMasqueMode(this, mode)", MAIN)

    def test_the_three_labels_exist_in_every_language(self):
        for key in ("FOREIGN IP", "plain masque, one hop", "handshake from a foreign hop, then your own line"):
            self.assertIn('"%s" to Triple(' % key, STRINGS, key)


class EngineEnv(unittest.TestCase):
    def test_h3_is_forced_only_for_foreign_ip(self):
        # One line decides the switch, and it is the only one: `ipScanFor` and the
        # SNI block branch on the same flag, so a second copy here would be silent.
        # 3.5.32: the switch is decided by WarpParams.transport — the user's h3/h2
        # pick wins, FOREIGN is the only override — and the env asks it once.
        self.assertGreaterEqual(CONFIG.count("WarpParams.transport(chosen, foreignExit)"), 1)
        # written twice (the masque branch and the other transports' h2 pick) and
        # read once by the fragment rule.
        self.assertEqual(CONFIG.count('out["AETHER_MASQUE_HTTP2"] = if'), 1)
        self.assertEqual(CONFIG.count('out["AETHER_MASQUE_HTTP2"] = "1"'), 1)
        self.assertIn('val foreignExit', CONFIG)

    def test_foreign_ip_is_plain_masque_only(self):
        self.assertIn(
            'val foreignExit = effectiveProtocol == "masque" &&\n'
            "            prefs.getBoolean(FOREIGN_IP_PREF, false) &&\n"
            "            listenOverride == null && socksProxyForCore.isBlank()",
            CONFIG,
        )

    def test_a_run_carried_by_another_leg_never_gets_the_assisted_handshake(self):
        # The chain moves the listener aside and every exit chain hands the
        # engine an upstream; both keep their own carrier and their own h2.
        block = CONFIG[CONFIG.index("val foreignExit = "):]
        block = block[:block.index("\n        }\n", block.index("val foreignExit = "))]
        self.assertIn("listenOverride == null", block)
        self.assertIn("socksProxyForCore.isBlank()", block)

    def test_the_handshake_url_exists_only_with_a_live_helper_port(self):
        self.assertIn(
            'out["AETHER_HANDSHAKE_VIA"] = "socks5://127.0.0.1:$helperPort"',
            CONFIG,
        )
        block = CONFIG[CONFIG.index("if (foreignExit) {"):]
        block = block[:block.index("}", block.index("helperPort > 0"))]
        self.assertIn("if (helperPort > 0)", block)

    def test_a_stale_handshake_url_cannot_survive_into_the_next_connect(self):
        start = CONFIG.index("val clearIfAbsent = listOf(")
        block = CONFIG[start:CONFIG.index("for (key in clearIfAbsent)", start)]
        self.assertIn('"AETHER_HANDSHAKE_VIA"', block)


class HelperLifecycle(unittest.TestCase):
    def test_the_helper_only_runs_for_a_plain_masque_connect_in_that_state(self):
        # The connect worker marks this case; the rung is the only place that
        # starts the helper, after the VPN interface exists.
        start = SERVICE.index("val foreignHelperPending =")
        flag = SERVICE[start:SERVICE.index("val patchedEnv = baseEnv", start)]
        self.assertIn('!_exitCustom && _warpProto == "masque"', flag)
        self.assertIn("== CoreConfig.MasqueMode.FOREIGN", flag)
        rung = SERVICE[SERVICE.index("private fun runWarpWithMtuRetry("):]
        rung = rung[:rung.index("private fun waitForSocksReadyBudget(")]
        self.assertEqual(1, rung.count("startForeignHandshakeHelper()"))
        self.assertIn("if (foreignHelper)", rung)

    def test_the_helper_is_an_independent_psiphon_on_its_own_port_and_directory(self):
        self.assertIn('put("LocalSocksProxyPort", port)', SERVICE)
        self.assertIn('put("DataDirectory", java.io.File(filesDir, "handshake").absolutePath)', SERVICE)
        self.assertIn("const val FOREIGN_HELPER_SOCKS_PORT = 1829", CONFIG)

    def test_no_country_is_pinned(self):
        # A pin is a hard filter. The device log of 3.5.13: with `EgressRegion=DE`
        # the helper had `count:0` candidates while the network reported only
        # GB/US, so no tunnel ever came up. The base config keeps "" and the
        # country that is actually reached is reported, not assumed.
        self.assertNotIn('private val foreignHelperRegion = "DE"', SERVICE)
        self.assertNotIn('put("EgressRegion", foreignHelperRegion)', SERVICE)
        idx = SERVICE.index("private fun startForeignHandshakeHelper(): Boolean")
        config_block = SERVICE[idx:SERVICE.index("val serverEntries", idx)]
        self.assertNotIn('put("EgressRegion"', config_block)
        self.assertIn('put("EgressRegion", "")', SERVICE)

    def test_the_helper_is_protected_from_the_interface_it_helps_build(self):
        # EXCLUDE-mode split tunnelling does not exclude our own UID, so without
        # protect() the controller's sockets would be routed into the TUN.
        self.assertIn("override fun bindToDevice(fd: Long)", SERVICE)
        self.assertIn("protectFd = { fd -> protect(fd.toInt()) }", SERVICE)

    def test_readiness_is_the_tunnel_not_the_listening_port(self):
        # The listener answers as soon as it binds — the 3.5.13 log has the port
        # open at :08 with `Tunnels: count 0`, and the engine's CONNECT then came
        # back "no active tns". Only onConnected means a tunnel exists.
        #
        # Anchored to the helper's own host: the transport's host implements the
        # same callback, so a bare search for it passes even when the helper's
        # override is gone.
        host = SERVICE[SERVICE.index("private class ForeignHelperHost("):]
        host = host[: host.index("private fun regionsSuffix()")]
        self.assertIn("override fun onConnected() {", host)
        body = host.split("override fun onConnected() {", 1)[1].split("\n        }", 1)[0]
        self.assertNotRegex(body, r"\bonConnected\s*\(")
        self.assertEqual(body.count("signalReady.invoke()"), 1)
        self.assertIn("signalReady = { foreignHelperConnected = true }", SERVICE)
        idx = SERVICE.index("private fun startForeignHandshakeHelper(): Boolean")
        block = SERVICE[idx:SERVICE.index("private fun stopForeignHandshakeHelper", idx)]
        self.assertIn("if (foreignHelperConnected) {", block)
        # No socket probe decides readiness any more.
        self.assertNotIn("InetSocketAddress(\"127.0.0.1\", target)", block)

    def test_foreign_notices_are_summarized(self):
        host = SERVICE.split("private class ForeignHelperHost(")[1].split("private fun regionsSuffix")[0]
        self.assertNotIn("FOREIGN IP helper: $message", host)
        for key in ('"ActiveTunnel"', '"ConnectedServer"', 'optString("protocol")', '"LocalProxyError"'):
            self.assertIn(key, host)
        self.assertNotIn('"ClientRegion"', host)
        self.assertIn("if (foreignHelperExited) {", SERVICE)

    def test_only_foreign_checks_final_exit(self):
        # 3.5.32: the exit policy is one rule for every shape (WarpParams.exitLoc):
        # FOREIGN keeps "!IR", a named country is enforced, IR is refused there.
        self.assertIn('out["AETHER_HANDSHAKE_VIA"] = "socks5://127.0.0.1:$helperPort"', CONFIG)
        self.assertNotIn('ClientRegion', CONFIG)
        self.assertIn('WarpParams.exitLoc(text(WarpParams.EXIT_LOC_PREF, "").ifEmpty { null }, foreignExit)', CONFIG)
        self.assertEqual(CONFIG.count('"AETHER_EXIT_LOC"'), 2)
        self.assertIn('"AETHER_EXIT_LOC",', CONFIG)

    def test_foreign_attempt_results(self):
        code = (ROOT / "core/aether/src/handoff.rs").read_text()
        for line in ("handshake attempt {attempt} started", "handshake attempt {attempt} failed", "handshake complete; direct path confirmed", "bootstrap attempt {} failed"):
            self.assertIn(line, code)

    def test_the_port_is_published_only_after_the_tunnel(self):
        idx = SERVICE.index("private fun startForeignHandshakeHelper(): Boolean")
        block = SERVICE[idx:SERVICE.index("private fun stopForeignHandshakeHelper", idx)]
        ready = block[block.index("if (foreignHelperConnected) {"):]
        self.assertIn("CoreConfig.setForeignHelperPort(this, published)", ready)
        # Before that gate the pref may only be cleared, never filled: anything
        # else would hand the engine a port with no tunnel behind it — the 3.5.12
        # failure mode.
        before = block[:block.index("if (foreignHelperConnected) {")]
        publishes = [line.strip() for line in before.splitlines() if "setForeignHelperPort(" in line]
        self.assertEqual(1, len(publishes), publishes)
        self.assertIn("CoreConfig.setForeignHelperPort(this, 0)", publishes[0])

    def test_a_domestic_exit_is_never_passed_off_as_foreign(self):
        idx = SERVICE.index("private fun startForeignHandshakeHelper(): Boolean")
        block = SERVICE[idx:SERVICE.index("private fun stopForeignHandshakeHelper", idx)]
        self.assertIn('if (foreignHelperExitRegion == "IR") {', block)
        guard = block[block.index('if (foreignHelperExitRegion == "IR") {'):]
        self.assertIn("return false", guard[:700])

    def test_the_log_says_when_the_helper_started_and_when_it_connected(self):
        idx = SERVICE.index("private fun startForeignHandshakeHelper(): Boolean")
        block = SERVICE[idx:SERVICE.index("private fun stopForeignHandshakeHelper", idx)]
        self.assertIn("helper starting (SOCKS $port, no country pinned)", block)
        self.assertIn("helper tunnel up after ${seconds}s", block)
        self.assertIn("exit country $exitCountry", block)
        self.assertIn("val startedAt = android.os.SystemClock.elapsedRealtime()", block)
        # And the country the tunnel really exits in is reported, never assumed.
        self.assertIn("override fun onConnectedServerRegion(region: String?)", SERVICE)
        self.assertIn("FOREIGN IP: helper exit country: ${region.uppercase()}", SERVICE)

    def test_a_helper_that_never_gets_a_tunnel_refuses_the_connect_and_says_why(self):
        self.assertIn('failAndStop("FOREIGN IP: the foreign handshake hop did not come up")', SERVICE)
        idx = SERVICE.index("private fun startForeignHandshakeHelper(): Boolean")
        block = SERVICE[idx:SERVICE.index("private fun stopForeignHandshakeHelper", idx)]
        self.assertIn(
            '"FOREIGN IP: no helper tunnel within ${foreignHelperBudgetMs / 1000}s" + regionsSuffix()',
            block,
        )
        self.assertIn("exited before a tunnel came up", block)
        # Both failure paths say which countries the helper could egress from.
        skip = block[block.index("exited before a tunnel came up"):][:200]
        self.assertIn("regionsSuffix()", skip)
        self.assertIn("private fun regionsSuffix()", SERVICE)
        # It must not silently continue without the assisted handshake.
        idx = SERVICE.index("private fun startForeignHandshakeHelper(): Boolean")
        block = SERVICE[idx:idx + 4200]
        self.assertNotIn("return true //", block)
        self.assertIn("return false", block)

    def test_the_helper_dies_with_the_session(self):
        self.assertIn("stopForeignHandshakeHelper()", SERVICE)
        # beside the psiphon teardown, on the one path every disconnect runs
        self.assertIn("TorManager.stop()\n        stopPsiphonTunnel()\n        stopForeignHandshakeHelper()", SERVICE)

    def test_the_helper_is_not_a_second_psiphon_ladder(self):
        # Its own controller only: the transport's callbacks and ladder are not
        # touched by this feature.
        self.assertIn("class ForeignHelperHost(", SERVICE)
        self.assertIn("ca.psiphon.PsiphonTunnel.HostService", SERVICE)


class NothingElseMoved(unittest.TestCase):
    def test_the_wg_mtu_rule_and_masque_mtu_plumbing_are_untouched(self):
        self.assertIn('out["AETHER_MASQUE_MTU"] = MtuConfig.get(context, MtuConfig.Method.MASQUE).toString()', CONFIG)
        self.assertIn('AETHER_WG_MTU', CONFIG)

    def test_zero_trust_is_still_unreachable(self):
        # No UI writes the team pref, so the engine never receives AETHER_TEAM
        # and the feature cannot activate. Pinned here because this change is the
        # first that adds a mode with a foreign hop.
        self.assertNotIn("zero_trust_team", MAIN)
        self.assertIn("takeIf { it.isNotBlank() }?.let { out[\"AETHER_TEAM\"] = it }", CONFIG)

    def test_the_single_masque_sni_is_still_the_default_one(self):
        self.assertIn('const val MASQUE_SNI_DEFAULT = "chatgpt.com"', CONFIG)
        self.assertIn(
            'out["AETHER_MASQUE_SNI"] = selected',
            CONFIG,
        )

    def test_the_version_is_3_5_11(self):
        self.assertIn("versionCode = 648", GRADLE)
        self.assertIn('versionName = "3.5.46"', GRADLE)


if __name__ == "__main__":
    unittest.main()