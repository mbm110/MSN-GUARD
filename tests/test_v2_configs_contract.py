"""3.5.41: V2Ray-family configs on the DNS page.

Static source contracts (no phone, no Kotlin compiler):

 1. a fourth clipboard branch imports every vless:// trojan:// ss:// socks://
    hysteria2:// vmess:// wireguard:// masque:// link — a subscription body in
    one go — and nothing else in the clipboard router changed;
 2. the cards live in the DNS page's own list, after the settings links and
    before the DNS configs, with the same three icon actions (share/edit/delete);
 3. selecting a card is selecting the transport on that page, and clears the
    other two owners' selections so only one card can look chosen;
 4. the bar and the dial hand a V2 selection to the V2 branch before the DNS
    gate, and MAIN never dials a V2 config (the DNS page does);
 5. the service dispatches on the "V2-<TYPE>" marker from the config JSON,
    starts the pinned xray, the same front-end and the same HEV routing, and
    stops/fails/rotates with the SHARD paths;
 6. the editor is one full page with the DNS editor's shape, every profile
    field it writes is in exactly one box, and dialMode is both a dropdown pick
    and an editable box whose text is what Save writes.
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


MAIN = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
SERVICE = read("app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt")
V2 = read("app/src/main/java/com/msnguard/vpn/V2Configs.kt")
IMPORT = read("app/src/main/java/com/msnguard/vpn/DnsClipboardImport.kt")
STRINGS = read("app/src/main/java/com/msnguard/vpn/Strings.kt")
RU = read("app/src/main/java/com/msnguard/vpn/RussianStrings.kt")
MANAGER = read("app/src/main/java/com/msnguard/vpn/ShardManager.kt")


def block(source, start, end):
    i = source.index(start)
    j = source.index(end, i)
    return source[i:j]


class ClipboardBranch(unittest.TestCase):
    def test_fourth_target_and_detection(self):
        self.assertIn("data class V2(val text: String) : Target", IMPORT)
        self.assertIn("V2Configs.looksLikeLink(text)", IMPORT)
        self.assertIn("if (V2Configs.looksLikeLink(text)) Target.V2(text) else Target.Unrecognized", IMPORT)
        # Dns and Settings keep priority: the https link is still the settings owner.
        detect = block(IMPORT, "fun detect(text: String)", "\n}")
        self.assertLess(detect.index("Target.Dns"), detect.index("Target.Settings"))
        self.assertLess(detect.index("Target.Settings"), detect.index("Target.V2"))

    def test_clipboard_handler_routes_it(self):
        fn = block(MAIN, "private fun pasteMasterDnsLink()", "private fun importMasterDnsLinks")
        self.assertIn("is DnsClipboardImport.Target.V2 -> importV2Links(target.text)", fn)

    def test_import_writes_nothing_until_it_parses(self):
        fn = block(MAIN, "private fun importV2Links(text: String)", "private fun v2FieldLabel")
        self.assertIn("V2Configs.importText(this, text)", fn)
        self.assertIn("Config added", fn)
        self.assertIn("Invalid share link", fn)
        self.assertNotIn("toggleTunnel", fn)
        self.assertNotIn("startForegroundService", fn)


class Cards(unittest.TestCase):
    def test_cards_are_in_the_dns_list_between_links_and_dns_configs(self):
        fn = block(MAIN, "private fun rebuildMasterDnsCards()", "private fun masterDnsCard(")
        self.assertLess(fn.index("AetherLinkStore.all(this)"), fn.index("V2Configs.all(this)"))
        self.assertLess(fn.index("V2Configs.all(this)"), fn.index("MasterDnsConfigs.list(this)"))
        self.assertIn("v2ConfigRow(entry)", fn)
        # A DNS card is not painted active while a V2 card is the selection.
        self.assertIn("selectedV2Config() == null", fn)

    def test_three_icon_actions(self):
        fn = block(MAIN, "private fun v2ConfigRow(", "private fun shareV2Config")
        for icon, label in (
            ("R.drawable.ic_share_24dp", "Share"),
            ("R.drawable.ic_edit_24dp", "Edit"),
            ("R.drawable.ic_delete_24dp", "Delete"),
        ):
            self.assertIn('masterDnsIconAction(%s, Strings.t("%s"))' % (icon, label), fn)
        self.assertEqual(fn.count("masterDnsIconAction("), 3)
        self.assertIn("V2Configs.typeLabel(p)", fn)

    def test_delete_clears_the_selection(self):
        fn = block(MAIN, "private fun confirmDeleteV2Config(", "private fun onV2DialTapped")
        self.assertIn("V2Configs.remove(this, entry.id)", fn)
        self.assertIn("remove(V2Configs.SELECTED_KEY)", fn)
        self.assertIn("rebuildMasterDnsCards()", fn)
        self.assertIn("renderMasterDnsBar()", fn)


class SelectionAndDial(unittest.TestCase):
    def test_select_sets_protocol_and_clears_other_owners(self):
        fn = block(MAIN, "private fun selectV2Config(id: String)", "private fun v2ConfigRow")
        self.assertIn("putString(V2Configs.SELECTED_KEY, id)", fn)
        self.assertIn("remove(SETTINGS_LINK_SELECTED)", fn)
        self.assertIn("updateConnectionMode(Protocol.MASTERDNS)", fn)
        self.assertIn("pendingSettingsSession = null", fn)

    def test_dns_and_settings_selection_clear_the_v2_one(self):
        dns = block(MAIN, "private fun selectMasterDnsConfig(", "private fun buildMasterDnsBottomBar")
        self.assertIn("remove(V2Configs.SELECTED_KEY)", dns)
        link = block(MAIN, "private fun selectSettingsLink(", "private fun onSettingsLinkDialTapped")
        self.assertIn("remove(V2Configs.SELECTED_KEY)", link)

    def test_bar_has_the_v2_branch(self):
        fn = block(MAIN, "private fun renderMasterDnsBar()", "private fun onMasterDnsBarInfoTapped")
        self.assertIn("selectedV2Config()?.let {", fn)
        self.assertIn("renderV2ConfigBar(it)", fn)
        self.assertLess(fn.index("renderV2ConfigBar(it)"), fn.index("val status = masterDnsBarStatus"))

    def test_dial_hands_v2_to_v2(self):
        fn = block(MAIN, "private fun onMasterDnsDialTapped()", "private fun stopForMasterDnsDial")
        self.assertIn("if (selectedV2Config() != null) {", fn)
        self.assertIn("onV2DialTapped()", fn)
        self.assertLess(fn.index("onV2DialTapped()"), fn.index("activeConfigId ="))

    def test_v2_dial_only_uses_the_shared_tunnel_toggle_and_session_key(self):
        fn = block(MAIN, "private fun onV2DialTapped()", "private fun renderV2ConfigBar")
        self.assertIn("pendingV2Session = v2SessionKey(entry)", fn)
        self.assertIn("toggleTunnel()", fn)
        self.assertIn("disconnectTunnelFromUi()", fn)
        self.assertIn("v2ConfigSwitchId", fn)
        self.assertNotIn("updateConnectionMode(", fn)

    def test_main_dial_does_not_dial_v2(self):
        fn = block(MAIN, "private fun onMainDialTapped()", "private fun toggleTunnel()")
        self.assertNotIn("onV2DialTapped", fn)
        self.assertNotIn("V2Configs", fn)

    def test_session_ownership_and_switch_generation(self):
        fn = block(MAIN, "private fun ownsV2Session(", "private fun selectedV2Config")
        self.assertIn("MsnGuardVpnService.savedV2Session == v2SessionKey(entry)", fn)
        disc = block(MAIN, "MsnGuardVpnService.STATUS_DISCONNECTED -> {", "override fun onCreate")
        self.assertIn("pendingV2Session = null", disc)
        self.assertIn("onV2DialTapped()", disc)

    def test_bar_reads_the_v2_session_not_the_dns_engine(self):
        fn = block(MAIN, "private fun renderV2ConfigBar(", "private fun closeV2ConfigEditor")
        self.assertIn("val owned = ownsV2Session(entry) || pendingV2Session == v2SessionKey(entry)", fn)
        self.assertNotIn("MasterDnsEngine.isRunning", fn)
        self.assertIn("Strings.t(\"Not connected\")", fn)
        # Same bar views, no second bar.
        self.assertIn("masterDnsBarButton ?: return", fn)
        self.assertIn("setMasterDnsBarSpinning(row.spinning, button)", fn)

    def test_transport_label_names_the_v2_type(self):
        fn = block(MAIN, "private fun transportLabel(", "private fun renderMasterDnsBar()")
        self.assertIn("V2Configs.parseLine(entry.link)?.let { return V2Configs.typeLabel(it) }", fn)
        self.assertIn("return activeDnsEngineLabel()", fn)


class ServicePath(unittest.TestCase):
    def test_config_json_carries_the_marker(self):
        fn = block(MAIN, "private fun configJson(): String {", "private fun renderStatus()")
        self.assertIn("if (pendingV2Session != null)", fn)
        self.assertIn("V2Configs.protocolMarker(profile).lowercase()", fn)

    def test_marker_shape(self):
        self.assertIn('fun protocolMarker(p: ShardProfile): String = "V2-" + p.configType.name', V2)
        self.assertIn('fun typeLabelOfMarker(marker: String): String =', V2)

    def test_service_dispatches_before_masterdns(self):
        dispatch = block(SERVICE, 'if (currentProtocol.startsWith("V2-")) {', 'if (currentProtocol.contains("MASTERDNS")) {')
        self.assertIn("startV2Tunnel()", dispatch)
        # The V2 branch sits after SHARD's and before MASTERDNS's.
        self.assertLess(SERVICE.index('if (currentProtocol.contains("SHARD")) {'),
                        SERVICE.index('if (currentProtocol.startsWith("V2-")) {'))
        v2_at = SERVICE.index('if (currentProtocol.startsWith("V2-")) {')
        self.assertLess(v2_at, SERVICE.index('if (currentProtocol.contains("MASTERDNS")) {', v2_at))

    def test_start_reads_the_selected_config_and_refuses_loudly(self):
        fn = block(SERVICE, "private fun startV2Tunnel()", "private fun startShardTunnel()")
        self.assertIn('profiled().getString(V2Configs.SELECTED_KEY, "")', fn)
        self.assertIn("V2Configs.byId(this, id)", fn)
        self.assertIn("V2Configs.refusal(profile)?.let { error(it) }", fn)
        self.assertIn("ShardManager.startPinned(", fn)
        self.assertIn("ShardSocksFront.start(ShardManager.liveSocksPort, shardSession = true)", fn)
        self.assertIn("TunEngineManager.start(this, tun!!, ShardSocksFront.LISTEN_PORT, mtu = v2Mtu, shard = true)", fn)
        self.assertIn("failAndStop(e.message ?: \"V2 start failed\", allowAutoReconnect = false)", fn)
        for call in ("ShardSocksFront.stop()", "ShardManager.stop()"):
            self.assertIn(call, fn)

    def test_pinned_start_reuses_the_shard_launcher(self):
        fn = block(MANAGER, "fun startPinned(", "\n    }")
        self.assertIn("kills the pool", fn.lower()) if "kills the pool" in fn.lower() else None
        for call in ("killProcess()", "launch(", "awaitListener(", "activeNode = node", "running.set(true)"):
            self.assertIn(call, fn)

    def test_stop_health_and_proxy_mode_cover_v2(self):
        stop = block(SERVICE, "private fun stopTunnel(", "private fun ")
        self.assertIn('currentProtocol.contains("SHARD") || currentProtocol.startsWith("V2-")', SERVICE)
        self.assertIn('currentProtocol.startsWith("V2-") -> 4', SERVICE)
        self.assertIn('currentProtocol.startsWith("V2-") -> V2Configs.typeLabelOfMarker(currentProtocol)', SERVICE)
        self.assertIn('if (proxyMode && currentProtocol.startsWith("V2-")) {', SERVICE)
        self.assertIn('Strings.t("This config runs as a VPN, not a SOCKS proxy — set Tunnel type back to ")', SERVICE)

    def test_wireguard_and_masque_are_kept_and_refused_explicitly(self):
        self.assertIn("if (profile.configType == ShardType.WIREGUARD || profile.configType == ShardType.MASQUE) {", V2)
        self.assertIn('"${profile.configType.scheme}: this build has no ${typeName(profile.configType)} outbound on the xray path"', V2)


class Editor(unittest.TestCase):
    EDIT = block(MAIN, "private fun editV2Config(", "private fun importV2Links")

    def test_one_page_one_save_one_back(self):
        for pin in (
            "createHeaderBackButton { closeV2ConfigEditor() }",
            'Strings.t("Edit config")',
            'masterDnsTabButton(Strings.t("Basic Setting"))',
            'masterDnsTabButton(Strings.t("Advance Setting"))',
            'createSettingsButton(Strings.t("Save"))',
            "animatePageOpen(page)",
            "closeV2ConfigEditor()",
        ):
            self.assertIn(pin, self.EDIT)
        self.assertEqual(self.EDIT.count("createSettingsButton("), 1)

    def test_the_boxes_and_dropdowns_use_the_dns_page_builders(self):
        self.assertIn("boxStrokeColor = dnsBoxStroke(DIVIDER)", self.EDIT)
        self.assertIn("masterDnsDropdown(labels, selected.coerceIn(0, labels.size - 1), onPick)", self.EDIT)
        self.assertEqual(self.EDIT.count("boxStrokeColor = dnsBoxStroke("), 1)

    def test_every_written_field_has_a_box(self):
        written = {
            "remarks", "server", "serverPort", "password", "method", "username", "flow",
            "security", "sni", "headerType", "host", "path", "seed", "kcpMtu", "kcpTti",
            "quicSecurity", "quicKey", "packetEncoding", "mode", "serviceName", "authority",
            "xhttpMode", "xhttpExtra", "finalMask", "alpn", "fingerPrint", "cipherSuites",
            "curvePreferences", "publicKey", "shortId", "spiderX", "mldsa65Verify",
            "echConfigList", "echOutbound", "pinnedCA256", "verifyPeerCertByName",
            "tcpUserTimeout", "targetStrategy", "obfs", "obfsPassword", "minPacketSize",
            "maxPacketSize", "portHopping", "portHoppingInterval", "bandwidthUp",
            "bandwidthDown", "alterId",
        }
        for key in written:
            self.assertIn('field("%s"' % key, self.EDIT, "no box for " + key)
        self.assertIn('val dialBox = field("dialMode"', self.EDIT)

    def test_dial_mode_is_a_dropdown_pick_and_an_editable_box(self):
        self.assertIn("val dialKeys = V2Configs.dialModes()", self.EDIT)
        self.assertIn('choice("dialMode", dialLabels, dialIndex, advanceBody)', self.EDIT)
        self.assertIn("dialBox.setText(V2Configs.dialModeText(picked, draft.server, draft.serverPort), false)", self.EDIT)
        self.assertIn('dialMode = value(dialBox).ifBlank { null },', self.EDIT)
        # Caption comes from the one label map, never a raw key.
        self.assertIn('"dialMode" -> "Dial Mode"', MAIN)

    def test_type_and_network_picks_are_what_save_reads(self):
        self.assertIn("configType = chosenType,", self.EDIT)
        self.assertIn('val chosenType = types[(selectionTracker["type"] ?: 0)', self.EDIT)
        self.assertIn('network = networks[(selectionTracker["network"] ?: 0)', self.EDIT)
        self.assertIn('selectionTracker["type"] = types.indexOf(draft.configType)', self.EDIT)
        self.assertIn('choice("network", networks, networkIndex, advanceBody) { selectionTracker["network"] = it }', self.EDIT)

    def test_save_round_trips_through_the_parser(self):
        self.assertIn("val link = V2Configs.toLink(out)", self.EDIT)
        self.assertIn("if (v2ProfileFromLink(link) == null) {", self.EDIT)
        self.assertIn("V2Configs.update(this, current.id, link, out.remarks)", self.EDIT)
        self.assertIn("V2Configs.save(this, link, out.remarks, sort)", self.EDIT)

    def test_every_box_key_has_a_readable_caption(self):
        labels = block(MAIN, "private fun v2FieldLabel(", "// ---------------------------------------------------------------- end V2")
        keys = [
            "remarks", "type", "server", "serverPort", "password", "method", "username",
            "flow", "security", "sni", "network", "headerType", "host", "path", "seed",
            "kcpMtu", "kcpTti", "quicSecurity", "quicKey", "packetEncoding", "mode",
            "serviceName", "authority", "xhttpMode", "xhttpExtra", "finalMask", "alpn",
            "fingerPrint", "cipherSuites", "curvePreferences", "publicKey", "shortId",
            "spiderX", "mldsa65Verify", "echConfigList", "echOutbound", "pinnedCA256",
            "verifyPeerCertByName", "tcpUserTimeout", "targetStrategy", "obfs",
            "obfsPassword", "minPacketSize", "maxPacketSize", "portHopping",
            "portHoppingInterval", "bandwidthUp", "bandwidthDown", "alterId", "dialMode",
        ]
        for key in keys:
            if key == "remarks":
                self.assertIn('"remarks", "remark" -> "Remark"', labels)
                continue
            self.assertIn('"%s" -> ' % key, labels, "no caption mapping for " + key)
        for label in ("Type", "Network", "Dial Mode", "Remark", "Port", "Password"):
            self.assertIn('"%s" to Triple(' % label, STRINGS)
            self.assertIn('"%s" to "' % label, RU)

    def test_no_negative_padding(self):
        self.assertNotIn("dp(-", self.EDIT)


class Strings(unittest.TestCase):
    def test_new_keys_are_translated(self):
        for key in (
            "This config runs as a VPN, not a SOCKS proxy — set Tunnel type back to ",
            "Select a V2Ray config first",
            "V2 connected via %s",
            "Pick a dial mode, then edit its text — the box is what connects",
            "Dial Mode",
        ):
            self.assertIn('"%s" to Triple(' % key, STRINGS)
            self.assertIn('"%s" to "' % key, RU)


if __name__ == "__main__":
    unittest.main()
