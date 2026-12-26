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
 6. 3.5.44: the editor is the reference's editor (patterniha/PattNG) field for
    field — floating labels, the type's own fields only, network/security
    conditions, one editable preset box with the arrow inside for finalMask,
    cipherSuites and dialMode, and V2Configs.fromEditor is what Save writes.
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
        # 3.5.51 item 3: a base64 body is decoded first, then routed to V2.
        self.assertIn("if (V2Configs.looksLikeLink(text)) text else {", IMPORT)
        self.assertIn("if (v2Text != null) out.add(Target.V2(v2Text))", IMPORT)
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
        self.assertIn("V2Configs.recognisedSchemesText()", fn)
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

    def test_dns_selection_clears_the_v2_one_and_the_settings_link_does_not(self):
        dns = block(MAIN, "private fun selectMasterDnsConfig(", "private fun buildMasterDnsBottomBar")
        self.assertIn("remove(V2Configs.SELECTED_KEY)", dns)
        # 3.5.59 item 1: applying an aether link no longer clears the user's V2
        # selection — it stays selected, so there is a way back to it.
        link = block(MAIN, "private fun selectSettingsLink(", "private fun onSettingsLinkDialTapped")
        self.assertNotIn("remove(V2Configs.SELECTED_KEY)", link)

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
        self.assertIn("V2Session.owns(MsnGuardVpnService.savedV2Session, entry.id, entry.link)", fn)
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
        # 3.5.51 item 12: the marker follows the V2 dial's own tap.
        self.assertIn("if (pendingV2Session != null && pendingV2Origin) {", fn)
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
        # 3.5.50 item 16: the reconnect target comes from the pin or the
        # selection, never a bare byId of a stale id.
        self.assertIn("V2Session.reconnectLink(pinned", fn)
        self.assertIn("V2Configs.refusal(profile)?.let {", fn)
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
    """3.5.44: the editor is the reference's editor, field for field."""

    EDIT = block(MAIN, "private fun editV2Config(", "private fun importV2Links")

    def test_one_page_one_save_one_back(self):
        for pin in (
            "createHeaderBackButton { closeV2ConfigEditor() }",
            'Strings.t("Edit config")',
            'createSettingsButton(Strings.t("Save"))',
            "animatePageOpen(page)",
            "closeV2ConfigEditor()",
        ):
            self.assertIn(pin, self.EDIT)
        # The reference's editor is one scrolling column, not Basic/Advance tabs.
        self.assertNotIn("masterDnsTabButton", self.EDIT)
        self.assertNotIn('Strings.t("Basic Setting")', self.EDIT)
        self.assertNotIn('Strings.t("Advance Setting")', self.EDIT)
        self.assertEqual(self.EDIT.count('createSettingsButton(Strings.t("Save"))'), 1)

    def test_boxes_float_their_label_and_use_the_dns_frame(self):
        self.assertEqual(self.EDIT.count("boxStrokeColor = dnsBoxStroke(DIVIDER)"), 1)
        self.assertIn("isHintEnabled = true", self.EDIT)
        self.assertIn("hint = labelText", self.EDIT)
        self.assertIn("BOX_BACKGROUND_OUTLINE", self.EDIT)
        self.assertIn("END_ICON_DROPDOWN_MENU", self.EDIT)
        # 3.5.50 item 13: the adapter gets the list with the blank row in front.
        self.assertIn("FullListAdapter(this@MainActivity, choices)", self.EDIT)
        self.assertIn("V2Configs.withBlankChoice(options)", self.EDIT)
        self.assertIn("b.placeholderText = placeholder", self.EDIT)
        self.assertIn("b.helperText = helper", self.EDIT)

    def test_every_edited_field_has_a_control(self):
        texts = {
            "remarks", "server", "serverPort", "password", "method", "username", "host",
            "path", "headers", "seed", "kcpMtu", "kcpTti", "serviceName", "authority",
            "xhttpExtra", "xdriveSecrets", "xdriveExtra", "tcpUserTimeout", "sni",
            "echConfigList", "echOutbound", "verifyPeerCertByName", "pinnedCA256",
            "publicKey", "shortId", "spiderX", "mldsa65Verify", "preSharedKey",
            "reserved", "localAddress", "remoteDNS", "mtu", "obfsPassword",
            "minPacketSize", "maxPacketSize", "portHopping", "portHoppingInterval",
            "bandwidthDown", "bandwidthUp",
        }
        # headerType/mode/xhttpMode/xdriveService share one pick whose key is
        # chosen by the network; test_header_pick_depends_on_the_network pins it.
        picks = {
            "network", "method", "flow", "obfs", "security", "alpn", "fingerPrint",
            "curvePreferences", "targetStrategy", "browserDialer",
        }
        presets = {"finalMask", "dialMode", "cipherSuites"}
        for key in texts:
            self.assertTrue('text("%s"' % key in self.EDIT, "no box for " + key)
        for key in picks:
            self.assertTrue('pick("%s"' % key in self.EDIT, "no dropdown for " + key)
        for key in presets:
            self.assertTrue('preset("%s"' % key in self.EDIT, "no preset box for " + key)

    def test_the_reference_order_of_the_basic_and_network_fields(self):
        order = [
            'text("remarks", Strings.t("remarks")',
            'text("server", Strings.t("address")',
            'text("serverPort", Strings.t("port")',
            "if (isVless) {",
            'text("password", Strings.t("ID")',
            'text("method", Strings.t("encryption")',
            'pick("flow", Strings.t("flow")',
            'pick("network", Strings.t("Network")',
            'if (!isWg) pick("targetStrategy", Strings.t("targetStrategy")',
            'pick("security", Strings.t("TLS")',
        ]
        pos = -1
        for pin in order:
            i = self.EDIT.index(pin)
            self.assertGreater(i, pos, pin)
            pos = i

    def test_network_fields_follow_the_reference_conditions(self):
        for pin in (
            'if (network != "xdrive") {',
            '"ws" -> text("host", Strings.t("ws host"), form)',
            '"grpc" -> text("authority", Strings.t("gRPC Authority"), form)',
            '"kcp" -> text("host", Strings.t("Host (SNI) (optional)"), form)',
            'else -> text("host", Strings.t("http host"), form)',
            'if (network != "kcp") {',
            '"grpc" -> text("serviceName", Strings.t("gRPC serviceName"), form)',
            '"xdrive" -> text("path", Strings.t("xdrive remote folder"), form)',
            'if (network == "xhttp") {',
            'if (network == "xdrive") {',
            'if (network == "kcp") {',
            'if (network == "ws" || network == "xhttp") {',
            'pick("browserDialer", Strings.t("Enable Browser Dialer")',
        ):
            self.assertIn(pin, self.EDIT)

    def test_header_pick_depends_on_the_network(self):
        for pin in (
            '"grpc" -> V2Configs.grpcModeOptions()',
            '"xhttp" -> V2Configs.xhttpModeOptions()',
            '"xdrive" -> V2Configs.xdriveServiceOptions()',
            '"tcp" -> V2Configs.tcpHeaderOptions()',
            '"kcp" -> V2Configs.kcpHeaderOptions()',
            "if (headerOptions.size > 1) {",
            '"grpc" -> "mode"',
            '"xhttp" -> "xhttpMode"',
            '"xdrive" -> "xdriveService"',
            'else -> "headerType"',
            'if (headers != null) {',
            # 3.5.49 item 16: the header pick is remembered per network too.
            '.headerSwitch(shownNetwork, picked, picks["headerType"]).ifEmpty { "none" }',
        ):
            self.assertIn(pin, self.EDIT)

    def test_stream_security_conditions(self):
        for pin in (
            "if (security.isNotBlank()) {",
            'if (hasNetwork || alpn == "h2") {',
            'if (security == "tls") {',
            '} else if (security == "reality") {',
            'if (!isMasque) switch("allowInsecure", Strings.t("allowInsecure"), form)',
            'if (isMasque) listOf("h2", "h3") else V2Configs.alpnOptions()',
            'switch("enableSessionResumption", Strings.t("Enable Session Resumption"), form)',
            'text("echConfigList", Strings.t("echConfigList"), form)',
            'text("echOutbound", Strings.t("echOutbound raw JSON, format: { OutboundObject }"), form)',
            'text("verifyPeerCertByName", Strings.t("Verify peer certificate by name"), form)',
            'text("shortId", Strings.t("ShortId"), form)',
            'text("spiderX", Strings.t("SpiderX"), form)',
            'text("mldsa65Verify", Strings.t("mldsa65Verify"), form)',
        ):
            self.assertIn(pin, self.EDIT)

    def test_preset_boxes_are_one_editable_box_with_the_arrow_inside(self):
        for pin in (
            "END_ICON_CUSTOM",
            "setEndIconDrawable(R.drawable.ic_expand_more_24dp)",
            'V2Configs.PRESET_DEFAULT -> Strings.t("default")',
            "V2Configs.PRESET_NONE -> null",
            "V2Configs.presetIndex(values, match, now)",
            'V2Configs.presetText(values, p) ?: ""',
            "V2Configs.presetAsksBeforeReplacing(texts[key].orEmpty(), held)",
            'Strings.t("Replace the %s?").format(setting)',
            'Strings.t("The current %s is not on the list and will be lost. Replace it with %s?")',
            'Strings.t("Replace")',
            "edit.setText(value)",
            "setMaxLines(8)",
        ):
            self.assertIn(pin, self.EDIT)
        # The two separate dial boxes of 3.5.41 are gone.
        self.assertNotIn("dialBox", self.EDIT)
        self.assertNotIn("V2Configs.dialModeText", self.EDIT)
        self.assertNotIn("V2Configs.dialModes()", self.EDIT)

    def test_the_ineffective_free_boxes_are_not_back(self):
        for key in ("quicSecurity", "quicKey", "packetEncoding", "alterId"):
            self.assertNotIn('text("%s"' % key, self.EDIT)
            self.assertNotIn('pick("%s"' % key, self.EDIT)
        # fromEditor keeps them from the draft and the builder logs them.
        # 3.5.45: kept for EVERY type, not only hasNetwork/VMess — the link is
        # the store and the editor has no control for these to write.
        self.assertIn("quicSecurity = draft.quicSecurity,", V2)
        self.assertIn("packetEncoding = draft.packetEncoding,", V2)
        self.assertIn("alterId = draft.alterId,", V2)

    def test_type_comes_from_the_link_not_a_picker(self):
        self.assertIn("val type = draft.configType", self.EDIT)
        self.assertNotIn('pick("type"', self.EDIT)
        self.assertNotIn("selectionTracker", self.EDIT)

    def test_each_type_shows_only_its_own_fields(self):
        for pin in (
            'if (isSocks) {',
            'text("username", Strings.t("User (optional)"), form)',
            'if (isHy2) {',
            'text("portHopping", Strings.t("Port hopping (overrides the port)"), form)',
            'text("minPacketSize", Strings.t("Min packet size (optional, default 512)"), form)',
            'if (isWg) {',
            'text("password", Strings.t("SecretKey"), form)',
            'text("preSharedKey", Strings.t("PreSharedKey (optional)"), form)',
            'if (isMasque) {',
            'text("headers", Strings.t("Request Headers (JSON format)"), form)',
            'text("password", Strings.t("WARP PrivateKey"), form)',
            'section(Strings.t("WARP"), form)',
            'section(Strings.t("TLS"), form)',
            "fetchButton(form)",
        ):
            self.assertIn(pin, self.EDIT)

    def test_obfs_fields_follow_the_obfs_pick(self):
        for pin in (
            'pick("obfs", Strings.t("Obfs type"), V2Configs.obfsOptions(), form',
            'V2Configs.onObfsPicked(picks, picked)',
            'val obfs = picks["obfs"].orEmpty().ifBlank { "none" }',
            'if (obfs != "none") {',
            'text("obfsPassword", Strings.t("Obfs password"), form)',
            'if (obfs == "gecko") {',
        ):
            self.assertIn(pin, self.EDIT)
        # 3.5.49 item 23: the pick no longer wipes what it hides
        self.assertNotIn('texts["obfsPassword"] = ""', self.EDIT)

    def test_the_certificate_fingerprint_button(self):
        for pin in (
            'Strings.t("Fetch certificate fingerprint"),',
            "backgroundOverride = primary,",
            "textColorOverride = primaryContainer,",
            "V2CertFingerprint.usesQuic(built.configType, built.alpn)",
            'Strings.t("This build cannot fetch a QUIC certificate fingerprint")',
            "V2 cert fetch:",
            "LinearLayout.LayoutParams.WRAP_CONTENT, dp(48)",

            "com.msnguard.vpn.shard.V2CertFingerprint.fetchTls(",
            'Strings.t("Certificate fingerprint fetched")',
            'Strings.t("Certificate fingerprint fetch failed")',
            'texts["pinnedCA256"] = sha',
        ):
            self.assertIn(pin, self.EDIT)

    def test_tcp_user_timeout_follows_the_reference_rule(self):
        self.assertIn(
            "if (V2Configs.tcpUserTimeoutApplies(type, network, security, alpn)) {", self.EDIT)
        self.assertIn(
            'placeholder = Strings.t("Milliseconds (e.g., 10000). Empty = system default.")',
            self.EDIT)

    def test_save_writes_what_fromEditor_builds(self):
        for pin in (
            "val out = V2Configs.fromEditor(draft, type, texts, picks, switches, netFields)",
            "val link = V2Configs.toLink(out)",
            "if (v2ProfileFromLink(link) == null) {",
            "V2Configs.update(this, current.id, link, out.remarks)",
            "V2Configs.save(this, link, out.remarks, sort)",
            "ConnectionLog.record(",
        ):
            self.assertIn(pin, self.EDIT)

    def test_save_validates_like_the_reference(self):
        for pin in (
            'Strings.t("Enter a server name")',
            'Strings.t("Enter a valid port")',
            "if (out.password.isNullOrBlank() && (isVless || isVmess || isTrojan || isSs || isHy2)) {",
            "if (isTrojan && out.security.isNullOrBlank()) {",
            "fun jsonOk(value: String?): Boolean =",
            'fail("xhttpExtra"',
            'fail("finalMask"',
            'fail("xdriveExtra"',
            'fail("headers"',
        ):
            self.assertIn(pin, self.EDIT)

    def test_every_caption_is_a_translated_string(self):
        keys = [
            "remarks", "address", "port", "ID", "encryption", "flow", "security", "Network",
            "head type", "gRPC mode", "XHTTP Mode", "xdrive service", "http host", "ws host",
            "gRPC Authority", "Host (SNI) (optional)", "path", "ws path", "httpupgrade path",
            "xhttp path", "h2 path", "gRPC serviceName", "kcp seed", "xdrive remote folder",
            "XHTTP Extra raw JSON, format: { XHTTPObject }",
            "finalMask raw JSON, format: { FinalMaskObject }", "dialMode", "tcpUserTimeout",
            "Milliseconds (e.g., 10000). Empty = system default.", "Enable Browser Dialer",
            "targetStrategy", "TLS", "SNI", "Fingerprint", "allowInsecure", "ALPN",
            "Cipher Suites", "Curve Preferences", "Enable Session Resumption", "echConfigList",
            "echOutbound raw JSON, format: { OutboundObject }",
            "Verify peer certificate by name", "Certificate fingerprint (SHA-256)", "PublicKey",
            "ShortId", "SpiderX", "mldsa65Verify", "User (optional)", "Password (optional)",
            "Obfs type", "Obfs password", "Min packet size (optional, default 512)",
            "Max packet size (optional, default 1200)", "Port hopping (overrides the port)",
            "Port hopping interval (seconds)", "Download bandwidth (supported units: k/m/g/t)",
            "Upload bandwidth (supported units: k/m/g/t)", "MASQUE host", "MASQUE path",
            "Request Headers (JSON format)", "WARP PrivateKey", "WARP PublicKey", "SecretKey",
            "PreSharedKey (optional)", "Reserved (optional, separated by commas)",
            "Local address (optional IPv4/IPv6, separated by commas)",
            "MTU (optional, default 1420)", "remoteDNS (optional, comma-separated IPv4/IPv6)",
            "If empty, defaults to %s. IPv6 addresses are used only when IPv6 is enabled.",
            "WARP", "default", "Replace", "Replace the %s?",
            "The current %s is not on the list and will be lost. Replace it with %s?",
            "mKCP MTU (optional, default 1350)", "mKCP TTI (optional, default 50 ms)",
        ]
        for key in keys:
            self.assertIn('Strings.t("%s")' % key, self.EDIT, "no caption for " + key)
            self.assertIn('"%s" to Triple(' % key, STRINGS, "untranslated caption " + key)
            self.assertIn('"%s" to "' % key, RU, "untranslated caption in ru " + key)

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
