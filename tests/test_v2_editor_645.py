"""3.5.44 (645): the V2 editor closed against the reference (patterniha/PattNG).

Static source contracts (no phone, no Kotlin compiler):

 1. a saved VMess link keeps every parameter the editor can set (finalMask,
    ECH, transport details, targetStrategy, browserDialer, xdrive, quic,
    packetEncoding) and VmessFmt.parse reads them back;
 2. the reference's option lists keep their blank first item (security,
    fingerprint, ALPN, curvePreferences, flow) and grpc has no "guna";
 3. finalMask presets match structurally, so a preset written with another
    spacing or key order shows its name and asks no replace question;
 4. the field boxes follow the reference's geometry (16sp, multi-line text
    boxes, a filled fetch button that wraps its text);
 5. SOCKS carries dialMode and tcpUserTimeout as the reference's screen does,
    and WireGuard carries dialMode/targetStrategy before its protocol fields;
 6. the QUIC half of the fetch button says so in the screen and the log, and
    the builder's notes are logged on the V2 connect path;
 7. obfs stays "none" after a pick, and only a pick that changes the fields
    rebuilds the form (keeping the scroll position).
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


MAIN = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
SERVICE = read("app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt")
V2 = read("app/src/main/java/com/msnguard/vpn/V2Configs.kt")
FMTS = read("app/src/main/java/com/msnguard/vpn/shard/ShardFmts.kt")
CERT = read("app/src/main/java/com/msnguard/vpn/shard/V2CertFingerprint.kt")
BUILDER = read("app/src/main/java/com/msnguard/vpn/shard/ShardOutboundBuilder.kt")


def block(source, start, end):
    i = source.index(start)
    j = source.index(end, i)
    return source[i:j]


def has(test, source, pin):
    test.assertTrue(pin in source, "missing: " + pin[:70])


class VmessRoundTrip(unittest.TestCase):
    WRITE = block(V2, "private fun vmessJson(p: ShardProfile): String {", "return \"vmess://\"")
    PARSE = block(FMTS, "internal object VmessFmt {", "internal object WireguardFmt")

    def test_every_editor_parameter_is_written(self):
        for key in (
            '"fm"', '"ech"', '"echOutbound"', '"mode"', '"xhttpMode"', '"serviceName"',
            '"authority"', '"seed"', '"mtu"', '"tti"', '"extra"', '"xdriveService"',
            '"xdriveSecrets"', '"xdriveExtra"', '"browserDialer"', '"targetStrategy"',
            '"quicSecurity"', '"key"', '"packetEncoding"', '"pbk"', '"sid"', '"spx"', '"pqv"',
        ):
            has(self, self.WRITE, key)

    def test_the_classic_fields_keep_the_reference_meaning(self):
        for pin in (
            'put("net", net)',
            "ShardNetwork.KCP -> {",
            "ShardNetwork.GRPC -> {",
            'put("type", p.mode.orEmpty())',
            'put("host", p.authority.orEmpty())',
            'put("path", p.serviceName.orEmpty())',
            'put("insecure", if (p.insecure == true) "1" else "0")',
            'put("esr", if (p.enableSessionResumption == true) "1" else "")',
        ):
            has(self, self.WRITE, pin)

    def test_the_parse_reads_all_of_them_back(self):
        for pin in (
            'xhttpMode = s("xhttpMode")',
            'xhttpExtra = s("extra")',
            'xdriveService = s("xdriveService")',
            'xdriveSecrets = s("xdriveSecrets")',
            'xdriveExtra = s("xdriveExtra")',
            'browserDialerMode = s("browserDialer")',
            'targetStrategy = s("targetStrategy")',
            'quicSecurity = s("quicSecurity")',
            'quicKey = s("key")',
            'packetEncoding = s("packetEncoding")',
            'echConfigList = s("ech")',
            'echOutbound = s("echOutbound")',
            'finalMask = s("fm")',
            'dialMode = s("dialMode")',
            'tcpUserTimeout = ShardTcpUserTimeout.parse(j.optString("tut"))',
            'kcpMtu = s("mtu")?.toIntOrNull()',
            'kcpTti = s("tti")?.toIntOrNull()',
            'publicKey = s("pbk")',
            'shortId = s("sid")',
            'spiderX = s("spx")',
            'mldsa65Verify = s("pqv")',
            '"reality" -> "reality"',
            'enableSessionResumption = ShardUtils.boolOf(j.optString("esr")) == true',
            'true -> true',
            # 3.5.46: "0" and absent both read false (the reference's default)
            'else -> false',
        ):
            has(self, self.PARSE, pin)

    def test_the_grpc_and_kcp_classic_keys_are_read(self):
        for pin in (
            'mode = s("type")',
            'serviceName = s("path")',
            'authority = s("host")',
            'seed = s("path")',
            'if (mode == null) mode = s("mode")',
        ):
            has(self, self.PARSE, pin)


class OptionLists(unittest.TestCase):
    def test_blank_first_item_is_back(self):
        for pin in (
            'fun streamSecurityOptions(): List<String> = listOf("", "tls", "reality")',
            'fun uTlsOptions(): List<String> = listOf("", "chrome", ',
            'fun alpnOptions(): List<String> = listOf("", "h3", ',
            'fun curvePreferencesOptions(): List<String> = listOf("", "X25519MLKEM768", ',
            'fun flowOptions(): List<String> = listOf("", "xtls-rprx-vision", ',
        ):
            has(self, V2, pin)

    def test_grpc_has_no_guna(self):
        has(self, V2, 'fun grpcModeOptions(): List<String> = listOf("gun", "multi")')
        self.assertNotIn('"guna"', V2)


class StructuralPresetMatch(unittest.TestCase):
    def test_json_is_compared_structurally_not_by_identity(self):
        has(self, V2, "if (match == \"JSON\") jsonEqual(other, k) else other == k")
        has(self, V2, "private fun jsonEqual(a: Any?, b: Any?): Boolean")
        has(self, V2, "if (a.length() != b.length()) return false")
        has(self, V2, "if (a is Number && b is Number) return a.toDouble() == b.toDouble()")
        has(self, V2, "private fun jsonValue(text: String): Any?")
        # A parsed JSONObject compares by identity on Android; the old code
        # compared two of them with == and so never matched a reordered preset.
        self.assertNotIn('"JSON" -> try { org.json.JSONObject(value) }', V2)

    def test_only_a_value_of_the_users_own_asks(self):
        has(self, V2, "fun presetAsksBeforeReplacing(text: String, held: Int?): Boolean =")
        has(self, V2, "text.isNotBlank() && (held == null || held == PRESET_NONE)")


class FieldGeometry(unittest.TestCase):
    TEXT = block(MAIN, "key: String, labelText: String, host: LinearLayout, numeric: Boolean = false,", "fun pick(")

    def test_text_boxes_are_16sp_and_multiline_like_the_reference(self):
        for pin in (
            "textSize = 16f",
            "inputType = if (numeric) InputType.TYPE_CLASS_NUMBER",
            "else InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE",
            "minLines = 1",
            "setMaxLines(maxLines)",
            "setHorizontallyScrolling(false)",
        ):
            has(self, self.TEXT, pin)
        self.assertNotIn("setSingleLine(true)", self.TEXT)

    def test_fetch_button_is_a_filled_wrapping_button(self):
        btn = block(MAIN, "fun fetchButton(host: LinearLayout) {", "rebuild = {")
        for pin in (
            'Strings.t("Fetch certificate fingerprint"),',
            "backgroundOverride = primary,",
            "textColorOverride = primaryContainer,",
            "LinearLayout.LayoutParams.WRAP_CONTENT, dp(48)",
        ):
            has(self, btn, pin)
        self.assertNotIn("addRow(host, button", btn)


class PerTypeFields(unittest.TestCase):
    def test_socks_carries_dial_mode_and_tcp_user_timeout(self):
        socks = block(MAIN, "if (isSocks) {", "if (isHy2) {")
        for pin in (
            'preset("dialMode", Strings.t("dialMode"), "dialMode",',
            "if (V2Configs.tcpUserTimeoutApplies(type, network, security, alpn)) {",
            'text("tcpUserTimeout", Strings.t("tcpUserTimeout"), form, numeric = true,',
        ):
            has(self, socks, pin)

    def test_wireguard_puts_dial_mode_and_target_first(self):
        wg = block(MAIN, "if (isWg) {", "if (isMasque) {")
        self.assertLess(wg.index('preset("dialMode"'), wg.index('text("password", Strings.t("SecretKey")'))
        self.assertLess(wg.index('pick("targetStrategy"'), wg.index('text("password", Strings.t("SecretKey")'))
        has(self, MAIN, 'if (!isWg) pick("targetStrategy", Strings.t("targetStrategy")')


class FetchAndNotes(unittest.TestCase):
    BTN = block(MAIN, "fun fetchButton(host: LinearLayout) {", "rebuild = {")

    def test_the_quic_half_says_so_in_screen_and_log(self):
        for pin in (
            "V2CertFingerprint.usesQuic(built.configType, built.alpn)",
            'Strings.t("This build cannot fetch a QUIC certificate fingerprint")',
            "toastShort(msg)",
            'ConnectionLog.record(\n                        "V2 cert fetch: $msg',
        ):
            has(self, self.BTN, pin)

    def test_the_tls_half_logs_ok_and_failed(self):
        has(self, self.BTN, 'ConnectionLog.record("V2 cert fetch: TLS $server:')
        has(self, self.BTN, " failed\")")
        # 3.5.48: the ok line also names the serverName it fetched for, and the
        # fetch uses the outbound's own serverName (3.5.48 item 24).
        has(self, self.BTN, ' ok" +')
        has(self, self.BTN, " · serverName=")
        has(self, self.BTN, 'optString("serverName")')
        has(self, self.BTN, 'Strings.t("Replace the %s?")')

    def test_uses_quic_follows_the_reference_rule(self):
        has(self, CERT, "fun usesQuic(type: ShardType, alpn: String?): Boolean {")
        has(self, CERT, "if (type == ShardType.HYSTERIA2) return true")
        has(self, CERT, "if (type != ShardType.MASQUE) return false")
        has(self, CERT, "return \"h2\" !in parts || \"h3\" in parts")

    def test_the_builder_notes_are_logged_on_the_v2_connect_path(self):
        has(self, SERVICE, "val v2Notes = com.msnguard.vpn.shard.ShardOutboundBuilder.notes(profile)")
        has(self, SERVICE, 'v2Notes.forEach { ConnectionLog.record("V2 note: $it") }')
        has(self, SERVICE, "unsupported = v2Notes,")
        for pin in (
            "insecure: the core removed allowInsecure",
            "the core's VMess has no alterId",
            "browserDialer=",
            "packetEncoding=",
            "quicSecurity/quicKey:",
        ):
            has(self, BUILDER, pin)


class ObfsAndRebuild(unittest.TestCase):
    def test_obfs_pick_stays_in_the_field(self):
        has(self, MAIN, 'V2Configs.onObfsPicked(picks, picked)')
        self.assertNotIn('picks["obfs"] = if (picked == "none") "" else picked', MAIN)
        # fromEditor still stores no obfs for "none".
        has(self, V2, 'obfs = if (isHy2) (obfsPick ?: if (obfsNonePicked) "none" else null) else draft.obfs,')
        # 3.5.51 item 7: none drops the mask password that was carried with a
        # mask; a lone obfs-password (no mask carried) stays untouched.
        has(self, V2, 'obfsPassword = obfsPasswordAfterPick(isHy2, obfsNonePicked, draft) { nb(it) },')
        # the user's decision (3.5.51 piece two, fix 2): the password is kept in
        # every case — beside an explicit none it stays in the link, not sent.
        has(self, V2, 'field("obfsPassword") ?: if (obfsNonePicked) draft.obfsPassword else null')
        has(self, V2, 'val obfsNonePicked = isHy2 && picks["obfs"]?.trim().equals("none", true) && !draft.obfs.isNullOrBlank()')

    def test_only_a_structural_pick_rebuilds(self):
        pick = block(MAIN, "fun pick(", "fun switch(")
        has(self, pick, "alsoText: Boolean = false, rebuilds: Boolean = false,")
        has(self, pick, "if (rebuilds) rebuild()")
        self.assertNotIn("\n                    rebuild()\n", pick)
        for pin in (
            'pick("network", Strings.t("Network"), V2Configs.networks(), form, rebuilds = true',
            'pick("security", Strings.t("TLS"), V2Configs.streamSecurityOptions(), form, rebuilds = true)',
            'pick("obfs", Strings.t("Obfs type"), V2Configs.obfsOptions(), form, rebuilds = true',
            'rebuilds = isMasque || (hasNetwork && (network == "xhttp" || network == "xdrive"))',
        ):
            has(self, MAIN, pin)

    def test_the_scroll_position_survives_a_rebuild(self):
        has(self, MAIN, "val keepY = scroll.scrollY")
        has(self, MAIN, "if (keepY > 0) scroll.post { scroll.scrollTo(0, keepY) }")


if __name__ == "__main__":
    unittest.main()
