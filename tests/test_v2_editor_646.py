"""3.5.44 (646): the real gaps of the V2 editor and the saved links.

Static source contracts (no phone, no Kotlin compiler):

 1. SOCKS keeps the shared query (dialMode, fm, tut, targetStrategy…) on save
    and re-reads it on parse; a password without a username survives as
    ":password" instead of being dropped.
 2. Shadowsocks reads the shared query too, so ws/tls/fm/dialMode/targetStrategy
    no longer collapse to plain tcp on save.
 3. Hysteria2 writes its pin as pinSHA256 (the reference's key); parse keeps
    reading pcs for links saved before.
 4. WireGuard's targetStrategy is written into the link and read back.
 5. Trojan's flow is kept on edit/save like VLESS's, and the editor shows it.
 6. The ECH outbound is a whole outbound JSON appended to the config's
    outbounds, with tlsSettings.echSockopt.dialerProxy naming its tag — the
    pinned core reads echSockopt, not a text `echOutbound` in tlsSettings.
 7. A broken finalMask / XHTTP extra JSON is named in notes() (logged), not
    dropped in silence.
 8. Network aliases splithttp and raw map to xhttp and tcp.
 9. Save refuses a port above 65535 and a broken dialMode with the core's own
    grammar (ShardDialMode, ported from the fork's parseDialMode/decoy.Parse).
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


MAIN = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
V2 = read("app/src/main/java/com/msnguard/vpn/V2Configs.kt")
FMTS = read("app/src/main/java/com/msnguard/vpn/shard/ShardFmts.kt")
BASE = read("app/src/main/java/com/msnguard/vpn/shard/ShardFmtBase.kt")
PROFILE = read("app/src/main/java/com/msnguard/vpn/shard/ShardProfile.kt")
BUILDER = read("app/src/main/java/com/msnguard/vpn/shard/ShardOutboundBuilder.kt")
CONFIGS = read("app/src/main/java/com/msnguard/vpn/ShardConfigs.kt")
DIALMODE = read("app/src/main/java/com/msnguard/vpn/shard/ShardDialMode.kt")


def block(source, start, end):
    i = source.index(start)
    j = source.index(end, i)
    return source[i:j]


def has(test, source, pin):
    test.assertTrue(pin in source, "missing: " + pin[:80])


class SocksAndShadowsocks(unittest.TestCase):
    SOCKS = block(FMTS, "internal object SocksFmt", "internal object Hysteria2Fmt")
    SS = block(FMTS, "internal object ShadowsocksFmt", "internal object SocksFmt")

    def test_socks_parse_reads_the_shared_query(self):
        has(self, self.SOCKS, "if (!uri.rawQuery.isNullOrEmpty()) getItemFormQuery(c, getQueryParam(uri))")
        has(self, self.SOCKS, "uri.port !in 1..65535")

    def test_socks_password_without_username_survives(self):
        # toLink writes "user:password" with an empty user ("...:pw"), parse splits on ":".
        has(self, V2, "p.username.orEmpty() + \":\" + p.password.orEmpty(),")
        has(self, self.SOCKS, "if (parts.size == 2) { c.username = parts[0]; c.password = parts[1] }")

    def test_socks_password_without_username_is_named_in_the_log(self):
        # The core sends credentials only with a user, so the builder says so
        # instead of dropping the password in silence.
        has(self, BUILDER, 'if (p.configType == ShardType.SOCKS && p.username.isNullOrEmpty() && !p.password.isNullOrEmpty()) {')
        has(self, BUILDER, '"socks password without a username: the core sends credentials only with a user; "')

    def test_shadowsocks_reads_the_shared_query_before_the_plugin(self):
        q = self.SS.index("getItemFormQuery(config, qp)")
        plugin = self.SS.index('qp["plugin"]?.contains("obfs=http")')
        self.assertLess(q, plugin)
        has(self, self.SS, "uri.port !in 1..65535")

    def test_shared_query_reads_every_key_these_links_write(self):
        for pin in (
            'config.dialMode = qp["dialMode"]',
            'config.finalMask = qp["fm"]',
            'config.tcpUserTimeout = ShardTcpUserTimeout.parse(qp["tut"])',
            'config.targetStrategy = qp["targetStrategy"] ?: qp["ts"]',
            'config.network = ShardNetwork.fromString(qp["type"] ?: ShardNetwork.TCP)',
        ):
            has(self, BASE, pin)


class Hysteria2PinAndWireguardStrategy(unittest.TestCase):
    HY2 = block(FMTS, "internal object Hysteria2Fmt", "internal object VmessFmt")
    WG = block(FMTS, "internal object WireguardFmt", "internal object MasqueFmt")

    def test_hysteria2_writes_pinSHA256(self):
        has(self, V2, 'add(if (p.configType == ShardType.HYSTERIA2) "pinSHA256" else "pcs", p.pinnedCA256)')

    def test_hysteria2_parse_reads_pinSHA256_and_falls_back_to_pcs(self):
        has(self, self.HY2, 'pinnedCA256 = qp["pinSHA256"]?.trim()?.nullIfBlank() ?: pinnedCA256')

    def test_wireguard_writes_and_reads_target_strategy(self):
        has(self, V2, 'wadd("targetStrategy", p.targetStrategy)')
        has(self, self.WG, 'targetStrategy = qp["targetStrategy"]?.trim()?.takeIf { it.isNotBlank() }')


class TrojanFlow(unittest.TestCase):
    def test_from_editor_keeps_trojan_flow(self):
        has(self, V2, 'flow = if (isVless || type == ShardType.TROJAN) picks["flow"]?.ifBlank { null } else draft.flow,')

    def test_editor_shows_flow_for_trojan(self):
        trojan = block(MAIN, "if (isTrojan) {", "if (isSs) {")
        has(self, trojan, 'text("password", Strings.t("ID"), form)')
        has(self, trojan, 'pick("flow", Strings.t("flow"), V2Configs.flowOptions(), form)')

    def test_builder_writes_trojan_flow(self):
        has(self, BUILDER, 'ShardType.TROJAN -> {')
        trojan = block(BUILDER, "ShardType.TROJAN -> {", "ShardType.SHADOWSOCKS -> {")
        has(self, trojan, 'if (!p.flow.isNullOrBlank()) put("flow", p.flow)')


class EchOutbound(unittest.TestCase):
    def test_tls_settings_no_longer_carries_text_echoutbound(self):
        self.assertNotIn('tls.put("echOutbound", p.echOutbound)', BUILDER)
        has(self, BUILDER, 'tls.put("echSockopt", JSONObject().put("dialerProxy", it.getString("tag")))')

    def test_builder_validates_and_returns_the_ech_outbound(self):
        for pin in (
            "fun echOutbound(p: ShardProfile): JSONObject? {",
            "fun echApplies(p: ShardProfile): Boolean = when (p.configType) {",
            "ShardType.MASQUE -> true",
            'if (tag.isNullOrBlank() || tag == "direct" || tag == "block" || tag.startsWith("proxy")) {',
            "if (p.echConfigList.isNullOrBlank()) return ECH_NEEDS_CONFIG_LIST",
            "echProblem(p)?.let { throw Unsupported(it) }",
            "const val ECH_INVALID_JSON =",
            "const val ECH_NEEDS_CONFIG_LIST =",
            "const val ECH_INVALID_TAG =",
        ):
            has(self, BUILDER, pin)

    def test_config_appends_the_ech_outbound_after_every_other_outbound(self):
        has(self, CONFIGS, "ShardOutboundBuilder.echOutbound(node.toShardProfile())?.let { ech ->")
        has(self, CONFIGS, "outbounds.put(ech)")
        has(self, CONFIGS, 'is already used by another outbound; ')

    def test_save_refuses_a_broken_echoutbound_json(self):
        has(self, MAIN, 'if (!jsonOk(out.echOutbound)) {')
        has(self, MAIN, 'fail("echOutbound", Strings.t("echOutbound raw JSON, format: { OutboundObject }"))')


class BrokenJsonIsNamed(unittest.TestCase):
    def test_notes_name_broken_xhttp_extra_and_finalmask(self):
        has(self, BUILDER, 'out.add("xhttp extra: not a JSON object; ignored, the transport runs without it")')
        has(self, BUILDER, 'out.add("fm: not a JSON object; ignored, no finalmask is written")')
        has(self, BUILDER, 'out.add(\n                    "echOutbound: kept but not used')


class NetworkAliases(unittest.TestCase):
    def test_splithttp_and_raw_map_to_their_transport(self):
        has(self, PROFILE, '"xhttp", "splithttp" -> XHTTP')
        has(self, PROFILE, '"tcp", "raw" -> TCP')

    def test_editor_and_parser_store_the_canonical_name(self):
        has(self, BASE, "config.network = ShardNetwork.fromString(qp[\"type\"] ?: ShardNetwork.TCP)")
        has(self, V2, 'ShardNetwork.fromString(picks["network"] ?: draft.network ?: ShardNetwork.TCP)')


class SaveValidation(unittest.TestCase):
    def test_port_above_65535_is_refused(self):
        has(self, MAIN, "val portOk = if (portText.isEmpty()) isHy2 else portNum != null && portNum in 1..65535")
        has(self, MAIN, 'fail("serverPort", Strings.t("Enter a valid port"))')

    def test_broken_dialmode_is_refused_with_the_cores_reason(self):
        has(self, MAIN, "com.msnguard.vpn.shard.ShardDialMode.problem(out.dialMode)?.let { why ->")
        has(self, MAIN, 'fail("dialMode", why)')
        has(self, MAIN, 'ConnectionLog.record("V2 config not saved: $why")')

    def test_dialmode_grammar_is_the_cores(self):
        for pin in (
            "internal object ShardDialMode {",
            'private const val DECOY = "Decoy222"',
            'if (entry.startsWith("$DECOY.")) {',
            '"oob", "oob4", "oob6" -> "oob"',
            '"ttl", "ttl4", "ttl6" -> "ttl"',
            'if (!seen.add(name + family)) return "duplicate $name$family option in dialMode: $d"',
            'val min = if (name == "ttl") 1 else 0',
            "if (n < min || n > 255) return \"invalid dialMode: $d\"",
            "can't be combined with",
            "can't be combined with \\\"oob\\\" or \\\"ttl\\\"",
            "private const val TLS_RECORD_HEADER = 5",
            "if (method == \"hex\") {",
            "if (!validName(name) || (!explicitDrop && !name.contains('.'))) return false",
            "private fun isIPv4Literal(name: String): Boolean {",
        ):
            has(self, DIALMODE, pin)

    def test_dialmode_blank_is_valid(self):
        has(self, DIALMODE, "if (d.isEmpty()) return null")


if __name__ == "__main__":
    unittest.main()
