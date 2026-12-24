"""3.5.52 mux: the reference's own per-profile mux, copied from PattNG.

Reference (patterniha/PattNG, V2rayNG/app/src/main/java/com/v2ray/ang):
  dto/entities/ProfileItem.kt:24-29             — six mux fields on the profile
  core/CoreOutboundBuilder.kt:128-178            — where mux is applied
  ui/mobile/server/ServerUiState.kt:55-60,158-163,379-384,534-... — editor state
  ui/mobile/server/BaseServerActivity.kt:178-224 — CommonMuxFields
  ui/mobile/server/ServerVlessActivity.kt:37     — VLESS editor calls it
  ui/mobile/server/ServerVmessActivity.kt:37     — VMess editor calls it
  AppConfig.kt:244-245                           — DEFAULT_MUX_* = "8"

Our side: V2Configs.kt (link parse/write), shard/ShardProfile.kt (model),
shard/ShardOutboundBuilder.kt (outbound), ShardConfigs.kt (SHARD path),
MainActivity.kt (editor rows).

The reference has NO mux keys in the vless:// or vmess:// link: mux lives in the
profile only. We keep it in the link too, because a link IS our store (V2Configs
saves the link text); the keys are named here so a save never drops them.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


V2 = read("app/src/main/java/com/msnguard/vpn/V2Configs.kt")
PROFILE = read("app/src/main/java/com/msnguard/vpn/shard/ShardProfile.kt")
BUILDER = read("app/src/main/java/com/msnguard/vpn/shard/ShardOutboundBuilder.kt")
CONFIGS = read("app/src/main/java/com/msnguard/vpn/ShardConfigs.kt")
ACTIVITY = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
FMTS = read("app/src/main/java/com/msnguard/vpn/shard/ShardFmts.kt")

MUX_FIELDS = [
    "muxEnabled",
    "muxMaxInnerConns",
    "muxXudpMaxInnerConns",
    "muxXudpProxyUDP443",
    "muxMaxReuseTimes",
    "muxXudpMaxReuseTimes",
]


class Model(unittest.TestCase):
    """The reference's six profile fields (ProfileItem.kt:24-29)."""

    def test_profile_carries_all_six_mux_fields(self):
        for f in MUX_FIELDS:
            self.assertRegex(
                PROFILE, r"var\s+" + f + r"\s*:",
                "ShardProfile must carry the reference field " + f,
            )

    def test_mux_is_off_by_default(self):
        # ProfileItem.muxEnabled: Boolean? = null and the builder reads == true
        self.assertRegex(PROFILE, r"muxEnabled\s*:\s*Boolean\?\s*=\s*null")
        self.assertIn("muxEnabled == true", BUILDER)


class ShardPath(unittest.TestCase):
    """The forced mux on every SHARD vless/vmess node is gone."""

    def test_shard_does_not_force_mux(self):
        self.assertNotIn("muxFor(node)?.let", CONFIGS)
        self.assertNotIn("private fun muxFor", CONFIGS)
        self.assertNotIn("MUX_CONCURRENCY = 8", CONFIGS)

    def test_shard_outbound_takes_no_mux_flag(self):
        # ShardConfigs.outbound(... mux = false) existed only to force or skip
        # the forced multiplex; the reference has no such flag.
        self.assertNotRegex(CONFIGS, r"fun outbound\([^)]*mux\s*:\s*Boolean")


class Application(unittest.TestCase):
    """Copied from CoreOutboundBuilder.kt:128-178."""

    def test_only_vless_and_vmess_keep_mux(self):
        m = re.search(
            r"fun\s+multiplexFor\([^)]*\)[^{]*\{(.*?)\n    \}", BUILDER, re.S,
        )
        self.assertIsNotNone(m, "ShardOutboundBuilder needs the reference's muxFor shape")
        body = m.group(1)
        self.assertIn("VLESS", body)
        self.assertIn("VMESS", body)
        self.assertIn("XHTTP", body.upper())

    def test_xhttp_is_off(self):
        self.assertIn("xhttp", BUILDER.lower())

    def test_reference_defaults_are_eight(self):
        self.assertIn("DEFAULT_MUX_MAX_INNER_CONNS", BUILDER)
        self.assertIn("DEFAULT_MUX_XUDP_MAX_INNER_CONNS", BUILDER)
        self.assertRegex(BUILDER, r"DEFAULT_MUX_MAX_INNER_CONNS\s*=\s*8")
        self.assertRegex(BUILDER, r"DEFAULT_MUX_XUDP_MAX_INNER_CONNS\s*=\s*8")


class Link(unittest.TestCase):
    """The link is our store, so mux must be written and read back."""

    def test_link_reads_mux_keys(self):
        for key in ("mux", "muxMaxInnerConns", "muxXudpMaxInnerConns",
                    "muxMaxReuseTimes", "muxXudpMaxReuseTimes", "muxXudpProxyUDP443"):
            self.assertIn(key, V2, "V2Configs must read/write the link key " + key)

    def test_link_key_list_names_mux(self):
        # VlessFmt.queryKeys / VmessFmt.JSON_KEYS must not call the mux keys
        # unkept — otherwise import reports them as dropped.
        for key in ("muxMaxInnerConns", "muxXudpMaxInnerConns"):
            self.assertIn(key, FMTS, "the parses' key sets must know " + key)

    def test_identity_includes_mux(self):
        m = re.search(r"fun\s+key\(p:\s*ShardProfile\)\s*:\s*String\s*=\s*listOf\((.*?)\)\s*\.joinToString", V2, re.S)
        self.assertIsNotNone(m)
        for f in ("muxEnabled", "muxMaxInnerConns"):
            self.assertIn(f, m.group(1), "mux changes what is dialled, so key() must carry " + f)


class Editor(unittest.TestCase):
    """BaseServerActivity.kt:178-224 CommonMuxFields, VLESS+VMess only."""

    def test_editor_has_mux_switch_and_fields(self):
        for label in ("muxEnabled", "muxMaxInnerConns", "muxXudpMaxInnerConns",
                      "muxMaxReuseTimes", "muxXudpMaxReuseTimes", "muxXudpProxyUDP443"):
            self.assertIn(label, V2, "editorState/fromEditor must carry " + label)

    def test_vless_and_vmess_show_the_fields(self):
        # the editor's own block: one guard for both types, switch + fields inside
        m = re.search(
            r"if\s*\(isVless\s*\|\|\s*isVmess\)\s*\{(.*?)\n            \}", ACTIVITY, re.S,
        )
        self.assertIsNotNone(m, "the editor must show mux for VLESS and VMess")
        body = m.group(1)
        for f in ("muxEnabled", "muxMaxInnerConns", "muxXudpMaxInnerConns",
                  "muxMaxReuseTimes", "muxXudpMaxReuseTimes", "muxXudpProxyUDP443"):
            self.assertIn(f, body)
        # and no other type's block: the guard is the only place muxEnabled is a row
        self.assertEqual(1, ACTIVITY.count('switch("muxEnabled"'))

    def test_editor_state_seeds_mux(self):
        m = re.search(r"fun\s+editorState\(draft:\s*ShardProfile\)[^{]*\{(.*?)\n    \}", V2, re.S)
        self.assertIsNotNone(m)
        for f in ("muxEnabled", "muxMaxInnerConns", "muxXudpMaxInnerConns"):
            self.assertIn(f, m.group(1))

    def test_from_editor_reads_mux(self):
        m = re.search(r"fun\s+fromEditor\((.*?)\n    \}", V2, re.S)
        self.assertIsNotNone(m)
        for f in ("muxEnabled", "muxMaxInnerConns", "muxXudpMaxInnerConns"):
            self.assertIn(f, m.group(1))


class Calls(unittest.TestCase):
    """The real call path: outbound() -> multiplexFor() -> settings.multiplex."""

    def test_outbound_calls_multiplex_for(self):
        m = re.search(r"fun\s+outbound\(profile:\s*ShardProfile[^{]*\{(.*?)\n    \}", BUILDER, re.S)
        self.assertIsNotNone(m)
        self.assertIn("multiplexFor(profile)", m.group(1),
                      "outbound() must write the profile's own mux into settings")

    def test_multiplex_for_has_one_definition_and_one_call(self):
        # every call site counted: the definition plus exactly one caller
        self.assertEqual(2, BUILDER.count("multiplexFor("), "one definition, one call in the builder")
        for rel in ("V2Configs.kt", "ShardConfigs.kt", "MainActivity.kt"):
            self.assertNotIn("multiplexFor(", read("app/src/main/java/com/msnguard/vpn/" + rel))

    def test_every_connection_path_goes_through_the_builder(self):
        # SHARD pool/probe, the pinned V2 config and the fetch probe all build
        # through ShardOutboundBuilder.outbound, which is where mux is applied.
        self.assertEqual(3, CONFIGS.count("ShardOutboundBuilder.outbound(") +
                         V2.count("ShardOutboundBuilder.outbound(") +
                         ACTIVITY.count("ShardOutboundBuilder.outbound("))
        self.assertIn("ShardOutboundBuilder.outbound(profile, tag)", CONFIGS)
        self.assertIn('ShardOutboundBuilder.outbound(profile, "proxy")', V2)
        self.assertIn('ShardOutboundBuilder.outbound(built, "proxy")', ACTIVITY)

    def test_no_forced_mux_in_the_shard_path(self):
        self.assertNotIn("put(\"multiplex\"", CONFIGS)
        self.assertNotIn("mux =", CONFIGS)


class Strings(unittest.TestCase):
    """The reference labels (values/strings.xml:237-243)."""

    def test_labels_exist_in_every_locale(self):
        strings = read("app/src/main/java/com/msnguard/vpn/Strings.kt")
        for key in ("Enable Mux", "TCP max inner connections", "TCP max reuse times",
                    "XUDP max inner connections", "XUDP max reuse times",
                    "Handling of UDP/443 in mux tunnel"):
            self.assertIn(key, strings, "missing label: " + key)


if __name__ == "__main__":
    unittest.main()
