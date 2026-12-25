"""3.5.55: three editor items, source pins and call-site counts.

The behavioural half is app/src/test/java/com/msnguard/vpn/V2EditorItemsTest.kt.

1. Hysteria2 obfs none: the reference's pick clears BOTH the mask and its
   password (PattNG ui/mobile/server/ServerHysteria2Activity.kt:77-78:
   state.obfs = if (it == "none") "" else it; if (it == "none") state.obfsPassword = "").
   Here the pick used to fire only when the draft already carried a mask, and
   the password helper kept a lone obfs-password, so the next save wrote
   obfs=salamander back.
2. Shadowsocks plugin: the reference reads obfs=http's obfs-host/path into
   host/path (PattNG fmt/ShadowsocksFmt.kt:54-64). The plugin text written back
   must carry the edited host/path, and the duplicate key uses that real shape.
3. hidden applied fields (SOCKS, Hysteria2) and flow: named in notes(), which
   both the save (V2Configs.saveNotes) and the connect read.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
V2 = (APP / "V2Configs.kt").read_text(encoding="utf-8")
BUILDER = (APP / "shard/ShardOutboundBuilder.kt").read_text(encoding="utf-8")


class ObfsNoneClearsMaskAndPassword(unittest.TestCase):

    def test_the_none_pick_no_longer_waits_for_a_mask(self):
        self.assertIn('val obfsNonePicked = isHy2 && picks["obfs"]?.trim().equals("none", true) && !draft.obfs.equals("none", true)',
                      V2)
        self.assertNotIn('&& !draft.obfs.isNullOrBlank()', V2)

    def test_the_saved_profile_stores_no_mask_for_none(self):
        self.assertIn('obfs = if (isHy2) (if (obfsKeptNone) "none" else obfsPick) else draft.obfs,', V2)
        self.assertIn('val obfsKeptNone = isHy2 && draft.obfs.equals("none", true) && picks["obfs"]?.trim().equals("none", true)', V2)

    def test_none_drops_the_password_beside_it(self):
        self.assertIn("obfsNonePicked -> null", V2)
        self.assertIn("parseNotes = notesAfterObfsPick(obfsNonePicked, !draft.obfsPassword.isNullOrBlank(), draft),", V2)

    def test_the_note_names_the_removed_password(self):
        self.assertIn('private const val NOTE_OBFS_NONE_PW = "obfs=none: no mask is built; obfs-password removed"', V2)
        self.assertIn('private const val NOTE_OBFS_NONE = "obfs=none: no mask is built"', V2)


class SsPluginKeepsEditsAndRealShape(unittest.TestCase):

    def test_the_plugin_written_back_is_built_from_host_and_path(self):
        self.assertIn('if (p.configType == ShardType.SHADOWSOCKS) add("plugin", ssPluginText(p))', V2)
        self.assertEqual(1, V2.count('add("plugin", ssPluginText(p))'), "one call site: toLink")

    def test_ss_plugin_text_sets_both_pairs(self):
        body = V2[V2.index("fun ssPluginText("):]
        body = body[:body.index("\n    }")]
        self.assertIn('setPair("obfs-host", p.host)', body)
        self.assertIn('setPair("path", p.path)', body)

    def test_the_duplicate_key_uses_the_real_plugin_shape(self):
        self.assertIn("p.socksVersion?.toString().orEmpty(), ssPluginIdentity(p),", V2)
        self.assertIn('return if (raw.contains("obfs=http")) "obfs=http" else raw', V2)
        self.assertNotIn("p.ssPlugin.orEmpty(),", V2, "the raw plugin text is no longer the identity")


class HiddenFieldsAreNamed(unittest.TestCase):

    def test_notes_calls_hidden_fields_once(self):
        self.assertEqual(1, BUILDER.count("out.addAll(hiddenFields(p))"),
                         "removing this call leaves hidden fields unnamed")
        self.assertIn("fun hiddenFields(p: ShardProfile): List<String>", BUILDER)
        self.assertEqual(1, BUILDER.count("fun hiddenFields("))

    def test_socks_hidden_fields_are_named(self):
        body = BUILDER[BUILDER.index("fun hiddenFields("):]
        for token in ('"SOCKS editor has no field for these; applied to the outbound: "',
                      'applied += "security=${p.security}"',
                      'applied += "network=$net"',
                      'applied += "host=$it"',
                      'applied += "targetStrategy=$it"',
                      '"SOCKS security is blank; kept in the link, not sent: "'):
            self.assertIn(token, body, token)

    def test_hysteria2_hidden_fields_are_named(self):
        body = BUILDER[BUILDER.index("fun hiddenFields("):]
        for token in ('"Hysteria2 editor has no field for these; applied to its TLS: "',
                      'fields += "fp=$it"', 'fields += "cs=$it"', 'fields += "cp=$it"',
                      'fields += "esr=1"', 'fields += "vcn=$it"',
                      '"hysteria2 runs its own transport; kept in the link, not sent: "'):
            self.assertIn(token, body, token)

    def test_flow_on_other_types_is_named_not_sent(self):
        body = BUILDER[BUILDER.index("fun hiddenFields("):]
        self.assertIn(
            'if (type != ShardType.VLESS && type != ShardType.TROJAN && !p.flow.isNullOrBlank()) {',
            body)
        self.assertIn('"flow=${p.flow}: only VLESS and Trojan send flow; kept in the link, not sent"', body)

    def test_the_save_path_goes_through_the_same_notes(self):
        self.assertIn("fun saveNotes(profile: ShardProfile): List<String> =\n        com.msnguard.vpn.shard.ShardOutboundBuilder.notes(profile)", V2)
        self.assertIn('V2Configs.saveNotes(out).forEach { ConnectionLog.record("V2 save note: $it") }',
                      (APP / "MainActivity.kt").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
