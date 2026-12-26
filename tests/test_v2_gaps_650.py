"""3.5.48 (650): the V2 link round-trip and editor gaps closed in this pass.

Item 12 — WireGuard's declared key list is only what its parser reads.
Item 13 — the saved Shadowsocks / SOCKS link parses back for every password and
          username, its base64 userinfo percent-encoded so '/' cannot break URI.
Item 14 — Hysteria2's explicit obfs=none is honoured exactly as the reference
          does (parser drops it, the builder's mask condition is the same one).
Item 20 — the SHARD custom Cloudflare IP never replaces a pinned imported V2
          config's address; where it is applied (the pool path) it is logged.
Item 24 — Fetch certificate fingerprint uses the outbound's own serverName and
          asks before replacing an existing pin.
Item 26 — a refused VPN consent drops the pending V2 session.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


GRADLE = read("app", "build.gradle.kts")
FMTS = read("app", "src", "main", "java", "com", "msnguard", "vpn", "shard", "ShardFmts.kt")
V2 = read("app", "src", "main", "java", "com", "msnguard", "vpn", "V2Configs.kt")
CONFIGS = read("app", "src", "main", "java", "com", "msnguard", "vpn", "ShardConfigs.kt")
MANAGER = read("app", "src", "main", "java", "com", "msnguard", "vpn", "ShardManager.kt")
MAIN = read("app", "src", "main", "java", "com", "msnguard", "vpn", "MainActivity.kt")
BUILDER = read("app", "src", "main", "java", "com", "msnguard", "vpn", "shard", "ShardOutboundBuilder.kt")
JVM = read("app", "src", "test", "java", "com", "msnguard", "vpn", "V2LinkEncodingTest.kt")


class Version(unittest.TestCase):
    def test_version_is_650_and_3_5_48(self):
        self.assertIn("versionCode = 654", GRADLE)
        self.assertIn('versionName = "3.5.52"', GRADLE)

    def test_no_stale_649_pin_survives_elsewhere(self):
        for f in os.listdir(os.path.join(ROOT, "tests")):
            if not f.startswith("test_") or not f.endswith(".py") or f == "test_v2_gaps_650.py":
                continue
            with open(os.path.join(ROOT, "tests", f), encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotIn("versionCode = 649", text, f)
            self.assertNotIn('versionName = "3.5.47"', text, f)


class WireguardKeys(unittest.TestCase):
    """item 12 — the list declares only the keys WireguardFmt really reads."""

    def wg(self):
        body = FMTS[FMTS.index("object WireguardFmt"):]
        return body[:body.index("object MasqueFmt")]

    def test_the_base_keys_are_not_declared(self):
        body = self.wg()
        self.assertNotIn("BASE_QUERY_KEYS", body)
        self.assertIn('override val queryKeys: Set<String> get() = setOf(', body)

    def test_every_declared_key_is_read_and_every_read_key_is_declared(self):
        body = self.wg()
        declared = set(re.findall(
            r'"([^"]+)"',
            re.search(r"queryKeys: Set<String> get\(\) = setOf\((.*?)\)\n", body, re.S).group(1),
        ))
        read = set(re.findall(r'qp\["([^"]+)"\]', body))
        self.assertEqual(set(), read - declared, f"read and not declared: {read - declared}")
        self.assertEqual(set(), declared - read, f"declared and never read: {declared - read}")


class UserinfoEncoding(unittest.TestCase):
    """item 13 — '/', which URI forbids in userinfo, cannot break a saved link."""

    def test_shadowsocks_userinfo_is_percent_encoded(self):
        self.assertIn(
            "ShardType.SHADOWSOCKS -> ShardUtils.encodeURIComponent(ShardUtils.encode(SHADOWSOCKS_SEP(p)))",
            V2)

    def test_socks_userinfo_is_percent_encoded(self):
        self.assertIn("ShardType.SOCKS -> ShardUtils.encodeURIComponent(", V2)

    def test_the_jvm_round_trip_tests_exist(self):
        for name in (
            "fun shadowsocksLinkWithASlashInItsUserinfoParsesBack",
            "fun socksLinkWithASlashInItsUserinfoParsesBack",
            "fun aSocksPasswordWithoutAUsernameSurvives",
        ):
            self.assertIn(name, JVM)
        self.assertIn("V2Configs.parseLine(link)", JVM)


class Hysteria2Negation(unittest.TestCase):
    """item 14 — the reference's negation and mask condition, verbatim."""

    def test_parser_keeps_an_explicit_none_and_its_password(self):
        # 3.5.51 piece two, fix 2 (the user's decision): an explicit negation is
        # kept as written, with its password, so the link reads back the way it
        # was saved (the reference drops both; this app keeps them on purpose)
        self.assertIn('val rawObfs = qp["obfs"]?.trim()?.nullIfBlank()', FMTS)
        self.assertIn('obfs = rawObfs\n', FMTS)
        self.assertIn('obfsPassword = qp["obfs-password"]?.trim()?.nullIfBlank()', FMTS)
        self.assertNotIn('obfsOff', FMTS)

    def test_builder_uses_the_references_own_condition(self):
        self.assertIn('if (pwd.isNotEmpty() && !obfs.equals("none", ignoreCase = true)) {', BUILDER)
        # 3.5.51 piece one item 3: a lone password (no mask named) never becomes salamander.
        self.assertIn('put("type", "salamander"); put("settings", settings)', BUILDER)
        # gecko selects the packetSize, it does not swap the mask type
        self.assertIn('if (obfs == "gecko") {', BUILDER)

    def test_a_saved_none_is_not_an_obfs_key(self):
        self.assertIn("fun hysteria2ExplicitObfsNoneAndItsPasswordSurviveTheRoundTrip", JVM)


class CustomIpNotForPinned(unittest.TestCase):
    """item 20 — the custom CF IP is the pool's, never a pinned V2 config's."""

    def test_the_substitution_can_be_switched_off(self):
        # 3.5.52: the mux flag is gone from SHARD's outbound — the builder's
        # multiplexFor reads the profile's own mux, copied from the reference.
        self.assertIn(
            "fun outbound(context: Context, node: ShardNode, tag: String, useCustomIp: Boolean = true): JSONObject {",
            CONFIGS)
        self.assertIn('val customIp = if (useCustomIp) getCustomCfIp(context) else ""', CONFIGS)

    def test_the_allowed_substitution_is_named_in_the_log(self):
        self.assertIn('ConnectionLog.record("SHARD: server $original replaced by the custom IP $customIp")', CONFIGS)

    def test_the_pinned_path_passes_false(self):
        self.assertIn("useCustomIp: Boolean = true,", CONFIGS)
        self.assertIn("outbound(context, node, \"proxy\", useCustomIp = useCustomIp)", CONFIGS)
        self.assertIn("browserDnsTcp = true, useCustomIp = false,", MANAGER)
        self.assertIn("fun startPinned(", MANAGER)


class FetchFingerprint(unittest.TestCase):
    """item 24 — the fetch asks for the outbound's serverName and confirms a replace."""

    def test_the_name_comes_from_the_generated_outbound(self):
        self.assertIn(
            'com.msnguard.vpn.shard.ShardOutboundBuilder.outbound(built, "proxy")', MAIN)
        self.assertIn('?.optString("serverName")?.takeIf { it.isNotBlank() }', MAIN)

    def test_replacing_an_existing_pin_asks(self):
        self.assertIn("if (held.isNotEmpty() && held != sha) {", MAIN)
        self.assertIn('Strings.t("Replace the %s?")', MAIN)
        self.assertIn('setNegativeButton(android.R.string.cancel, null)', MAIN)


class VpnDenialClearsPendingV2(unittest.TestCase):
    """item 26 — a refused VPN consent drops the pending V2 session."""

    def test_the_denial_branch_clears_it(self):
        branch = MAIN[MAIN.index("if (requestCode == VPN_REQUEST && resultCode == RESULT_OK) {"):]
        branch = branch[:branch.index("pendingConfig = null")]
        self.assertIn("else if (requestCode == VPN_REQUEST) {", branch)
        self.assertIn("pendingV2Session = null", branch)
        self.assertIn("renderMasterDnsBar()", branch)


if __name__ == "__main__":
    unittest.main()
