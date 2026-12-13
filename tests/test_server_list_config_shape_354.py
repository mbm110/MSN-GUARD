"""3.5.4: the server list travels in the one key whose value is a string.

3.5.3 wrote the list as an array of strings under the plural key. That key is not
a list of strings in the core: it takes an array of objects, so the whole config
was rejected before the tunnel started ("cannot unmarshal string into Go struct
field"). Nothing in the tunnel was wrong; the shape of one value was.

The checks below assemble the config's list keys the way the app does and assert on
what comes out, rather than on how the source reads, so a future edit that goes
back to an array fails here. Then they pin that the other three Psiphon paths still
have every key they had.

Run directly (`python3 tests/test_server_list_config_shape_354.py`) or under unittest.
"""

import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
SERVERS = (APP / "PsiphonServerList.kt").read_text(encoding="utf-8")
CORECFG = (APP / "CoreConfig.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
PATCH = (ROOT / "tools/psiphon-cdn-fronting.patch").read_text(encoding="utf-8")
WORKFLOW = (ROOT / ".github/workflows/build-psiphon-aar.yml").read_text(encoding="utf-8")

OFFICIAL_URL = "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed"


def function_body(text, signature):
    at = text.index(signature)
    pad = at - (text.rindex("\n", 0, at) + 1)
    out = []
    for line in text[at:].splitlines(keepends=True):
        out.append(line)
        if line.rstrip("\n") == " " * pad + "}":
            break
    return "".join(out)


def code_only(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"(?m)^\s*//.*$", "", text)


CONFIG_BODY = code_only(function_body(SERVICE, "private fun buildPsiphonConfig("))


def string_constants(text):
    """Every `val NAME: String = "..."` in a Kotlin file, as a dict.

    The value may sit on a later line than the `=` (the URL constant carries its
    reasoning in a comment between the two), so comments and whitespace in between
    are skipped rather than assumed away.
    """
    found = {}
    pattern = r'val\s+(\w+)\s*:\s*String\s*=\s*(?:\s*//[^\n]*)*\s*"([^"]*)"'
    for name, value in re.findall(pattern, text):
        found[name] = value
    return found


def put_value(argument):
    """Resolve one `put("Key", <argument>)` argument to a Python value.

    Only the forms this file actually uses: a string literal, or a property of
    CoreConfig that is itself a string literal. Anything else comes back unresolved
    so a check fails loudly instead of silently matching.
    """
    argument = argument.strip()
    literal = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', argument)
    if literal:
        return literal.group(1).encode().decode("unicode_escape")
    constant = re.fullmatch(r"CoreConfig\.(\w+)", argument)
    if constant:
        return string_constants(CORECFG).get(constant.group(1), "<unresolved>")
    return "<unresolved>"


def list_keys():
    """The list keys the app would actually put into the tunnel config."""
    keys = {}
    for key, argument in re.findall(r'put\(\s*"(\w+)"\s*,\s*([^\n]+?)\s*\)\s*$',
                                    CONFIG_BODY, flags=re.M):
        keys[key] = put_value(argument)
    return keys


# ------------------------------------------------------------------ the shape
class TheListIsOneStringKey(unittest.TestCase):
    def test_the_url_constant_is_the_official_address_verbatim(self):
        self.assertEqual(string_constants(CORECFG).get("PSIPHON_REMOTE_SERVER_LIST_URL"),
                         OFFICIAL_URL)

    def test_the_single_key_is_written_and_holds_that_url(self):
        keys = list_keys()
        self.assertIn("RemoteServerListURL", keys)
        self.assertEqual(keys["RemoteServerListURL"], OFFICIAL_URL)

    def test_the_plural_key_is_written_nowhere(self):
        keys = list_keys()
        self.assertNotIn("RemoteServerListURLs", keys)
        self.assertNotIn("RemoteServerListURLs", code_only(SERVICE))
        self.assertNotIn("RemoteServerListURLs", code_only(SERVERS))

    def test_no_array_is_handed_to_any_list_key(self):
        self.assertNotIn("JSONArray(CoreConfig", SERVICE)
        self.assertNotIn("PSIPHON_REMOTE_SERVER_LIST_URLS", SERVICE + SERVERS + CORECFG)

    def test_the_assembled_config_survives_a_json_round_trip(self):
        # The failure 3.5.3 hit was a value whose JSON type was wrong for its field.
        # This assembles what the app writes, reads it back, and asserts every value
        # is a string: a value that becomes an array or an object fails here.
        keys = list_keys()
        sent = {}
        for key in ("RemoteServerListURL", "RemoteServerListSignaturePublicKey"):
            sent[key] = keys[key]
        for key in ("RemoteServerListDownloadFilename", "MigrateRemoteServerListDownloadFilename"):
            # A path is a File property at runtime, so the expression itself is the
            # evidence that a string is sent: anything else would not end this way.
            expression = re.search(
                rf'put\(\s*"{key}"\s*,\s*([^\n]+?)\s*\)\s*$', CONFIG_BODY, flags=re.M)
            self.assertIsNotNone(expression, f"{key} is not written")
            self.assertTrue(expression.group(1).endswith(".absolutePath"),
                            f"{key} must be a path string, not {expression.group(1)}")
            sent[key] = "/data/user/0/<package>/files/" + key
        decoded = json.loads(json.dumps(sent))
        for key, value in decoded.items():
            with self.subTest(key=key):
                self.assertIsInstance(value, str, f"{key} must be a JSON string")
                self.assertTrue(value, f"{key} must not be empty")
        self.assertEqual(decoded["RemoteServerListURL"], OFFICIAL_URL)

    def test_the_filenames_and_the_signature_key_are_kept(self):
        # Not part of the failure, and not removed: the core needs the key to verify
        # what it downloads, and the filenames to know where the verified copy and
        # the older list live.
        body = function_body(SERVICE, "private fun buildPsiphonConfig(")
        self.assertIn('put("RemoteServerListDownloadFilename"', body)
        self.assertIn('put("MigrateRemoteServerListDownloadFilename"', body)
        self.assertIn('put("RemoteServerListSignaturePublicKey"', body)
        self.assertIn("MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEA", body)
        self.assertIn("PsiphonServerList.isConfigured()", body)

    def test_the_failure_behaviour_is_the_previous_one(self):
        # Previous verified file, and behind it the compiled-in entries. Nothing here
        # deletes a good list because a fetch failed.
        self.assertIn("previous verified list kept", SERVERS)
        self.assertIn("compiled-in entries still in use", SERVERS)

    def test_the_empty_value_still_writes_the_key_with_nothing(self):
        # An unconfigured build must send the same config it always sent, which is
        # this key present and empty — not the key missing.
        self.assertIn('put("RemoteServerListURL", CoreConfig.PSIPHON_REMOTE_SERVER_LIST_URL)',
                      SERVICE)
        self.assertIn("fun isConfigured(): Boolean = CoreConfig.PSIPHON_REMOTE_SERVER_LIST_URL.isNotEmpty()",
                      SERVERS)


# ------------------------------------------------------------------ the paths
class TheOtherPsiphonPathsAreUntouched(unittest.TestCase):
    def test_psiphon_alone_has_no_upstream_proxy(self):
        body = function_body(SERVICE, "private fun buildPsiphonConfig(")
        gate = body[body.index("if (chainMode) {"):]
        self.assertTrue(gate.startswith('if (chainMode) {\n                put(\n                    "UpstreamProxyURL"'),
                        "UpstreamProxyURL must stay inside the chained-path branch")
        self.assertIn('put("LocalSocksProxyPort", socksPort)', body)
        self.assertIn("CoreConfig.SOCKS_PORT", body)

    def test_psiphon_over_warp_still_points_at_the_outer_listener(self):
        self.assertIn('"socks5://127.0.0.1:${CoreConfig.CHAIN_SOCKS_PORT}"', SERVICE)
        self.assertIn("CHAIN_SOCKS_PORT", CORECFG)
        self.assertIn("CHAIN_OUTER_LADDER", CORECFG)

    def test_cdn_fronting_keeps_its_protocols_overrides_and_key_check(self):
        self.assertIn("PROTOCOLS_FRONTED", SERVICE)
        self.assertIn("putCdnFrontingConfig(config)", SERVICE)
        self.assertIn("LimitTunnelProtocols", SERVICE)
        for key in ("FrontedMeekDialOverrides", "FrontedMeekCDNScanSpec",
                    "FrontedMeekCDNScanUseBuiltInSpec"):
            with self.subTest(key=key):
                self.assertIn(key, PATCH)
        self.assertIn("all CDN-fronting keys present", WORKFLOW)

    def test_inproxy_is_still_in_the_core_we_build(self):
        # Not disabled and not deleted by the patch; the client still reports which
        # broker it is using.
        self.assertNotIn("inproxy_disabled", PATCH)
        self.assertIn("inproxy: selected broker", SERVICE)
        self.assertIn("inproxyInUse", SERVICE)

    def test_no_config_key_was_removed_by_this_change(self):
        # The only key whose shape changed is the list; every other key the config
        # writes is still written.
        for key in ("PropagationChannelId", "SponsorId", "EgressRegion",
                    "EstablishTunnelTimeoutSeconds", "DataDirectory", "ClientVersion",
                    "TunnelProtocol", "LocalSocksProxyPort"):
            with self.subTest(key=key):
                self.assertIn(f'put("{key}"', CONFIG_BODY)


# ------------------------------------------------------------------ version
class Version(unittest.TestCase):
    def test_version_is_the_release_version(self):
        self.assertIn("versionCode = 612", GRADLE)
        self.assertIn('versionName = "3.5.10"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
