"""3.5.46 (648): the review's open items closed — core check before the batch,
the link's own keys read per parser, no invented obfs kind, one `mode` key for
two networks, host/path per network in the editor, a cleared box stays cleared,
extra link keys named in the log, and the round-trip test tightened."""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


GRADLE = read("app", "build.gradle.kts")
V2 = read("app", "src", "main", "java", "com", "msnguard", "vpn", "V2Configs.kt")
CONFIGS = read("app", "src", "main", "java", "com", "msnguard", "vpn", "ShardConfigs.kt")
TESTER = read("app", "src", "main", "java", "com", "msnguard", "vpn", "ShardRealDelayTester.kt")
CORE_CHECK = read("app", "src", "main", "java", "com", "msnguard", "vpn", "ShardCoreCheck.kt")
BASE = read("app", "src", "main", "java", "com", "msnguard", "vpn", "shard", "ShardFmtBase.kt")
FMTS = read("app", "src", "main", "java", "com", "msnguard", "vpn", "shard", "ShardFmts.kt")
BUILDER = read("app", "src", "main", "java", "com", "msnguard", "vpn", "shard", "ShardOutboundBuilder.kt")
MAIN = read("app", "src", "main", "java", "com", "msnguard", "vpn", "MainActivity.kt")
JVM = read("app", "src", "test", "java", "com", "msnguard", "vpn", "V2RoundTripTest.kt")


class Version(unittest.TestCase):
    def test_version_is_648_and_3_5_46(self):
        self.assertIn("versionCode = 654", GRADLE)
        self.assertIn('versionName = "3.5.52"', GRADLE)


class HelperIsCheckedByTheCore(unittest.TestCase):
    """item 1 — the ECH helper is tested by the core before it joins the batch."""

    def test_probe_batch_takes_a_helper_check_and_runs_it(self):
        batch = CONFIGS[CONFIGS.index("fun probeBatch("):]
        batch = batch[:batch.index("ProbeBatch(")]
        self.assertIn("helperCheck: ((JSONObject) -> String?)? = null,", batch)
        # 3.5.48: the helper answer is memoised per batch, so a shared helper —
        # an Unchecked answer included — is asked once, not once per node.
        # 3.5.50 item 5: a check that throws is memoised for the round too.
        # 3.5.51 item 2: a helper tag that is a tunnel tag is refused first.
        self.assertIn("ShardCoreCheck.helperTagConflict(ech, ShardCoreCheck.TUNNEL_TAGS)", batch)
        self.assertIn("helperMemo[key] = if (tagClash != null) tagClash else try {", batch)
        # 3.5.51 piece-two item 5: production judges the helper inside the node's
        # own tunnel config (tunnelCheck); helperCheck stays the JVM seam and is
        # still invoked exactly like before when it is the one given.
        self.assertIn("tunnelCheck: ((ShardNode, Int) -> String?)? = null,", batch)
        self.assertIn("helperCheck!!.invoke(ech)", batch)
        self.assertIn("tunnelCheck.invoke(node, basePort + index)", batch)
        self.assertIn("if (!helperMemo.containsKey(key)) {", batch)
        self.assertIn("helperMemo[key]", batch)
        # 3.5.51 piece-two item 5: an answer that already names echOutbound is kept verbatim.
        self.assertIn('if (tunnelCheck != null || why.startsWith("echOutbound")) why else "echOutbound: $why"', batch)
        # the body was built and the helper exists only when the node has one
        self.assertIn("if (ech != null && (helperCheck != null || tunnelCheck != null)) {", batch)

    def test_the_tester_passes_the_cores_own_verdict(self):
        # 3.5.51 piece-two item 5: the tester judges the helper inside the node's
        # own tunnel config — the same single-path check (echHelperProblem) that
        # runs the core over the tunnel's whole config.
        self.assertIn("tunnelCheck = { node, port ->", TESTER)
        self.assertIn("ShardManager.checkAndBuild(", TESTER)
        self.assertIn("context, node, \"127.0.0.1\", port, \"warning\", cancel = { cancelFlag() },", TESTER)
        fn = CONFIGS[CONFIGS.index("fun probeBatch("):]
        fn = fn[:fn.index("ProbeBatch(")]
        # the helper check runs before the node enters the batch
        self.assertLess(fn.index("tunnelCheck.invoke(node, basePort + index)"), fn.index("outbounds.put(nodeOutbounds.get(i))"))
        self.assertLess(fn.index("helperCheck!!.invoke(ech)"), fn.index("outbounds.put(nodeOutbounds.get(i))"))

    def test_core_check_runs_the_core_with_test_config(self):
        self.assertIn("libxray.so", CORE_CHECK)
        self.assertIn("run", CORE_CHECK)
        self.assertIn("-test", CORE_CHECK)
        self.assertIn("fun outboundProblem(", CORE_CHECK)

    def test_helper_check_defaults_to_null_so_jvm_tests_keep_their_shape(self):
        self.assertIn("helperCheck: ((JSONObject) -> String?)? = null,", CONFIGS)


class QueryKeys(unittest.TestCase):
    """item 7 — every query key a parser reads is in its own queryKeys."""

    base_keys = set(re.findall(r'"([^"]+)"', re.search(
        r"val BASE_QUERY_KEYS: Set<String> = setOf\((.*?)\n        \)", BASE, re.S).group(1)))

    def _objects(self):
        parts = re.split(r"\n(?:internal |)object (\w+)", FMTS)
        out = {}
        for i in range(1, len(parts), 2):
            out[parts[i]] = parts[i + 1]
        return out

    def allowed_of(self, body):
        allowed = set()
        m = re.search(
            r'queryKeys: Set<String> get\(\) = BASE_QUERY_KEYS(?:\s*\+\s*(?:setOf\((.*?)\)|"([^"]+)"))?\n',
            body, re.S)
        if m:
            allowed |= set(self.base_keys)
            if m.group(1):
                allowed |= set(re.findall(r'"([^"]+)"', m.group(1)))
            if m.group(2):
                allowed.add(m.group(2))
        # 3.5.48: a parser whose list is only what IT reads (WireguardFmt) writes
        # plain setOf(...) with no base keys.
        m2 = re.search(r'queryKeys: Set<String> get\(\) = setOf\((.*?)\)\n', body, re.S)
        if m2:
            allowed |= set(re.findall(r'"([^"]+)"', m2.group(1)))
        return allowed

    def test_every_parser_declares_its_query_keys(self):
        for name, body in self._objects().items():
            if "getQueryParam" in body or "qp[" in body:
                self.assertRegex(body, r"override val queryKeys", f"{name} reads query keys")
                self.assertGreater(len(self.allowed_of(body)), 0, name)

    def test_no_parser_reads_a_key_it_does_not_declare(self):
        base_read = set(re.findall(r'qp\["([^"]+)"\]', BASE))
        # insecure travels through an array of spellings in the base
        self.assertIn('val allowKeys = arrayOf("insecure", "allowInsecure", "allow_insecure")', BASE)
        self.assertTrue(set(re.findall(r'"([^"]+)"', re.search(r'val allowKeys = arrayOf\((.*)\)', BASE).group(1)))
                        <= self.base_keys)
        for name, body in self._objects().items():
            if name == "VmessFmt":
                continue
            read = set(re.findall(r'qp\["([^"]+)"\]', body))
            # 3.5.48: the base keys are only read through getItemFormQuery; a
            # parser that does not call it (WireguardFmt) does not read them.
            if "getItemFormQuery(" in body:
                read |= base_read
            unread = sorted(read - self.allowed_of(body))
            self.assertEqual([], unread, f"{name} reads keys it does not declare: {unread}")

    def test_vmess_json_keys_are_declared(self):
        self.assertIn("val JSON_KEYS: Set<String>", FMTS)
        body = self._objects()["VmessFmt"]
        declared = set(re.findall(r'"([^"]+)"', re.search(
            r"val JSON_KEYS: Set<String> = setOf\((.*?)\n\s*\)", body, re.S).group(1)))
        # the key the test puts in a VMess JSON as an unknown one is not declared
        self.assertNotIn("unknownKey", declared)
        for a_key in ("v", "ps", "add", "port", "id", "aid", "net", "type", "host", "path", "tls", "sni"):
            self.assertIn(a_key, declared, a_key)
        # every JSON key the parser reads is declared
        read = set(re.findall(r'json\.optString\("([^"]+)"|s\("([^"]+)"\)|s\("([^"]+)"\)', body))
        read = {x for tup in read for x in tup if x}
        self.assertEqual([], sorted(read - declared), f"vmess reads undeclared: {sorted(read - declared)}")

    def test_unkept_keys_names_what_the_parser_never_reads(self):
        self.assertIn("fun unkeptKeys(link: String): List<String>", V2)
        self.assertIn("names.filter { it.isNotEmpty() && it !in VmessFmt.JSON_KEYS }", V2)
        self.assertIn("return qp.keys.filter { it.isNotEmpty() && it !in parser.queryKeys }", V2)
        # the import logs them instead of losing them without a word
        imp = V2[V2.index("fun importText("):]
        # 3.5.50 item 14: the import names every note the link carries, not only
        # the unread keys — importNotes() reads repeated, empty and unread keys.
        self.assertIn("importNotes(profile, line)", imp)
        # 3.5.50 item 14: the note reaches the log as its own "V2 import note:" line.
        self.assertIn('importNotes(profile, line).forEach { ConnectionLog.record("V2 import note: $it") }', imp)
        self.assertIn("ConnectionLog.record(", imp)


class ObfsNoInference(unittest.TestCase):
    """item 3 — the obfs kind is only what the link carried."""

    def test_editor_state_shows_what_the_builder_builds(self):
        # 3.5.51 piece two, fix 2 round 3 (the user's decision, the reference's
        # rule, ServerHysteria2Activity.kt:69): a password with no mask named is
        # a salamander mask, so the editor shows "salamander" over it; a profile
        # with neither shows "none". No guess from a packet size.
        state = V2[V2.index("fun editorState("):]
        state = state[:state.index("fun tcpUserTimeoutApplies(")] if "fun tcpUserTimeoutApplies(" in state else state
        self.assertNotIn('picks["obfs"] = when', state)
        self.assertIn('picks["obfs"] = draft.obfs?.trim()?.takeIf { it.isNotEmpty() }', state)
        self.assertIn('?: if (!draft.obfsPassword.isNullOrBlank()) "salamander" else "none"', state)

    def test_jvm_test_pins_the_three_cases(self):
        self.assertIn("fun anUntouchedSaveKeepsTheTunnelTheLinkCarried", JVM)
        self.assertIn('assertEquals("a save names the mask the password builds", "salamander", saved.obfs)', JVM)
        self.assertIn('assertEquals("a save must not invent gecko", null, assertRoundTrip(sizes).obfs)', JVM)


class ModeIsOneKey(unittest.TestCase):
    """item 4 — `mode` is read for the network the link names."""

    def test_parser_reads_mode_for_its_own_network(self):
        self.assertIn(
            'config.mode = if (config.network == ShardNetwork.XHTTP) qp["grpcMode"] else qp["mode"]', BASE)
        self.assertIn(
            'config.xhttpMode = if (config.network == ShardNetwork.XHTTP) qp["mode"] else qp["xhttpMode"]', BASE)
        self.assertIn('"grpcMode"', BASE)
        self.assertIn('add("grpcMode", p.mode)', V2)

    def test_to_link_writes_both_modes(self):
        self.assertIn('add("mode", if (netKind == ShardNetwork.XHTTP) p.xhttpMode else p.mode)', V2)
        self.assertIn('if (netKind == ShardNetwork.XHTTP) add("grpcMode", p.mode) else add("xhttpMode", p.xhttpMode)', V2)

    def test_jvm_test_switches_the_network_and_keeps_both(self):
        self.assertIn("fun xhttpAndGrpcModesDoNotOverwriteEachOther", JVM)
        self.assertIn('assertEquals("packet-up", grpc.xhttpMode)', JVM)
        self.assertIn('assertEquals("multi", grpc.mode)', JVM)


class HostPathPerNetwork(unittest.TestCase):
    """item 5 — the host/path boxes belong to the network that shows them."""

    def test_memory_class_and_its_use_in_the_editor(self):
        self.assertIn("class NetworkFieldMemory(", V2)
        self.assertIn("headerType: String? = null,", V2)
        self.assertIn("fun switch(from: String?, to: String?, host: String, path: String): Pair<String, String>", V2)
        # 3.5.58 item 1: the memory also carries the link's netMemo for the other networks.
        self.assertIn(
            'val netFields = V2Configs.NetworkFieldMemory(\n'
            '            picks["network"], texts["host"], texts["path"], picks["headerType"], draft.netMemo,\n'
            '        )',
            MAIN,
        )
        self.assertIn("netFields.switch(", MAIN)
        self.assertIn("shownNetwork = V2Configs.NetworkFieldMemory.networkKey(picked)", MAIN)

    def test_from_editor_writes_host_path_only_for_the_network_that_shows_them(self):
        self.assertIn('val showsHost = network != ShardNetwork.GRPC && network != "xdrive"', V2)
        self.assertIn("val showsPath = network != ShardNetwork.KCP && network != ShardNetwork.GRPC", V2)
        self.assertIn('host = if ((hasNetwork && showsHost) || isMasque) nb("host") else draft.host,', V2)
        self.assertIn('path = if ((hasNetwork && showsPath) || isMasque) nb("path") else draft.path,', V2)

    @staticmethod
    def _objects():
        parts = re.split(r"\n(?:internal |)object (\w+)", FMTS)
        return {parts[i]: parts[i + 1] for i in range(1, len(parts), 2)}

    def test_vmess_json_keeps_each_networks_host_path(self):
        body = self._objects()["VmessFmt"]
        kcp = body[body.index("ShardNetwork.KCP -> {"):]
        kcp = kcp[:kcp.index("}")]
        self.assertIn('seed = s("path")', kcp)
        self.assertIn('host = s("host")', kcp)
        self.assertNotIn('path = s("path")', kcp)
        grpc = body[body.index("ShardNetwork.GRPC -> {"):]
        grpc = grpc[:grpc.index("}")]
        self.assertIn('serviceName = s("path")', grpc)
        self.assertIn('authority = s("host")', grpc)
        self.assertNotIn('path = s("path")', grpc)
        self.assertNotIn('host = s("host")', grpc)

    def test_jvm_tests_cover_the_memory_and_the_vmess_json(self):
        self.assertIn("fun hostAndPathAreRememberedPerNetwork", JVM)
        self.assertIn("fun switchingTheNetworkAndBackKeepsHostAndPathOnSave", JVM)
        self.assertIn("fun vmessJsonKeepsEachNetworksHostAndPathApart", JVM)


class ClearedBoxStaysCleared(unittest.TestCase):
    """item 6 — a cleared box must not get its default back on save."""

    def test_from_editor_stores_what_the_box_holds(self):
        body = V2[V2.index("fun fromEditor("):]
        body = body[:body.index("\n    }\n")]
        self.assertIn('remarks = t("remarks"),', body)
        self.assertIn('serverPort = t("serverPort"),', body)
        self.assertIn('mtu = if (isWg) nb("mtu") else draft.mtu,', body)
        self.assertNotIn('ifBlank { "443" }', body)
        self.assertNotIn('ifBlank { "1420" }', body)
        self.assertNotIn('ifBlank { server }', body)

    def test_the_label_is_the_remarks_verbatim(self):
        self.assertIn("val label = ShardUtils.encodeURIComponent(p.remarks.orEmpty())", V2)
        self.assertNotIn("p.remarks.ifBlank { p.server.orEmpty() }", V2)

    def test_the_editor_no_longer_refuses_clear_remarks(self):
        edit = MAIN[MAIN.index("private fun editV2Config("):]
        edit = edit[:edit.index("\n    private fun ")]
        self.assertNotIn('fail("remarks"', edit)
        self.assertNotIn('if (remarks.isBlank())', edit)

    def test_the_references_own_defaults_are_kept(self):
        # because the reference forces these itself
        self.assertIn('isHy2 && built.security.isNullOrBlank() ->', V2)
        self.assertIn('withForced(built).copy(security = "tls", netMemo = memo)', V2)
        self.assertIn('isMasque -> withForced(built).copy(', V2)
        self.assertIn('security = "tls",', V2)
        self.assertIn('picks["xdriveService"]?.ifBlank { null } ?: draft.xdriveService?.ifBlank { null } ?: "google-drive"', V2)
        self.assertIn('mtu = qp["mtu"]?.takeIf { it.isNotBlank() } ?: "1420"', FMTS)

    def test_jvm_test_clears_all_three_boxes(self):
        self.assertIn("fun aClearedBoxStaysClearedThroughSave", JVM)
        self.assertIn('state.texts["remarks"] = ""', JVM)
        self.assertIn('hyState.texts["serverPort"] = ""', JVM)
        self.assertIn('wgState.texts["mtu"] = ""', JVM)
        self.assertIn('assertEquals("1420", profileOf(V2Configs.toLink(wgSaved)).mtu)', JVM)


class RoundTripIsTightened(unittest.TestCase):
    """item 8 — the first save is compared with the imported profile."""

    def test_first_save_is_compared_with_the_imported_profile(self):
        start = JVM.index("private fun assertRoundTrip(link: String): ShardProfile {")
        fn = JVM[start:JVM.index("\n    }", start)]
        self.assertIn('assertEquals("the first save must keep the imported profile", V2Configs.key(draft), V2Configs.key(saved))', fn)
        self.assertIn("val saved = save(draft, V2Configs.editorState(draft))", fn)
        self.assertLess(fn.index("V2Configs.key(draft), V2Configs.key(saved)"), fn.index("val reopened"))


class TypeTestsForTheUncoveredType(unittest.TestCase):
    """item 9 — MASQUE has neither a round trip nor an outbound test."""

    def test_masque_round_trip_and_outbound(self):
        self.assertIn("fun masqueRoundTripsAndBuildsItsOutbound", JVM)
        self.assertIn("private fun masqueLink()", JVM)
        self.assertIn('assertEquals("masque", out.getString("protocol"))', JVM)
        self.assertIn('assertEquals("h3", reopened.alpn)', JVM)
        self.assertIn('assertEquals("cHVibGlja2V5", reopened.publicKey)', JVM)
        self.assertIn('assertEquals(false, reopened.insecure)', JVM)

    def test_every_protocol_type_has_an_outbound_test(self):
        self.assertIn("fun everyProtocolTypeBuildsAnOutbound", JVM)
        self.assertIn('"masque"', JVM)

    def test_masque_parser_reads_its_own_keys(self):
        parts = re.split(r"\n(?:internal |)object (\w+)", FMTS)
        body = next(parts[i + 1] for i in range(1, len(parts), 2) if parts[i] == "MasqueFmt")
        for key in ('address', 'dns', 'headers', 'publickey'):
            self.assertIn(f'{key}', body)
        self.assertIn('network = "masque"', body)


class ReleaseScope(unittest.TestCase):
    """item 11 — the release carries only the 3.5.46 work."""

    def test_the_round_trip_test_keeps_the_647_tests(self):
        for name in (
            "fun vlessTlsKeepsEveryFeatureThroughSaveReopenAndOutbound",
            "fun trojanFlowSurvivesAndReachesTheOutbound",
            "fun hysteria2PinAndHiddenFieldsSurviveSave",
            "fun vmessXhttpRoundTripsWithEchAndMask",
        ):
            self.assertIn(name, JVM)

    def test_no_stale_647_pin_survives_elsewhere(self):
        for f in os.listdir(os.path.join(ROOT, "tests")):
            if not f.startswith("test_") or not f.endswith(".py") or f == "test_v2_gaps_648.py":
                continue
            with open(os.path.join(ROOT, "tests", f), encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotIn("versionCode = 647", text, f)
            self.assertNotIn('versionName = "3.5.45"', text, f)


if __name__ == "__main__":
    unittest.main()
