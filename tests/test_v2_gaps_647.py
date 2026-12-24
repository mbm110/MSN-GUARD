"""3.5.46 (648): the fresh V2 gaps — ECH helper in the delay path, untouched
fields kept on Save, real round-trip tests on the JVM, version bump."""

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
MAIN = read("app", "src", "main", "java", "com", "msnguard", "vpn", "MainActivity.kt")
JVM = read("app", "src", "test", "java", "com", "msnguard", "vpn", "V2RoundTripTest.kt")


class Version(unittest.TestCase):
    def test_version_is_648_and_3_5_46(self):
        self.assertIn("versionCode = 653", GRADLE)
        self.assertIn('versionName = "3.5.51"', GRADLE)


class EchHelperInTheProbePath(unittest.TestCase):
    def test_probe_batch_appends_the_helper_for_every_node(self):
        batch = CONFIGS[CONFIGS.index("fun probeBatch("):]
        batch = batch[:batch.index("\n    }")]
        self.assertIn("ShardOutboundBuilder.echOutbound(node.toShardProfile())", batch)
        self.assertIn("appendEchOutbound(nodeOutbounds, outboundJson, ech, usedCopy)", batch)
        # the helper is built inside the same try as the node's own outbound,
        # so one broken ECH text leaves that node out and keeps the batch.
        self.assertIn("} catch (e: Exception) {", batch)
        self.assertIn("buildErrors[index] = e.message ?: e.javaClass.simpleName", batch)

    def test_the_batch_reserves_every_tag_before_it_writes(self):
        batch = CONFIGS[CONFIGS.index("fun probeBatch("):]
        batch = batch[:batch.index("\n    }")]
        self.assertIn('usedTags.add("blackhole")', batch)
        self.assertIn('usedTags.add("in-$i")', batch)
        self.assertIn('usedTags.add("out-$i")', batch)
        self.assertIn("for (i in nodes.indices) {", batch)

    def test_helper_renumbers_a_taken_tag_and_moves_dialer_proxy(self):
        fn = CONFIGS[CONFIGS.index("private fun appendEchOutbound("):]
        fn = fn[:fn.index("\n    }\n")]
        self.assertIn("if (used.contains(tag)) {", fn)
        self.assertIn('while (used.contains("$original-$n")) n++', fn)
        self.assertIn('tag = "$original-$n"', fn)
        self.assertIn('ech.put("tag", tag)', fn)
        self.assertIn('.optJSONObject("echSockopt")?.put("dialerProxy", tag)', fn)
        self.assertIn("outbounds.put(ech)", fn)

    def test_single_tunnel_still_refuses_a_taken_tag(self):
        fn = CONFIGS[CONFIGS.index("private fun appendEchOutbound("):]
        fn = fn[:fn.index("\n    }\n")]
        self.assertIn("if (used == null) {", fn)
        self.assertIn('echOutbound: tag \\"$original\\" is already used by another outbound', fn)
        tunnel = CONFIGS[CONFIGS.index("fun tunnelConfig("):]
        tunnel = tunnel[:tunnel.index("\n    /**")]
        self.assertIn("appendEchOutbound(outbounds, proxy, ech, null, reserved = TUNNEL_INBOUND_TAGS)", tunnel)


class UntouchedFieldsSurviveSave(unittest.TestCase):
    def test_seeding_has_one_owner_shared_with_the_screen(self):
        self.assertIn("fun editorState(draft: ShardProfile): EditorState", V2)
        self.assertIn("val state = V2Configs.editorState(draft)", MAIN)
        self.assertIn("val texts = state.texts", MAIN)
        self.assertIn("val picks = state.picks", MAIN)
        self.assertIn("val switches = state.switches", MAIN)
        # the screen no longer seeds boxes of its own
        edit = MAIN[MAIN.index("private fun editV2Config("):]
        edit = edit[:edit.index("\n    private fun ")]
        self.assertNotIn('fun seed(key: String, value: String?)', edit)

    def test_from_editor_carries_the_draft_for_unshown_fields(self):
        self.assertIn("else draft.flow,", V2)
        self.assertIn("else -> draft.method", V2)
        self.assertIn("else draft.username,", V2)
        self.assertIn("else draft.headerType,", V2)
        self.assertIn("else draft.host,", V2)
        self.assertIn("else draft.path,", V2)
        self.assertIn("else draft.headers,", V2)
        # 3.5.51 piece-two fix item 6: the obfs-password rule is its own helper;
        # a non-Hysteria2 type keeps the draft's value exactly as before.
        self.assertIn('if (!isHy2) draft.obfsPassword else (field("obfsPassword") ?: if (obfsNonePicked) draft.obfsPassword else null)', V2)
        self.assertIn("else draft.seed,", V2)
        self.assertIn("else draft.kcpMtu,", V2)
        self.assertIn("else draft.kcpTti,", V2)
        self.assertIn("else draft.mode,", V2)
        self.assertIn("else draft.serviceName,", V2)
        self.assertIn("else draft.authority,", V2)
        self.assertIn("else draft.xhttpMode,", V2)
        self.assertIn("else draft.xhttpExtra,", V2)
        # 3.5.51 item 9: xdrive leftovers stay on the protocol types that carry
        # a network; WireGuard no longer inherits them.
        self.assertIn("else if (hasNetwork) draft.xdriveService else null,", V2)
        self.assertIn("else if (hasNetwork) draft.xdriveSecrets else null,", V2)
        self.assertIn("else if (hasNetwork) draft.xdriveExtra else null,", V2)
        self.assertIn("else draft.sni,", V2)
        self.assertIn("else draft.insecure,", V2)
        self.assertIn("else draft.fingerPrint,", V2)
        self.assertIn("else draft.alpn,", V2)
        self.assertIn("else draft.cipherSuites,", V2)
        self.assertIn("else draft.curvePreferences,", V2)
        self.assertIn("else draft.enableSessionResumption,", V2)
        self.assertIn("else draft.echConfigList,", V2)
        self.assertIn("else draft.echOutbound,", V2)
        self.assertIn("else draft.verifyPeerCertByName,", V2)
        self.assertIn("else draft.pinnedCA256,", V2)
        self.assertIn("else -> draft.publicKey", V2)
        self.assertIn("else draft.shortId,", V2)
        self.assertIn("else draft.spiderX,", V2)
        self.assertIn("else draft.mldsa65Verify,", V2)
        self.assertIn("else draft.preSharedKey,", V2)
        self.assertIn("else draft.reserved,", V2)
        self.assertIn("else draft.localAddress,", V2)
        self.assertIn("else draft.remoteDNS,", V2)
        self.assertIn("else draft.mtu,", V2)
        self.assertIn("else draft.obfs,", V2)
        self.assertIn("obfsPassword = obfsPasswordAfterPick(isHy2, obfsNonePicked, draft) { nb(it) },", V2)
        self.assertIn("else draft.minPacketSize,", V2)
        self.assertIn("else draft.maxPacketSize,", V2)
        self.assertIn("else draft.portHopping,", V2)
        self.assertIn("else draft.portHoppingInterval,", V2)
        self.assertIn("else draft.bandwidthDown,", V2)
        self.assertIn("else draft.bandwidthUp,", V2)
        self.assertIn("else draft.browserDialerMode,", V2)
        self.assertIn("alterId = draft.alterId,", V2)
        self.assertIn("quicSecurity = draft.quicSecurity,", V2)
        self.assertIn("quicKey = draft.quicKey,", V2)
        self.assertIn("packetEncoding = draft.packetEncoding,", V2)

    def test_wireguard_has_no_network_pick_so_nothing_is_invented(self):
        self.assertIn("} else if (isWg) {", V2)
        self.assertIn("draft.network\n        } else {", V2)

    def test_a_type_still_writes_its_own_controls(self):
        # the shown controls are still read from the maps.
        # 3.5.46: the remarks and port pins that stood here as
        # `ifBlank { server }` / `ifBlank { "443" }` were the default-filling
        # 3.5.46 item 6 removes (a cleared box must stay cleared); the fields
        # are still read from the maps, see test_v2_gaps_648.py.
        for pin in (
            'serverPort = t("serverPort"),',
            'sni = if (hasNetwork || isMasque || isHy2) nb("sni") else draft.sni,',
            'alpn = if (hasNetwork || isMasque) nb("alpn") else draft.alpn,',
            'dialMode = nb("dialMode"),',
            'tcpUserTimeout = ShardTcpUserTimeout.parse(t("tcpUserTimeout")),',
        ):
            self.assertIn(pin, V2)

    def test_no_field_is_left_with_the_old_null_fallback(self):
        body = V2[V2.index("fun fromEditor("):]
        body = body[:body.index("\n    }\n")]
        allowed = ("xdriveService", "xdriveSecrets", "xdriveExtra")
        for line in body.splitlines():
            if "else null," in line:
                self.assertTrue(any(a in line for a in allowed), line.strip())
        self.assertNotIn("else -> null", body)


class RealRoundTripTests(unittest.TestCase):
    def test_jvm_test_runs_the_real_kotlin_chain(self):
        for pin in (
            "V2Configs.parseLine(link)",
            "V2Configs.editorState(draft)",
            "V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)",
            "V2Configs.toLink(saved)",
            "ShardOutboundBuilder.outbound(reopened",
            "ShardConfigs.probeBatch(context, nodes",
            "ShardConfigs.tunnelConfig(context, node",
        ):
            self.assertIn(pin, JVM)

    def test_every_protocol_has_at_least_one_round_trip(self):
        for test in (
            "fun vlessTlsKeepsEveryFeatureThroughSaveReopenAndOutbound",
            "fun trojanFlowSurvivesAndReachesTheOutbound",
            "fun socksPasswordWithoutUserAndSharedQuerySurvive",
            "fun shadowsocksSharedQuerySurvives",
            "fun hysteria2PinAndHiddenFieldsSurviveSave",
            "fun wireguardTargetStrategyAndMaskSurvive",
            "fun vmessXhttpRoundTripsWithEchAndMask",
        ):
            self.assertIn(test, JVM)

    def test_ech_helper_is_asserted_in_both_probe_and_tunnel(self):
        self.assertIn("fun probeBatchBuildsTheEchHelperOutboundEachProxyNames", JVM)
        self.assertIn("fun tunnelConfigCarriesTheEchHelperOutbound", JVM)
        self.assertIn("fun aNodeWithoutEchAddsNoHelperOutbound", JVM)
        self.assertIn('assertNotEquals("the two helpers need distinct tags", dialers[0], dialers[1])', JVM)

    def test_a_second_untouched_save_does_not_drift(self):
        self.assertIn('assertEquals("a second save must not drift"', JVM)


if __name__ == "__main__":
    unittest.main()
