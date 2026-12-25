"""3.5.36 (SHARD): the pinned core's shape, every parameter, exact-line dedupe,
refresh-before-connect, and a real-delay test of every config with a fallback walk.

Each check names the rule it pins, so a later edit that quietly restores the old
behaviour (nested settings, key-based dedupe, the TCP-only ping, the slice race)
fails here.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
KOTLIN = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


BUILDER = read("app/src/main/java/com/msnguard/vpn/shard/ShardOutboundBuilder.kt")
IMPORT = read("app/src/main/java/com/msnguard/vpn/shard/ShardImport.kt")
FMT = read("app/src/main/java/com/msnguard/vpn/shard/ShardFmtBase.kt")
PROFILE = read("app/src/main/java/com/msnguard/vpn/shard/ShardProfile.kt")
FMTS = read("app/src/main/java/com/msnguard/vpn/shard/ShardFmts.kt")
MANAGER = read("app/src/main/java/com/msnguard/vpn/ShardManager.kt")
CONFIGS = read("app/src/main/java/com/msnguard/vpn/ShardConfigs.kt")
PROBE = read("app/src/main/java/com/msnguard/vpn/ShardProbe.kt")
TESTER = read("app/src/main/java/com/msnguard/vpn/ShardRealDelayTester.kt")
SUBSCRIPTION = read("app/src/main/java/com/msnguard/vpn/ShardSubscription.kt")
SERVICE = read("app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt")
ACTIVITY = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
WORKFLOW = read(".github/workflows/xray-binary.yml")
SMOKE = read("tools/xray-smoke.json")
GRADLE = read("app/build.gradle.kts")


class Core(unittest.TestCase):
    def test_workflow_pins_the_flat_settings_commit(self):
        self.assertIn("be084ade21cd469ae036342107325a631ba23996", WORKFLOW)
        self.assertNotIn("aa7886b51c14", WORKFLOW)

    def test_workflow_gates_the_core_identity_and_shape(self):
        for token in ("maxInnerConns", "xudpProxyUDP443", "dialMode", "tcpUserTimeout",
                      "settings.vnext", "/tmp/xray-host version"):
            self.assertIn(token, WORKFLOW)

    def test_smoke_config_is_flat(self):
        self.assertNotIn('"vnext"', SMOKE)
        self.assertNotIn('"servers"', SMOKE)
        self.assertNotIn('"allowInsecure": true', SMOKE)
        self.assertIn('"multiplex"', SMOKE)

    def test_no_outbound_writes_the_removed_envelopes(self):
        self.assertNotIn('put("vnext"', BUILDER)
        self.assertNotIn('put("servers"', BUILDER)
        self.assertNotIn('put("mux"', CONFIGS)
        self.assertNotIn('out.put("mux"', CONFIGS)

    def test_allow_insecure_is_never_emitted(self):
        self.assertNotIn('put("allowInsecure"', BUILDER)
        self.assertIn("removed allowInsecure", BUILDER)


class Parameters(unittest.TestCase):
    def test_parser_reads_every_new_query_key(self):
        for key in ('qp["mtu"]', 'qp["tti"]', 'qp["tut"]', 'qp["cp"]', 'qp["esr"]',
                    'qp["targetStrategy"]', 'qp["dialMode"]'):
            self.assertIn(key, FMT, key)

    def test_profile_carries_them(self):
        for field in ("kcpMtu", "kcpTti", "tcpUserTimeout", "curvePreferences",
                      "enableSessionResumption", "targetStrategy"):
            self.assertIn(field, PROFILE, field)

    def test_packet_encoding_is_read_and_named_as_ineffective(self):
        # The pinned core (be084ade) has no packetEncoding field: the parameter
        # is read so it is not silently dropped, then named in the notes with
        # the reason and left out of the outbound.
        self.assertIn('qp["packetEncoding"]', FMT)
        self.assertIn("packetEncoding", PROFILE)
        self.assertIn("packetEncoding=${p.packetEncoding}", BUILDER)
        self.assertIn("has no such field", BUILDER)
        self.assertIn("in its MultiplexConfig", BUILDER)

    def test_quic_keys_are_named_as_ineffective(self):
        self.assertIn("quicSecurity/quicKey", BUILDER)

    def test_builder_maps_them(self):
        for token in ('put("dialMode"', 'put("tcpUserTimeout"', 'put("curvePreferences"',
                      'put("enableSessionResumption"', 'put("kcpSettings"', 'put("finalmask"',
                      'put("sockopt"'):
            self.assertIn(token, BUILDER, token)

    def test_warp_chain_socks_outbound_is_flat_too(self):
        # The warp-upstream outbound in tunnelConfig: code lines only, so the
        # comment naming the removed envelope and the DNS "servers" list do not
        # count.
        tunnel = CONFIGS.split("fun tunnelConfig")[1].split("private fun fragmentedDirect")[0]
        code = "\n".join(l for l in tunnel.splitlines() if not l.strip().startswith("//"))
        block = code[code.index('put("tag", "warp-upstream")'):]
        block = block[:block.index("})") + 2]
        self.assertNotIn('put("servers"', block)
        self.assertIn('put("address", "127.0.0.1")', block)
        self.assertIn('put("port", dialViaPort)', block)

    def test_multiplex_goes_into_settings(self):
        # 3.5.52: mux lives in settings (the outbound-level "mux" object is
        # ignored by the core) and is written by the builder's own rule copied
        # from the reference; SHARD no longer injects a forced one.
        self.assertIn('multiplexFor(profile)?.let { settings.put("multiplex", it) }', BUILDER)
        self.assertIn("maxInnerConns", BUILDER)
        self.assertIn("xudpMaxInnerConns", BUILDER)
        self.assertNotIn('out.getJSONObject("settings").put("multiplex"', CONFIGS)

    def test_tcp_user_timeout_rule_matches_the_core(self):
        rule = read("app/src/main/java/com/msnguard/vpn/shard/ShardTcpUserTimeout.kt")
        self.assertIn('"kcp" -> false', rule)
        self.assertIn('"xhttp", "xdrive" -> !(security == "tls" && alpnProtocols(alpn) == listOf("h3"))', rule)
        self.assertIn('ShardType.MASQUE -> alpn?.trim() == "h2"', rule)
        self.assertIn("ShardType.SOCKS -> true", rule)


class Lines(unittest.TestCase):
    def test_parse_has_no_key_based_dedupe(self):
        self.assertNotIn("seen.add(node.key)", CONFIGS)
        self.assertNotIn("node.key", CONFIGS.split("fun parseCounted")[1].split("fun parseOne")[0])

    def test_only_exact_duplicate_lines_are_dropped(self):
        self.assertIn("if (!seen.add(line)) { dups++; continue }", IMPORT)
        self.assertIn('if (line.isEmpty() || line.startsWith("#")) { headers++; continue }', IMPORT)

    def test_counts_are_reported(self):
        self.assertIn("data class Counts(", IMPORT)
        self.assertIn("headers ${counts.headers}", SUBSCRIPTION)
        self.assertIn("exact duplicates ${counts.exactDuplicates}", SUBSCRIPTION)

    def test_base64_bodies_are_decoded(self):
        self.assertIn("ShardUtils.decode(body)", IMPORT)


class RefreshBeforeConnect(unittest.TestCase):
    def test_start_refreshes_before_reading(self):
        order = MANAGER.split("fun startLocked")[1]
        # Fresh-response ownership replaces the old cache reader.
        self.assertLess(order.index("refreshForConnect(context)"), order.index("val pool = refresh.nodes"))
        self.assertNotIn("ShardSubscription.nodes(context)", order)

    def test_failed_refresh_stops_without_a_stored_list(self):
        # No-cache requirement explicitly supersedes stored-list fallback.
        gate = MANAGER.split("if (!refresh.ok)", 1)[1].split("val pool = refresh.nodes", 1)[0]
        self.assertIn("subscription update failed:", gate)
        self.assertIn("return false", gate)
        self.assertNotIn("using the stored list", MANAGER)

    def test_fresh_fetch_keeps_original_full_download_budgets_without_mirror(self):
        self.assertIn("CONNECT_TIMEOUT_MS = 12_000", SUBSCRIPTION)
        self.assertIn("READ_TIMEOUT_MS = 20_000", SUBSCRIPTION)
        self.assertNotIn("MIRROR_URL", SUBSCRIPTION)


class RealDelay(unittest.TestCase):
    def test_rules_match_the_reference_probe(self):
        self.assertIn("DELAY_TEST_URL = ShardProbe.PROBE_URL", TESTER)
        self.assertIn('const val PROBE_URL = "https://$HOST$PATH"', PROBE)
        self.assertIn('private const val HOST = "www.gstatic.com"', PROBE)
        self.assertIn('private const val PATH = "/generate_204"', PROBE)
        self.assertIn("ShardProbe.timed(port, deadline)", TESTER)
        self.assertIn("TIMEOUT_MS = 12_000", TESTER)
        self.assertIn("CONCURRENCY = 16", TESTER)
        self.assertIn("ATTEMPTS = 2", TESTER)
        self.assertIn("TLS_HANDSHAKE_TIMEOUT_MS = 6_000", PROBE)
        self.assertIn("if (best < 0 || probe.ms < best) best = probe.ms", TESTER)

    def test_web_gate_is_gone(self):
        self.assertNotIn("ShardWebProbe", TESTER)
        self.assertNotIn("ShardWebProbe", MANAGER)
        self.assertNotIn("ShardWebProbe", SERVICE)
        self.assertNotIn("github.com", TESTER)
        self.assertNotIn("full:github.com", CONFIGS)
        self.assertFalse((KOTLIN / "ShardWebProbe.kt").exists())

    def test_no_tcp_only_shortcut_anywhere(self):
        self.assertNotIn("socketConnectTime", TESTER)
        self.assertNotIn("onlyTcp", TESTER)

    def test_probe_is_tls_204_and_not_plain_http(self):
        self.assertNotIn(", 80)", PROBE)
        self.assertIn('private const val PORT = 443', PROBE)
        self.assertIn('endpointIdentificationAlgorithm = "HTTPS"', PROBE)
        self.assertIn("code != 200 && code != 204", PROBE)

    def test_manager_tests_every_config_then_walks_healthy(self):
        body = MANAGER.split("fun startLocked")[1]
        self.assertIn("ShardRealDelayTester.measureAll(", body)
        self.assertIn("sortedWith(compareBy({ it.value.delayMs }, { it.index }))", body)
        self.assertIn("connectFromQueue(context, verboseLog, port", body)
        self.assertIn("private fun connectFromQueue(", MANAGER)
        self.assertNotIn("private fun race(", MANAGER)

    def test_rotate_walks_to_the_next_healthy_without_retesting(self):
        rotate = MANAGER.split("fun rotate(")[1].split("fun isHealthy")[0]
        self.assertIn("queueIndex++", rotate)
        self.assertIn("connectFromQueue", rotate)
        self.assertNotIn("measureAll", rotate)

    def test_every_result_is_logged_with_name_delay_or_reason(self):
        # 3.5.40: the family is the node address's own (ip=), and the healthy
        # line carries the attempts that passed.
        self.assertIn('${r.delayMs} ms · ip=${addressFamily(r.node)} · ${r.reason}', MANAGER)
        self.assertIn("ip=${addressFamily(node)}", MANAGER)
        self.assertIn('"$TAG unhealthy ${LogRedactor.nodeTag(r.node.key)}: ${r.reason}"', MANAGER)
        # Counts and the fastest healthy config are named explicitly.
        self.assertIn('test done: ${ordered.size}/$total healthy', MANAGER)
        self.assertIn('fastest ${it.delayMs} ms', MANAGER)

    def test_unbuildable_config_does_not_break_the_batch(self):
        self.assertIn("buildErrors", CONFIGS)
        self.assertIn("probeBatch(", TESTER)
        self.assertIn("runBatch(context, left", TESTER)
        self.assertIn("runBatch(context, right", TESTER)


class ProgressAndStop(unittest.TestCase):
    def test_progress_and_detail_reach_the_connect_box(self):
        self.assertIn("onDetail = { text -> sendStatus(STATUS_CONNECTING, text, connectProgress) }", SERVICE)
        self.assertIn("onDetail?.invoke", MANAGER)

    def test_cancel_reaches_the_tester(self):
        self.assertIn("cancelFlag = { stopRequestedDuringStart }", MANAGER)
        self.assertIn("real-delay-cancel", TESTER)
        self.assertIn("if (cancelFlag()) { kill(watched); return@Thread }", TESTER)

    def test_switching_method_stops_only_the_shard_test(self):
        self.assertIn('if (protocol != Protocol.SHARD) ShardManager.cancelTest("method switched")', ACTIVITY)
        self.assertIn("fun cancelTest(", MANAGER)

    def test_core_version_is_logged(self):
        self.assertIn("logCoreVersion(context)", MANAGER)
        self.assertIn('ProcessBuilder(bin.absolutePath, "version")', MANAGER)


class Hysteria(unittest.TestCase):
    """hysteria2: the parameters the reference reads and the masks it writes."""

    def test_link_keys_are_read(self):
        for key in ('qp["obfs"]', 'qp["obfs-password"]', 'qp["minPacketSize"]', 'qp["maxPacketSize"]',
                    'qp["mport"]', 'qp["hop-interval"]', 'qp["up"]', 'qp["down"]'):
            self.assertIn(key, FMTS, key)

    def test_network_is_hysteria_after_get_item_form_query(self):
        # getItemFormQuery sets network from `type` (default tcp); a hysteria2
        # link with any query used to come out as a tcp outbound.
        block = FMTS.split("internal object Hysteria2Fmt")[1]
        i = block.index("getItemFormQuery(this, qp)")
        j = block.index("network = ShardNetwork.HYSTERIA", i)
        self.assertLess(j, block.index('security = qp["security"]', i))

    def test_masks_are_written_as_the_reference_does(self):
        for token in ('put("type", "salamander")', 'put("type", "udphop")',
                      'put("mode", "intervallocal,intervalremote")', 'put("remotePorts", hop)',
                      'put("packetSize", "$min-$max")',
                      'put("brutalUp", up)', 'put("brutalDown", down)',
                      'put("congestion", "brutal")'):
            self.assertIn(token, BUILDER, token)

    def test_alpn_is_h3_and_hy2_is_accepted(self):
        self.assertIn('listOf("h3")', BUILDER)
        self.assertIn('"hy2://"', IMPORT)

    def test_hysteria1_is_not_turned_into_a_v2_node(self):
        self.assertNotIn('"hysteria://"', IMPORT)


class Version(unittest.TestCase):
    def test_version_is_3_5_38(self):
        self.assertIn("versionCode = 653", GRADLE)
        self.assertIn('versionName = "3.5.51"', GRADLE)

    def test_unit_tests_for_the_shard_exist(self):
        self.assertTrue((ROOT / "app/src/test/java/com/msnguard/vpn/ShardParityTest.kt").exists())


if __name__ == "__main__":
    unittest.main()
