"""3.5.2: chain-path upload, UDP flood, warm-up, server list, session log.

One file for the five changes that share a cause: a chained session was healthy at
the transport level and unpleasant at the edges — a stream of refused UDP
ASSOCIATEs, a slow first page, a stale server list, and no numbers to prove any of
it. Each check below names the failure it pins, so a future edit that quietly
undoes one is caught here rather than in a field log from three time zones away.

Run directly (`python3 tests/test_chain_upload_and_udp_352.py`) or under unittest.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
FRONT = (APP / "ChainSocksFront.kt").read_text(encoding="utf-8")
WARMUP = (APP / "ExitWarmup.kt").read_text(encoding="utf-8")
HEV = (APP / "HevEngine.kt").read_text(encoding="utf-8")
SERVERS = (APP / "PsiphonServerList.kt").read_text(encoding="utf-8")
CORECFG = (APP / "CoreConfig.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
WORKFLOW = (ROOT / ".github/workflows/build-psiphon-aar.yml").read_text(encoding="utf-8")
PATCH = ROOT / "tools/psiphon-cdn-fronting.patch"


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


# ------------------------------------------------------------------ work 4
class UdpAssociateIsRefusedOnceAndDropped(unittest.TestCase):
    def test_non_connect_commands_are_answered_not_ignored(self):
        body = code_only(function_body(FRONT, "private fun refuseNonConnect("))
        self.assertIn("reply(output, REP_CMD_NOT_SUPPORTED)", body)

    def test_the_answer_goes_out_before_the_socket_closes(self):
        # A reply written after close() is a reply nobody reads; the caller closes
        # only once refuseNonConnect has flushed.
        caller = code_only(function_body(FRONT, "private fun handleClient("))
        refused = caller.index("refuseNonConnect(command, output)")
        # The close that matters is the one in the refusal branch, after the reply.
        self.assertLess(refused, caller.index("closeQuietly(client)", refused))

    def test_connect_is_relayed_byte_for_byte(self):
        # Re-encoding a request is how a relay silently breaks an address type it
        # did not think about; the request is forwarded as received.
        body = code_only(function_body(FRONT, "private fun relay("))
        self.assertIn("upOut.write(header)", body)
        self.assertIn("upOut.write(addressBlock)", body)

    def test_the_refusals_are_counted_not_printed_per_flow(self):
        body = code_only(function_body(FRONT, "private fun refuseNonConnect("))
        self.assertIn("count == 1L || count % 100L == 0L", body)

    def test_only_the_chained_path_starts_the_front(self):
        body = code_only(function_body(SERVICE, "override fun onConnected()"))
        self.assertIn("if (chainMode)", body)
        self.assertIn("ChainSocksFront.start(", body)

    def test_tor_keeps_its_own_front_and_udpgw(self):
        # Tor's UDP must still reach the in-process udpgw; routing it here would
        # break the circuit's name resolution.
        tor = (APP / "TorSocksFront.kt").read_text(encoding="utf-8")
        self.assertIn("UDPGW_PORT = 7300", tor)
        self.assertIn("serveUdpgw(", tor)
        self.assertNotIn("ChainSocksFront", tor)

    def test_the_front_is_torn_down_with_the_session(self):
        body = code_only(function_body(SERVICE, "private fun stopTunnel("))
        self.assertIn("ChainSocksFront.stop()", body)


# ------------------------------------------------------------------ work 3
class TheExitIsWarmedAfterConnectingNotDuring(unittest.TestCase):
    def test_warmup_starts_only_after_the_tunnel_is_up(self):
        body = code_only(function_body(SERVICE, "override fun onConnected()"))
        self.assertLess(body.index("psiphonVpnActivated = true"), body.index("ExitWarmup.start(port)"))

    def test_it_resolves_by_name_so_the_exit_does_the_lookup(self):
        body = code_only(function_body(WARMUP, "private fun warm("))
        self.assertIn("request[3] = 3", body)  # ATYP_DOMAIN
        self.assertIn('request[1] = 1', body)  # CONNECT

    def test_each_dial_is_bounded_and_skipped_on_failure(self):
        self.assertIn("PER_NAME_TIMEOUT_MS", WARMUP)
        body = code_only(function_body(WARMUP, "private fun warm("))
        self.assertIn("soTimeout = PER_NAME_TIMEOUT_MS", body)
        self.assertIn("catch (_: Throwable)", body)

    def test_it_reports_the_count_and_the_duration(self):
        self.assertIn('"$TAG: $ok of ${names.size} names ready at the exit in $elapsed ms "', WARMUP)

    def test_the_name_list_is_common_destinations_or_learned_never_invented(self):
        self.assertIn("private val KNOWN = listOf(", WARMUP)
        self.assertIn("fun learnedHostnames()", WARMUP)
        # Learned names come from the front seeing a real request by name.
        self.assertIn("ExitWarmup.rememberHostname(", FRONT)

    def test_it_runs_off_the_connect_path(self):
        self.assertIn('}, "$TAG-warm").apply { isDaemon = true }.start()', WARMUP)


# ------------------------------------------------------------------ work 5
class SharedHevProfiles(unittest.TestCase):
    def test_explicit_capacity_and_defaults(self):
        for name, value in dict(TASK_STACK_SIZE=262144, TCP_BUFFER_SIZE=262144,
                                MAX_SESSION_COUNT=4096, MAPDNS_CACHE_SIZE=32768,
                                DEFAULT_TASK_STACK_SIZE=81920, DEFAULT_MAPDNS_CACHE_SIZE=10000).items():
            with self.subTest(key=name):
                self.assertIn(f"private const val {name} = {value}\n", HEV)

    def test_only_the_two_main_calls_and_psiphon_opt_in(self):
        calls = re.findall(r'TunEngineManager\.start\(([^)]*)\)', code_only(SERVICE))
        self.assertCountEqual(calls, [
            'this, tunFd, enginePort, mtu = currentTunMtu, psiphon = true',
            'this, tun!!, TorManager.FRONT_SOCKS_PORT, mtu = torMtu, dnsOnly = true, forceLegacy = true',
            'this, tun!!, ShardSocksFront.LISTEN_PORT, mtu = shardMtu',
            'this, tun!!, dnsSocksPort, mtu = mtu',
            'this, tun!!, socksForEngine, mtu = warpMtu, mainHev = true',
            'this, tun!!, socksForEngine, mtu = mtu, mainHev = true',
        ])
        manager = code_only((APP / "TunEngine.kt").read_text())
        self.assertIn('mainHev: Boolean = false', manager)
        main = '!psiphon && mainHev && engine === HevEngine -> HevEngine.startMain(fd, socksPort, mtu)'
        self.assertIn(main, manager)
        self.assertLess(manager.index(main), manager.index('!psiphon -> engine.start'))

    def test_no_session_flag_can_override_the_next_profile(self):
        self.assertNotIn('chainTuning', HEV + SERVICE)
        for entry, profile in [('override fun start(', 'DEFAULT'), ('fun startMain(', 'MAIN'),
                               ('fun startPsiphon(', 'PSIPHON')]:
            body = function_body(HEV, entry)
            self.assertIn(f'return startWithProfile(fd, socksPort, mtu, Profile.{profile})', body)
        self.assertIn('val yaml = configYaml(socksPort, mtu, profile)', HEV)
        self.assertIn('cfgFile.writeText(yaml)', HEV)

    def test_only_opted_in_profiles_write_the_extra_keys(self):
        self.assertIn('val tuned = profile != Profile.DEFAULT', HEV)
        misc = HEV.split('appendLine("misc:")')[1].split('appendLine("  connect-timeout:')[0]
        self.assertEqual(' '.join(line.strip() for line in misc.splitlines() if line.strip()),
            'if (tuned) { appendLine("  tcp-buffer-size: $TCP_BUFFER_SIZE") '
            'appendLine("  task-stack-size: $TASK_STACK_SIZE") '
            'appendLine("  max-session-count: $MAX_SESSION_COUNT") '
            '} else { appendLine("  task-stack-size: $DEFAULT_TASK_STACK_SIZE") }')
        self.assertIn('appendLine("  cache-size: ${if (tuned) MAPDNS_CACHE_SIZE else DEFAULT_MAPDNS_CACHE_SIZE}")', HEV)
        for key in ('max-session-count', 'tcp-buffer-size', 'cache-size'):
            self.assertEqual(HEV.count(f'appendLine("  {key}:'), 1)

    def test_mtu_is_not_touched_anywhere_in_this_change(self):
        for text in (FRONT, WARMUP, HEV, SERVERS):
            self.assertNotIn("mtu =", text.replace("mtu=$mtu", ""))

    def test_the_core_has_no_window_or_buffer_knobs_to_set(self):
        # The report has to state this rather than imply it was tuned: the core's
        # config surface carries no HTTP/2 window or socket buffer field, so the
        # only place these values could live is Go source.
        self.assertNotIn("InitialConnWindowSize", SERVICE)
        self.assertNotIn("SetWriteBuffer", SERVICE)


# ------------------------------------------------------------------ work 2
class TheServerListIsNotFrozen(unittest.TestCase):
    def test_the_feature_is_off_exactly_when_no_url_is_configured(self):
        # 3.5.2 shipped this inert and pinned "the list is empty"; 3.5.3 fills it.
        # What must stay true is the switch itself: configured means the core is
        # told, and unconfigured means nothing is written at all.
        self.assertIn("PSIPHON_REMOTE_SERVER_LIST_URL", CORECFG)
        self.assertIn("fun isConfigured(): Boolean", SERVERS)

    def test_nothing_is_written_to_the_config_while_it_is_unset(self):
        self.assertIn("if (PsiphonServerList.isConfigured()) {", SERVICE)
        # The URL key is always written and, unset, carries nothing — the same value
        # the hard-coded empty string used to send.
        self.assertIn('put("RemoteServerListURL", CoreConfig.PSIPHON_REMOTE_SERVER_LIST_URL)', SERVICE)

    def test_the_verified_copy_has_a_fixed_home_and_a_migration_source(self):
        self.assertIn('File(ctx.filesDir, "psiphon_remote_server_list")', SERVERS)
        self.assertIn("MigrateRemoteServerListDownloadFilename", SERVICE)

    def test_the_report_is_read_from_the_file_not_from_a_counter(self):
        self.assertIn("unique addresses $unique, duplicates", SERVERS)

    def test_a_failure_names_what_is_still_in_use(self):
        self.assertIn("previous verified list kept", SERVERS)
        self.assertIn("compiled-in entries still in use", SERVERS)


# ------------------------------------------------------------------ work 6
class TheSessionLogCarriesTheNumbers(unittest.TestCase):
    def test_the_three_landmarks_exist_and_are_stamped(self):
        for field in ("chainStartedAtMs", "chainOuterReadyAtMs", "chainConnectedAtMs"):
            with self.subTest(field=field):
                self.assertIn(f"private var {field} = 0L", SERVICE)
        self.assertIn("chainStartedAtMs = System.currentTimeMillis()", SERVICE)
        self.assertIn("chainOuterReadyAtMs = System.currentTimeMillis()", SERVICE)

    def test_the_session_close_line_names_all_five_facts(self):
        body = code_only(function_body(SERVICE, "private fun stopTunnel("))
        line = body[body.index('"Chain session: protocol='):]
        for needle in ("protocol=", "tunnel up for", "warm-up", "upload ", "download "):
            with self.subTest(fact=needle):
                self.assertIn(needle, line)

    def test_the_line_is_written_before_state_is_cleared(self):
        body = code_only(function_body(SERVICE, "private fun stopTunnel("))
        self.assertLess(body.index("Chain session:"), body.index("stopWatchdog()"))


# ------------------------------------------------------------------ work 1
class TheCoreIsBuiltFromUpstreamPlusAPatch(unittest.TestCase):
    def test_the_workflow_takes_the_official_repository_at_a_tag(self):
        self.assertIn("repository: Psiphon-Labs/psiphon-tunnel-core", WORKFLOW)
        self.assertIn("default: 'v2.0.44'", WORKFLOW)

    def test_the_patch_is_applied_with_zero_fuzz(self):
        self.assertIn("--fuzz=0", WORKFLOW)
        self.assertIn("tools/psiphon-cdn-fronting.patch", WORKFLOW)

    def test_the_patch_carries_the_keys_the_app_actually_sets(self):
        text = PATCH.read_text(encoding="utf-8")
        for key in ("FrontedMeekDialOverrides", "FrontedMeekCDNScanSpec",
                    "FrontedMeekCDNScanUseBuiltInSpec", "FRONTED-MEEK-CDN-OSSH"):
            with self.subTest(key=key):
                self.assertIn(key, text)

    def test_the_build_still_refuses_to_ship_a_core_without_them(self):
        self.assertIn("AAR is missing CDN-fronting support", WORKFLOW)

    def test_the_core_build_date_is_printed_where_it_is_produced(self):
        self.assertIn("CORE_BUILD_DATE=$BUILDDATE", WORKFLOW)


# ------------------------------------------------------------------ version
class Version(unittest.TestCase):
    def test_version_is_the_release_version(self):
        self.assertIn("versionCode = 623", GRADLE)
        self.assertIn('versionName = "3.5.21"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)