"""3.4.74: the app-side DNS keepalive, and four tuning values back to engine defaults.

Two differences from WhiteDNS were left after 3.4.73:

  item 1 — WhiteDNS keeps a DNS session warm from the APP (`WhiteDnsTrafficWarmup`,
           `startTrafficKeepalive`): it dials the session's own SOCKS5 listener,
           CONNECTs to 1.1.1.1:80, sends a HEAD and requires the HTTP status line
           back. MSN had no such job, so a session that went quiet stayed quiet.
           `DnsKeepalive` + `DnsKeepaliveProbe` now do exactly that: four warm-up
           probes 300 ms apart, then one every 2 s, success never logged, a failure
           logged only on a state change or once a minute — and a failed probe is
           ONLY a log line. Nothing here can disconnect, stop an engine or fail a
           connect; the 3.4.71 rule that HTTP probes never judge a DNS session stands.

  item 2 — four values still ran stricter than the engine's own defaults, which is
           where WhiteDNS keeps them: RECHECK_SERVER_INTERVAL_SECONDS 60.0 -> 1.0,
           STREAM_RESOLVER_FAILOVER_RESEND_THRESHOLD 2 -> 1,
           STREAM_RESOLVER_FAILOVER_COOLDOWN 2.5 -> 0.5,
           AUTO_DISABLE_TIMEOUT_WINDOW_SECONDS 30.0 -> 20.0. Everything else in the
           tuning base is pinned against the 3.4.73 file, so a stray edit cannot
           ride along.

The six warm-up/proxy/auto-tune keys written in 3.4.73 stay: verified inert in both
binaries and not part of this release's change.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
KEEPALIVE = (APP / "DnsKeepalive.kt").read_text(encoding="utf-8")
PROBE = (APP / "DnsKeepaliveProbe.kt").read_text(encoding="utf-8")
BASE = (ROOT / "app/src/main/assets/masterdns_tuning_base.toml").read_text(encoding="utf-8")

BASE_3473 = {
    "RESOLVER_BALANCING_STRATEGY": "3",
    "UPLOAD_PACKET_DUPLICATION_COUNT": "4",
    "UPLOAD_SETUP_PACKET_DUPLICATION_COUNT": "4",
    "DOWNLOAD_PACKET_DUPLICATION_COUNT": "8",
    "DOWNLOAD_SETUP_PACKET_DUPLICATION_COUNT": "8",
    "STREAM_RESOLVER_FAILOVER_RESEND_THRESHOLD": "2",
    "STREAM_RESOLVER_FAILOVER_COOLDOWN": "2.5",
    "RECHECK_INACTIVE_SERVERS_ENABLED": "true",
    "AUTO_DISABLE_TIMEOUT_SERVERS": "true",
    "AUTO_DISABLE_TIMEOUT_WINDOW_SECONDS": "30.0",
    "BASE_ENCODE_DATA": "false",
    "HTTP_PROXY_ENABLED": "true",
    "HTTP_PROXY_PORT": "10887",
    "TRAFFIC_WARMUP_ENABLED": "true",
    "TRAFFIC_WARMUP_PROBE_COUNT": "4",
    "TRAFFIC_KEEPALIVE_INTERVAL_SECONDS": "2",
    "AUTO_TUNE_ENABLED": "false",
    "UPLOAD_COMPRESSION_TYPE": "3",
    "DOWNLOAD_COMPRESSION_TYPE": "3",
    "COMPRESSION_MIN_SIZE": "120",
    "MIN_UPLOAD_MTU": "120",
    "MIN_DOWNLOAD_MTU": "320",
    "MAX_UPLOAD_MTU": "200",
    "MAX_DOWNLOAD_MTU": "4000",
    "MTU_TEST_RETRIES_RESOLVERS": "3",
    "MTU_TEST_TIMEOUT_RESOLVERS": "1.5",
    "MTU_TEST_PARALLELISM_RESOLVERS": "32",
    "MTU_TEST_RETRIES_LOGS": "3",
    "MTU_TEST_TIMEOUT_LOGS": "1.5",
    "MTU_TEST_PARALLELISM_LOGS": "32",
    "RECHECK_INACTIVE_INTERVAL_SECONDS": "30.0",
    "RECHECK_SERVER_INTERVAL_SECONDS": "60.0",
    "RECHECK_BATCH_SIZE": "32",
    "RX_TX_WORKERS": "4",
    "TUNNEL_PROCESS_WORKERS": "4",
    "TUNNEL_PACKET_TIMEOUT_SECONDS": "4.0",
    "DISPATCHER_IDLE_POLL_INTERVAL_SECONDS": "0.03",
    "TX_CHANNEL_SIZE": "1024",
    "RX_CHANNEL_SIZE": "1024",
    "RESOLVER_UDP_CONNECTION_POOL_SIZE": "128",
    "STREAM_QUEUE_INITIAL_CAPACITY": "256",
    "ORPHAN_QUEUE_INITIAL_CAPACITY": "128",
    "DNS_RESPONSE_FRAGMENT_STORE_CAPACITY": "512",
    "MAX_ACTIVE_STREAMS": "2048",
    "LOCAL_HANDSHAKE_TIMEOUT_SECONDS": "5.0",
    "SOCKS_UDP_ASSOCIATE_READ_TIMEOUT_SECONDS": "30.0",
    "CLIENT_TERMINAL_STREAM_RETENTION_SECONDS": "45.0",
    "CLIENT_CANCELLED_SETUP_RETENTION_SECONDS": "120.0",
    "SESSION_INIT_RETRY_BASE_SECONDS": "1.0",
    "SESSION_INIT_RETRY_STEP_SECONDS": "1.0",
    "SESSION_INIT_RETRY_LINEAR_AFTER": "5",
    "SESSION_INIT_RETRY_MAX_SECONDS": "60.0",
    "SESSION_INIT_BUSY_RETRY_INTERVAL_SECONDS": "60.0",
    "PING_WATCHDOG_TIMEOUT_SECONDS": "60.0",
    "STATS_REPORT_INTERVAL_SECONDS": "1.0",
    "MAX_PACKETS_PER_BATCH": "8",
    "ARQ_WINDOW_SIZE": "1000",
    "ARQ_INITIAL_RTO_SECONDS": "0.5",
    "ARQ_MAX_RTO_SECONDS": "3.0",
    "ARQ_CONTROL_INITIAL_RTO_SECONDS": "0.5",
    "ARQ_CONTROL_MAX_RTO_SECONDS": "2.0",
    "ARQ_MAX_CONTROL_RETRIES": "126",
    "ARQ_INACTIVITY_TIMEOUT_SECONDS": "1800.0",
    "ARQ_DATA_PACKET_TTL_SECONDS": "2400.0",
    "ARQ_CONTROL_PACKET_TTL_SECONDS": "1200.0",
    "ARQ_MAX_DATA_RETRIES": "126",
    "ARQ_DATA_NACK_MAX_GAP": "32",
    "ARQ_DATA_NACK_INITIAL_DELAY_SECONDS": "0.1",
    "ARQ_DATA_NACK_REPEAT_SECONDS": "0.8",
    "ARQ_TERMINAL_DRAIN_TIMEOUT_SECONDS": "120.0",
    "ARQ_TERMINAL_ACK_WAIT_TIMEOUT_SECONDS": "90.0",
    "LOCAL_DNS_CACHE_MAX_RECORDS": "10000",
    "LOCAL_DNS_CACHE_TTL_SECONDS": "14400.0",
    "LOCAL_DNS_PENDING_TIMEOUT_SECONDS": "300.0",
    "LOCAL_DNS_CACHE_PERSIST_TO_FILE": "true",
    "LOCAL_DNS_CACHE_FLUSH_INTERVAL_SECONDS": "60.0",
    "DNS_RESPONSE_FRAGMENT_TIMEOUT_SECONDS": "60.0",
    "LOG_LEVEL": "\"INFO\"",
    "LOG_TO_FILE": "true",
    "LOG_BASED_MTU_VERIFY": "true",
    "LOG_SCAN_MAX_DAYS": "14",
    "LOG_SCAN_MAX_RESOLVERS": "128",
    "LOG_DIR": "\"logs\""
}

THE_FOUR = {
    "RECHECK_SERVER_INTERVAL_SECONDS": "1.0",
    "STREAM_RESOLVER_FAILOVER_RESEND_THRESHOLD": "1",
    "STREAM_RESOLVER_FAILOVER_COOLDOWN": "0.5",
    # 3.4.84 (work 5): AUTO_DISABLE_TIMEOUT_WINDOW_SECONDS left this table. It was
    # 20.0 here — shorter than 3.4.35's 30.0, and the field log shows what a
    # short window does: 363 disables and 294 re-enables in 8 minutes, active
    # falling to 3. Work 5 returns it to 3.4.35's 30.0 by explicit instruction,
    # so it is pinned below instead of being counted as a WhiteDNS value.
}

# 3.4.84 (work 5): the two timeouts returned to 3.4.35's values.
AUTO_DISABLE_WINDOW_3484 = "30.0"


def pairs(text):
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        out.append((key.strip(), value.strip()))
    return out


CURRENT = dict(pairs(BASE))


class Version(unittest.TestCase):
    def test_the_build_is_3_4_74(self):
        self.assertIn("versionCode = 599", GRADLE)
        self.assertIn('versionName = "3.4.91"', GRADLE)


class Item2TheFourValues(unittest.TestCase):
    def test_the_four_hold_white_dns_values(self):
        for key, want in THE_FOUR.items():
            self.assertEqual(want, CURRENT.get(key), key)

    def test_the_disable_window_is_3_4_35s(self):
        # 3.4.84 (work 5): see THE_FOUR's note — this one is not a WhiteDNS value
        # any more; it is the 3.4.35 value the user asked for by name.
        self.assertEqual(AUTO_DISABLE_WINDOW_3484, CURRENT.get("AUTO_DISABLE_TIMEOUT_WINDOW_SECONDS"))

    def test_only_the_four_changed_since_3_4_73(self):
        changed = {k: (BASE_3473.get(k), CURRENT.get(k)) for k in BASE_3473 if BASE_3473[k] != CURRENT.get(k)}
        # 3.4.75 dropped the five ARQ keys: their only consumer was the old
        # tunnel engine, and tun2proxy's own retransmission replaced it.
        dropped = {"ARQ_INITIAL_RTO_SECONDS", "ARQ_MAX_CONTROL_RETRIES",
                   "ARQ_MAX_DATA_RETRIES", "ARQ_DATA_NACK_MAX_GAP",
                   "ARQ_DATA_NACK_INITIAL_DELAY_SECONDS"}
        # 3.4.80 dropped COMPRESSION_MIN_SIZE: WhiteDNS's live TOML never writes
        # it, so the engine's own default (100) applies instead of 120 — the value
        # that switched upload compression off at exactly a 120-byte upload MTU.
        dropped_3480 = {"COMPRESSION_MIN_SIZE"}
        # 3.4.81 raised the resolver MTU scan's parallelism from 32 to 50: the
        # editor field has always defaulted to 50 and WhiteDNS shows 50, so a 32
        # in the base made an unsaved config scan slower than the promise.
        raised_3481 = {"MTU_TEST_PARALLELISM_RESOLVERS"}
        # 3.4.84 (work 2) dropped MTU_TEST_PARALLELISM_LOGS: the fixed 32 it
        # carried outranked the user's "Parallel MTU tests" field on every
        # boot-from-logs scan. Both keys are now written from that one value at
        # render time, so neither may live in the base.
        dropped_3484 = {"MTU_TEST_PARALLELISM_LOGS"}
        # 3.4.84 (work 5) returned the handshake timeout to 3.4.35's 30 s: the
        # 5 s value rejected slow resolvers. AUTO_DISABLE_TIMEOUT_WINDOW_SECONDS
        # went back to 30.0 as well, which is what 3.4.73 already shipped — so it
        # is identical to the baseline and is not in `changed`.
        changed_3484 = {"LOCAL_HANDSHAKE_TIMEOUT_SECONDS"}
        self.assertEqual(
            set(THE_FOUR) | dropped | dropped_3480 | raised_3481 | dropped_3484 | changed_3484,
            set(changed),
            f"unexpected base changes: {changed}",
        )
        self.assertEqual(set(), dropped & set(CURRENT), "the ARQ keys came back")
        self.assertEqual(set(), dropped_3480 & set(CURRENT), "COMPRESSION_MIN_SIZE came back")
        self.assertEqual(set(), dropped_3484 & set(CURRENT), "MTU_TEST_PARALLELISM_LOGS came back")
        added = set(CURRENT) - set(BASE_3473)
        self.assertEqual(set(), added, f"keys added since 3.4.73: {added}")

    def test_the_scan_profile_is_untouched(self):
        profiles = (APP / "MasterDnsProfiles.kt").read_text(encoding="utf-8")
        for value in ('"2.5"', '"40"', '"300"'):
            self.assertIn(value, profiles)


class Item1TheKeepalive(unittest.TestCase):
    def test_it_starts_on_both_paths(self):
        # 3.4.75 kept it on the proxy path only, whose listener a client talks to
        # directly. 3.4.80's correction put it back on the VPN path too, where
        # WhiteDNS runs it behind trafficWarmupEnabled: two calls, one each.
        starts = [m.start() for m in re.finditer(r"DnsKeepalive\.start\(", SERVICE)]
        self.assertEqual(2, len(starts), "VPN and proxy")
        vpn = starts[0]
        self.assertIn('sendStatus(STATUS_CONNECTED, Strings.tf("MasterDNS connected via %s"',
                      SERVICE[max(0, vpn - 900):vpn])
        proxy = starts[1]
        self.assertIn("startWatchdog()", SERVICE[max(0, proxy - 900):proxy])
        self.assertIn("DnsKeepalive.start(port)", SERVICE)
        # Order inside the file: the VPN tunnel function first, then the proxy
        # one, and each call sits inside its own function.
        proxy_at = SERVICE.index("private fun startMasterDnsProxy(")
        vpn_at = SERVICE.index("private fun startMasterDnsTunnel(")
        self.assertLess(vpn_at, proxy_at)
        self.assertLess(starts[0], proxy_at)
        self.assertGreater(starts[1], proxy_at)

    def test_it_is_stopped_on_every_teardown_path(self):
        stops = len(re.findall(r"DnsKeepalive\.stop\(\)", SERVICE))
        self.assertEqual(3, stops, "start failure, session stop, stopTunnel")
        start = SERVICE.index("private fun stopTunnel(")
        tunnel = SERVICE[start:]
        tunnel = tunnel[: tunnel.index("\n    private fun ")]
        self.assertIn("DnsKeepalive.stop()", tunnel)

    def test_a_failed_probe_can_never_touch_the_session(self):
        for forbidden in ("failFakeConnection", "ACTION_DISCONNECT", "showFailure",
                          "MasterDnsEngine.stop", "SlipNetEngine.stop", "TunEngineManager.stop",
                          "showConnected", "showDisconnected", "stopTunnel"):
            self.assertNotIn(forbidden, KEEPALIVE, f"the keepalive must not call {forbidden}")
            self.assertNotIn(forbidden, PROBE, f"the probe must not call {forbidden}")

    def test_it_probes_on_white_dns_s_cadence(self):
        self.assertIn("const val WARMUP_PROBES = 4", KEEPALIVE)
        self.assertIn("const val WARMUP_GAP_MS = 300L", KEEPALIVE)
        self.assertIn("const val INTERVAL_MS = 2_000L", KEEPALIVE)
        self.assertIn("DNS warmup completed: $ok/$WARMUP_PROBES probes ok", KEEPALIVE)
        self.assertIn("const val FAILURE_LOG_EVERY_MS = 60_000L", KEEPALIVE)
        # Success is not logged; failure is gated on a state change or the timer.
        self.assertIn("if (good) {", KEEPALIVE)
        self.assertIn("if (lastOk || now - lastFailureLog >= FAILURE_LOG_EVERY_MS)", KEEPALIVE)

    def test_the_probe_is_the_pinned_socks5_and_head_exchange(self):
        self.assertIn("byteArrayOf(0x05, 0x01, 0x00)", PROBE)
        self.assertIn("0x01, 0x01, 0x01, 0x01", PROBE)
        self.assertIn("0x00, 0x50", PROBE)
        self.assertIn("HEAD / HTTP/1.1", PROBE)
        self.assertIn("Host: 1.1.1.1", PROBE)
        self.assertIn("User-Agent: MSN-GUARD/1", PROBE)
        self.assertIn('Regex("""HTTP/1\\.[01] [1-5][0-9]{2}( .*)?""")', PROBE)
        self.assertIn("catch (_: Throwable)", PROBE)
        self.assertIn("127.0.0.1", PROBE)

    def test_the_jvm_test_covers_the_bytes_and_a_real_socket(self):
        text = (ROOT / "app/src/test/java/com/msnguard/vpn/DnsKeepaliveProbeTest.kt").read_text(encoding="utf-8")
        self.assertIn("ServerSocket", text)
        self.assertIn("DnsKeepaliveProbe.probe(server.localPort", text)
        self.assertIn("HTTP/1.1 200 OK", text)


if __name__ == "__main__":
    unittest.main()
