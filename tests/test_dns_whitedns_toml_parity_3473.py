"""3.4.73: the StormDNS session TOML is WhiteDNS's, key for key.

The field report behind this release: a StormDNS connect showed "connected"
and Telegram never moved for five minutes, while the same resolvers on
WhiteDNS 1.6.17 worked as soon as its own verification said so. The log shows
124 SOCKS5 connects to 42 destinations in two minutes, one destination 15
times — streams that start and never finish — with no error and no death. Two
tuning values explain that alone: a 512-stream ceiling with a 30-second
handshake timeout lets wedged streams pile up until the ceiling refuses every
new one, and the missing warm-up leaves the tunnel without a heartbeat.

This file assembles the TOML the app really writes — the identity block out of
`buildConfigToml` (read from the Kotlin source, in order) followed by the
shipped `masterdns_tuning_base.toml` — and checks every key of the agreed
table, plus that no key is defined twice (the engine's TOML parser rejects
that outright).

Engine-side facts, checked against the vendored fork's source rather than
assumed: `internal/config/client.go` has fields for every key here except
HTTP_PROXY_ENABLED / HTTP_PROXY_PORT / TRAFFIC_WARMUP_ENABLED /
TRAFFIC_WARMUP_PROBE_COUNT / TRAFFIC_KEEPALIVE_INTERVAL_SECONDS /
AUTO_TUNE_ENABLED, which this fork build does not implement, and the loader is
BurntSushi `toml.DecodeFile`, which ignores unknown keys. They are therefore
written for parity and are inert on this binary — reported as such, not hidden.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENGINE = (ROOT / "app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt").read_text(encoding="utf-8")
BASE = (ROOT / "app/src/main/assets/masterdns_tuning_base.toml").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")


def identity_block():
    """The `appendLine("KEY = value")` literals buildConfigToml writes first."""
    start = ENGINE.index("internal fun buildConfigToml(")
    body = ENGINE[start:]
    body = body[: body.index("append(mergeTuningBase(")]
    out = []
    for m in re.finditer(r'appendLine\("((?:[^"\\]|\\.)*)"\)', body):
        line = m.group(1).replace('\\"', '"').replace("\\\\", "\\")
        # The Kotlin templates a session fills: the listen pair (3.4.75 made
        # both parameters, so the proxy path can bind the user's own address)
        # and the startup mode the app passes ("resolvers" unless a fresh cache
        # says "logs"; both are valid and neither is part of this table).
        line = (line.replace("${tomlString(listenHost)}", '"127.0.0.1"')
                    .replace("$listenPort", "10886")
                    .replace("$startupMode", "resolvers"))
        out.append(line)
    return out


def parse_toml(text):
    """KEY -> value (last definition wins only for counting); plus the raw lines."""
    pairs = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        pairs.append((key.strip(), value.strip()))
    return pairs


def session_toml():
    """Identity block + tuning base, as the engine receives it for a plain session."""
    lines = identity_block() + [
        "# --- masterdns_tuning_base.toml (shipped asset) ---",
    ] + BASE.splitlines()
    return "\n".join(lines)


def value_of(text, key):
    hits = [v for k, v in parse_toml(text) if k == key]
    return hits[-1] if hits else None


def norm(value):
    """60 and 60.0 are the same value; true/"true" and "logs"/logs are not."""
    if value is None:
        return None
    v = value.strip()
    if v in ("true", "false"):
        return v
    if v.startswith('"') and v.endswith('"'):
        return v[1:-1]
    try:
        f = float(v)
        return repr(int(f)) if f == int(f) else repr(f)
    except ValueError:
        return v


EXPECTED = {
    # identity
    "LISTEN_IP": "127.0.0.1",
    "LISTEN_PORT": "10886",
    "PROTOCOL_TYPE": "SOCKS5",
    "SOCKS5_AUTH": "false",
    "SOCKS5_USER": "master_dns_vpn",
    "SOCKS5_PASS": "master_dns_vpn",
    "LOCAL_DNS_ENABLED": "false",
    "LOCAL_DNS_IP": "127.0.0.1",
    "LOCAL_DNS_PORT": "53",
    # tuning base — network
    "RESOLVER_BALANCING_STRATEGY": "3",
    "UPLOAD_PACKET_DUPLICATION_COUNT": "4",
    "DOWNLOAD_PACKET_DUPLICATION_COUNT": "8",
    "UPLOAD_COMPRESSION_TYPE": "3",
    "DOWNLOAD_COMPRESSION_TYPE": "3",
    "BASE_ENCODE_DATA": "false",
    "MIN_UPLOAD_MTU": "120",
    "MIN_DOWNLOAD_MTU": "320",
    "MAX_UPLOAD_MTU": "200",
    "MAX_DOWNLOAD_MTU": "4000",
    "MTU_TEST_RETRIES_RESOLVERS": "3",
    "MTU_TEST_TIMEOUT_RESOLVERS": "1.5",
    # 3.4.81: 50, the number the editor field and WhiteDNS's page both show;
    # 3.4.73 shipped 32 and the base disagreed with its own editor.
    "MTU_TEST_PARALLELISM_RESOLVERS": "50",
    "MTU_TEST_RETRIES_LOGS": "3",
    "MTU_TEST_TIMEOUT_LOGS": "1.5",
    "MTU_TEST_PARALLELISM_LOGS": "32",
    # tuning base — runtime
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
    # the WhiteDNS groups
    "HTTP_PROXY_ENABLED": "true",
    "HTTP_PROXY_PORT": "10887",
    "TRAFFIC_WARMUP_ENABLED": "true",
    "TRAFFIC_WARMUP_PROBE_COUNT": "4",
    "TRAFFIC_KEEPALIVE_INTERVAL_SECONDS": "2",
    "AUTO_TUNE_ENABLED": "false",
    # logging
    "LOG_LEVEL": "INFO",
    "LOG_SCAN_MAX_DAYS": "14",
    "LOG_SCAN_MAX_RESOLVERS": "128",
    "LOG_BASED_MTU_VERIFY": "true",
    "STATS_REPORT_INTERVAL_SECONDS": "1.0",
    "LOG_DIR": "logs",
}


class TheTable(unittest.TestCase):
    def test_every_key_holds_the_agreed_value(self):
        text = session_toml()
        missing = []
        wrong = []
        for key, want in EXPECTED.items():
            got = value_of(text, key)
            if got is None:
                missing.append(key)
            elif norm(got) != norm(want):
                wrong.append((key, want, got))
        self.assertEqual([], missing, f"missing keys: {missing}")
        self.assertEqual([], wrong, f"wrong values: {wrong}")

    def test_no_key_is_defined_twice(self):
        # Identity block and the tuning base are two sources; the engine's
        # parser rejects a file that defines any key twice.
        pairs = parse_toml(session_toml())
        seen = {}
        for key, _ in pairs:
            seen[key] = seen.get(key, 0) + 1
        dupes = {k: v for k, v in seen.items() if v > 1}
        self.assertEqual({}, dupes, f"duplicate keys: {dupes}")

    def test_the_identity_block_lives_only_in_the_identity_block(self):
        identity = identity_block()
        identity_keys = {line.split("=")[0].strip() for line in identity if "=" in line}
        base_keys = {k for k, _ in parse_toml(BASE)}
        self.assertEqual(set(), identity_keys & base_keys, "identity key also written by the base")
        for key in ("SOCKS5_USER", "SOCKS5_PASS", "LOCAL_DNS_IP", "LOCAL_DNS_PORT",
                    "LISTEN_PORT", "STARTUP_MODE", "LOCAL_DNS_ENABLED", "SOCKS5_AUTH"):
            self.assertIn(key, identity_keys, key)

    def test_the_new_identity_keys_cannot_be_redefined_by_advance(self):
        fn = ENGINE[ENGINE.index("private val RESERVED_KEYS"):]
        fn = fn[: fn.index(")")]
        for key in ("SOCKS5_USER", "SOCKS5_PASS", "LOCAL_DNS_IP", "LOCAL_DNS_PORT"):
            self.assertIn(f'"{key}"', fn, f"{key} must be reserved")

    def test_the_port_and_the_engine_path_did_not_move(self):
        # 3.4.75: WhiteDNS's 10886, and the builder takes it as a parameter.
        self.assertEqual("10886", norm(value_of(session_toml(), "LISTEN_PORT")))
        self.assertIn('LISTEN_PORT = $listenPort', ENGINE)
        self.assertIn("const val PORT = 10886", ENGINE)

    def test_the_scan_keeps_its_own_numbers(self):
        # NORMAL_OVERRIDES belongs to the editor's scan, not the session.
        profiles = (ROOT / "app/src/main/java/com/msnguard/vpn/MasterDnsProfiles.kt").read_text(encoding="utf-8")
        self.assertIn("NORMAL_OVERRIDES", profiles)
        self.assertIn('"2.5"', profiles)
        self.assertIn('"40"', profiles)
        self.assertIn('"300"', profiles)

    def test_the_version_is_3_4_73(self):
        self.assertIn("versionCode = 591", GRADLE)
        self.assertIn('versionName = "3.4.83"', GRADLE)


class TheEngineSide(unittest.TestCase):
    """The three keys this fork does not implement are documented, not hidden."""

    def test_the_three_white_dns_groups_are_written_for_parity(self):
        base_keys = {k for k, _ in parse_toml(BASE)}
        for key in ("HTTP_PROXY_ENABLED", "HTTP_PROXY_PORT", "TRAFFIC_WARMUP_ENABLED",
                    "TRAFFIC_WARMUP_PROBE_COUNT", "TRAFFIC_KEEPALIVE_INTERVAL_SECONDS",
                    "AUTO_TUNE_ENABLED"):
            self.assertIn(key, base_keys, key)
        # And they are declared inert in the base itself, where a reader looks.
        self.assertIn("inert here", BASE)
        self.assertIn("no such features", BASE)


if __name__ == "__main__":
    unittest.main()
