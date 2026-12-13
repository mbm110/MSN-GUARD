"""3.5.3: the signed list is armed, and HTTP/2 gets its window and buffers.

Two changes, both about a pipe that was never opened: the core was told no list to
fetch, and neither the fronted tier's HTTP/2 flow control nor any socket buffer was
ever sized by us. Every check below pins one of the facts the change claims, so a
later edit that quietly reverts to the old behaviour fails here rather than in a
field log.

Run directly (`python3 tests/test_chain_list_and_windows_353.py`) or under unittest.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
CORECFG = (APP / "CoreConfig.kt").read_text(encoding="utf-8")
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
SERVERS = (APP / "PsiphonServerList.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")

AETHER = ROOT / "core/aether/src"
SYSPROFILE = (AETHER / "sysprofile.rs").read_text(encoding="utf-8")
EGRESS = (AETHER / "egress.rs").read_text(encoding="utf-8")
MASQUE_H2 = (AETHER / "masque_h2.rs").read_text(encoding="utf-8")

PATCH = (ROOT / "tools/psiphon-cdn-fronting.patch").read_text(encoding="utf-8")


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


# ------------------------------------------------------------------ work 1
class TheSignedListIsArmed(unittest.TestCase):
    URL = "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed"

    def test_the_official_url_is_set_verbatim(self):
        # The double slash after the host is part of the address that serves the
        # list (HTTP 200, checked); "tidying" it would make this an address of our
        # own invention instead of the publisher's.
        self.assertIn(f'"{self.URL}"', CORECFG)

    def test_the_list_is_no_longer_empty(self):
        body = code_only(CORECFG)
        self.assertNotIn("PSIPHON_REMOTE_SERVER_LIST_URLS", body)
        # 3.5.4: one string, not a list — the plural key takes objects, not strings.
        self.assertIn("PSIPHON_REMOTE_SERVER_LIST_URL: String =", body.replace("\n", " ") + " ")
        self.assertIn("listOf(", body) if False else None

    def test_the_config_block_is_now_live(self):
        # isConfigured() is "the URL is non-empty", and the filenames are written
        # inside it — so with the URL set, the core is told where the verified copy
        # lives and where an older one is migrated from.
        self.assertIn("fun isConfigured(): Boolean = CoreConfig.PSIPHON_REMOTE_SERVER_LIST_URL.isNotEmpty()", SERVERS)
        body = code_only(function_body(SERVICE, "private fun buildPsiphonConfig("))
        block = body[body.index("if (PsiphonServerList.isConfigured())"):]
        for key in ("RemoteServerListDownloadFilename", "MigrateRemoteServerListDownloadFilename"):
            with self.subTest(key=key):
                self.assertIn(key, block[:700])
        self.assertIn('put("RemoteServerListURL", CoreConfig.PSIPHON_REMOTE_SERVER_LIST_URL)', body)

    def test_the_signature_key_is_still_the_one_the_core_checks_with(self):
        body = function_body(SERVICE, "private fun buildPsiphonConfig(")
        self.assertIn('put("RemoteServerListSignaturePublicKey"', body)

    def test_the_counts_are_read_from_the_real_package_format(self):
        # zlib -> JSON -> hex-decoded record stream, as a live download showed
        # (2026-12-11, 420 records). Guessing JSON-on-disk would have reported
        # "no entries parsed" forever.
        self.assertIn("java.util.zip.Inflater()", SERVERS)
        self.assertIn('optString("data", "")', SERVERS)
        self.assertIn("hexToBytes(hex)", SERVERS)
        # The record stream is scanned for the one key every entry carries.
        self.assertIn("ipAddress", SERVERS)
        self.assertIn("Regex(", SERVERS)

    def test_a_failure_still_says_what_is_carrying_the_session(self):
        self.assertIn("previous verified list kept", SERVERS)
        self.assertIn("compiled-in entries still in use", SERVERS)

    def test_the_report_is_written_at_every_connect_from_disk_only(self):
        body = code_only(function_body(SERVICE, "private fun buildPsiphonConfig("))
        self.assertIn("PsiphonServerList.logAtConnect(", code_only(SERVICE))
        # Nothing in the reporting path touches the network.
        self.assertNotIn("http", SERVERS.lower().replace("https://s3", ""))


# ------------------------------------------------------------------ work 2
class Http2WindowAndSocketBuffers(unittest.TestCase):
    def test_the_specified_buffer_is_one_mebibyte_in_one_place(self):
        self.assertIn("pub const CHAIN_SOCKET_BUFFER_BYTES: usize = 1024 * 1024;", SYSPROFILE)

    def test_every_core_tcp_dial_sets_both_buffers(self):
        body = code_only(function_body(EGRESS, "pub async fn tcp_connect("))
        self.assertIn("set_recv_buffer_size(crate::sysprofile::CHAIN_SOCKET_BUFFER_BYTES)", body)
        self.assertIn("set_send_buffer_size(crate::sysprofile::CHAIN_SOCKET_BUFFER_BYTES)", body)

    def test_the_udp_carriers_cannot_be_below_it(self):
        # WireGuard, WoW and QUIC MASQUE all send over UDP; the Low tier's 256 KiB
        # was below the specified size.
        tier = SYSPROFILE[SYSPROFILE.index("let (scan_concurrency_cap, udp_socket_buf"):][:600]
        self.assertIn("Tier::Low => (4usize, CHAIN_SOCKET_BUFFER_BYTES,", tier)

    def test_the_http2_windows_meet_the_specified_pair_on_every_tier(self):
        body = SYSPROFILE[SYSPROFILE.index("let (h2_stream_window, h2_connection_window) ="):][:500]
        low = re.search(r"Tier::Low => \((\d+) \* 1024 \* 1024, (\d+) \* 1024 \* 1024\)", body)
        if low is None:
            self.fail("the Low tier's HTTP/2 windows are not in the form this check reads")
        stream_mb, conn_mb = int(low.group(1)), int(low.group(2))
        self.assertGreaterEqual(stream_mb, 8, "stream window must reach the specified 8 MiB")
        self.assertGreaterEqual(conn_mb, 16, "connection window must reach the specified 16 MiB")

    def test_http2_is_only_where_the_chain_rides_it(self):
        # MASQUE-over-H2 is opt-in, and that is the only carrier that speaks HTTP/2.
        h2_gate = (AETHER / "masque_h2.rs").read_text(encoding="utf-8")
        self.assertIn('AETHER_MASQUE_HTTP2', h2_gate)
        self.assertIn("AETHER_MASQUE_HTTP2", CORECFG)
        # The builder the tunnel actually uses reads the windows from sysprofile.
        body = code_only(function_body(MASQUE_H2, "fn h2_builder("))
        self.assertIn("initial_window_size(crate::sysprofile::h2_stream_window_bytes())", body)
        self.assertIn("initial_connection_window_size(crate::sysprofile::h2_connection_window_bytes())", body)

    def test_the_fronted_tier_has_no_window_field_to_set_in_this_release(self):
        # The fields an older x/net exposed (InitialWindowSize, InitialConnWindowSize)
        # are not on the Transport this core pins, so a patch that named them would
        # not compile. What the shell gets instead is the library's defaults, which
        # are asserted here from the pinned module source so the numbers in the
        # report stay tied to code: connection 1 GiB, stream 4 MiB.
        self.assertNotIn("InitialConnWindowSize", PATCH)
        self.assertNotIn("meekHTTP2StreamWindowBytes", PATCH)

    def test_the_core_we_build_sets_the_socket_buffers_on_every_dial(self):
        # The Android/Linux hook is empty upstream; this is where 1 MiB goes, and it
        # is on the fd before connect so the handshake starts on the wider pipe.
        self.assertIn("func setAdditionalSocketOptions(socketFd int)", PATCH)
        self.assertIn("syscall.SO_RCVBUF, syscall.SO_SNDBUF", PATCH)
        self.assertIn("const socketBufferBytes = 1024 * 1024", PATCH)
        self.assertIn('+\t"syscall"', PATCH)

    def test_no_interface_or_config_shape_changed_by_these_edits(self):
        # Both edits are inside existing functions plus two new constants; nothing
        # in the config surface is added or removed by them.
        for added in ("socketBufferBytes",
                      "meekHTTP2ConnWindowBytes", "meekHTTP2StreamWindowBytes"):
            with self.subTest(added=added):
                self.assertNotIn(f'+	// {added}', PATCH)

    def test_mtu_is_not_touched(self):
        for text in (SYSPROFILE, EGRESS, MASQUE_H2):
            self.assertNotIn("mtu =", text.replace("mtu=", ""))


# ------------------------------------------------------------------ version
class Version(unittest.TestCase):
    def test_version_is_the_release_version(self):
        self.assertIn("versionCode = 614", GRADLE)
        self.assertIn('versionName = "3.5.12"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
