"""3.5.8: the local SOCKS listener hands over what the client already wrote.

A client that writes its first application bytes together with the CONNECT
message used to be rejected outright: the handshake parsers called a routine
that treated any leftover buffered byte as a protocol violation
(`N bytes left after SOCKS message`). Those bytes are the application's first
write, not noise, so the connection now takes them and `Read` serves them
before the socket.

The listener is compiled from `tools/psiphon-cdn-fronting.patch`: that patch
vendors the module's SOCKS file under `psiphon/common/goptlib` and redirects
`socksProxy.go` to it, so the file this test reads *is* the file in the
binary. A build that dropped the hunk would fail here.

Run directly (`python3 tests/test_core_socks_buffer_358.py`) or under unittest.
"""

import pathlib
import re
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PATCH = ROOT / "tools/psiphon-cdn-fronting.patch"
SOCKS = "psiphon/common/goptlib/socks.go"
PROXY = "psiphon/socksProxy.go"


def chunks():
    text = PATCH.read_text(encoding="utf-8")
    out = {}
    for chunk in re.split(r"(?m)^diff --git ", text)[1:]:
        path = chunk.split(" ", 1)[0]
        if path.startswith("a/"):
            path = path[2:]
        out[path] = chunk
    return out


def added(chunk):
    return [l[1:] for l in chunk.split("\n") if l.startswith("+") and not l.startswith("+++")]


def function_body(text, signature):
    at = text.index(signature)
    pad = at - (text.rindex("\n", 0, at) + 1)
    out = []
    for line in text[at:].splitlines(keepends=True):
        out.append(line)
        if line.rstrip("\n") == " " * pad + "}":
            break
    return "".join(out)


class CoreSocksBuffer(unittest.TestCase):
    def setUp(self):
        self.files = chunks()
        self.chunk = self.files[SOCKS]
        # The patch adds this file whole, so its content is the added lines.
        self.source = "\n".join(added(self.chunk))

    def test_the_patched_file_is_the_one_that_compiles(self):
        self.assertIn("new file mode", self.chunk)
        self.assertIn("psiphon/common/goptlib", self.files[PROXY],
                      "the module must import the vendored listener, not the stock one")

    def test_connection_carries_its_own_buffer(self):
        body = function_body(self.source, "type SocksConn struct {")
        self.assertIn("pending []byte", body)
        self.assertIn("net.Conn", body)

    def test_read_serves_pending_before_the_socket(self):
        body = function_body(self.source, "func (conn *SocksConn) Read(b []byte) (int, error) {")
        self.assertIn("if len(conn.pending) > 0 {", body)
        self.assertIn("n := copy(b, conn.pending)", body)
        self.assertIn("conn.pending = conn.pending[n:]", body)
        self.assertIn("return n, nil", body)
        self.assertIn("return conn.Conn.Read(b)", body)
        # Pending first, socket second — in that order.
        self.assertLess(body.index("conn.pending[n:]"), body.index("conn.Conn.Read(b)"))

    def test_buffer_is_taken_before_the_deadline_is_cleared(self):
        body = function_body(self.source, "func (ln *SocksListener) AcceptSocks() (*SocksConn, error) {")
        at = body.index("conn.pending = socksTakeBuffered(rw.Reader)")
        self.assertLess(at, body.index("conn.SetDeadline(time.Time{})"),
                        "taken while the handshake deadline is still armed")

    def test_handshake_no_longer_rejects_buffered_bytes(self):
        for sig in ("func socks5NegotiateAuth(", "func socks5Authenticate("):
            body = function_body(self.source, sig)
            self.assertNotIn("socksFlushBuffers(", body,
                             sig + " must not run the rejecting flush")
            self.assertIn("socksFlushWriter(rw)", body,
                          sig + " must still flush its own response")
            self.assertIn("Failed to flush buffers", body,
                          "the message that proves a real write failure is unchanged")

    def test_socks4a_path_has_nothing_left_to_reject(self):
        # SOCKS4a writes no response while parsing, so the flush that used to
        # reject its buffered bytes is gone rather than replaced.
        body = function_body(self.source, "func readSocks4aConnect(")
        self.assertNotIn("Flush", body)
        self.assertNotIn("socksFlushBuffers", body)

    def test_command_reader_rejects_only_through_its_error_response(self):
        body = function_body(self.source, "func socks5ReadCommand(")
        # The one refusing flush lives in sendErrResp, where refusing is right.
        self.assertEqual(body.count("socksFlushBuffers("), 1)
        err_resp = body[body.index("sendErrResp := func(reason byte) {"):]
        err_resp = err_resp[: err_resp.index("\n\t}")]
        self.assertIn("socksFlushBuffers(rw)", err_resp)
        self.assertIn("socksFlushWriter(rw)", body)

    def test_rejecting_flush_is_left_to_the_error_response_only(self):
        body = function_body(self.source, "func socksFlushBuffers(rw *bufio.ReadWriter) error {")
        self.assertIn("socksFlushReadBuffer(rw.Reader)", body)
        calls = [m.start() for m in re.finditer(r"socksFlushBuffers\(", self.source)]
        definitions = 1
        self.assertEqual(len(calls), definitions + 2,
                         "the rejecting flush survives only in the two error responses")

    def test_write_only_flush_does_not_touch_the_read_side(self):
        body = function_body(self.source, "func socksFlushWriter(rw *bufio.ReadWriter) error {")
        self.assertIn("rw.Writer.Flush()", body)
        self.assertNotIn("ReadBuffer", body)
        self.assertNotIn("socksFlushBuffers", body)

    def test_drain_helper_reads_exactly_what_is_buffered(self):
        body = function_body(self.source, "func socksTakeBuffered(r *bufio.Reader) []byte {")
        self.assertIn("n := r.Buffered()", body)
        self.assertIn("pending := make([]byte, n)", body)
        self.assertIn("io.ReadFull(r, pending)", body)
        self.assertIn("return pending", body)

    def test_patch_is_well_formed_and_scoped(self):
        out = subprocess.run(["git", "apply", "--stat", str(PATCH)],
                             capture_output=True, text=True, cwd=str(ROOT))
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertNotIn(".rej", out.stdout)
        outside = [p for p in self.files if not p.startswith("psiphon/")]
        self.assertEqual(outside, [], "the core patch must not touch anything outside the core")


if __name__ == "__main__":
    unittest.main(verbosity=2)
