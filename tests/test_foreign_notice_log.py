import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "app/src/main/java/com/msnguard/vpn"


class NoticeLogTest(unittest.TestCase):
    def test_only_this_host_groups_notices(self):
        service = (SRC / "MsnGuardVpnService.kt").read_text()
        host = service.split("private class ForeignHelperHost(")[1].split("private fun regionsSuffix")[0]
        self.assertEqual(host.count("ConnectionLog.record("), 1)
        self.assertIn("private val notices = ForeignNoticeLog()", host)
        self.assertIn("notices.changed(kind, text)", host)
        self.assertEqual(host.count("notice("), 7)

    def test_interleaved_and_changed_events(self):
        with tempfile.TemporaryDirectory() as folder:
            harness = Path(folder) / "Replay.java"
            harness.write_text("""package com.msnguard.vpn;
public class Replay {
    public static void main(String[] args) {
        ForeignNoticeLog log = new ForeignNoticeLog();
        int printed = 0;
        for (int i = 0; i < 59150; ++i) {
            if (log.changed("state", "up")) printed++;
            if (log.changed("server", "US / A")) printed++;
        }
        assert printed == 2;
        assert log.changed("server", "US / B");
        assert log.changed("server", "GB / B");
        assert log.changed("server", "US / A");
        assert log.changed("failure", "timeout");
        assert !log.changed("failure", "timeout");
        assert log.changed("failure", "refused");
        assert new ForeignNoticeLog().changed("state", "up");
    }
}""")
            subprocess.run(["javac", "-d", folder, SRC / "ForeignNoticeLog.java", harness], check=True)
            subprocess.run(["java", "-ea", "-cp", folder, "com.msnguard.vpn.Replay"], check=True)


if __name__ == "__main__":
    unittest.main()
