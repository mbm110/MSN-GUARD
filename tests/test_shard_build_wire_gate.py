"""The APK's own run must exercise the changed native packet path."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ShardBuildWireGate(unittest.TestCase):
    def test_apk_workflow_executes_real_native_packet_fixture(self):
        workflow = (ROOT / '.github/workflows/build.yml').read_text()
        command = "python3 -m unittest discover -s tests -p 'test_shard_native_wire_ci.py' -v"
        self.assertIn(command, workflow)
        self.assertLess(workflow.index(command), workflow.index('- name: Build Release APKs'))


if __name__ == '__main__':
    unittest.main()
