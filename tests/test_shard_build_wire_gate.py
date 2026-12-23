"""The APK's own run must exercise the changed native packet path."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ShardBuildWireGate(unittest.TestCase):
    def test_apk_workflow_executes_real_native_packet_fixture(self):
        workflow = (ROOT / '.github/workflows/build.yml').read_text()
        # 3.5.50 item 19: the whole python suite (this fixture included, it lives
        # in tests/) runs through one runner before any APK is built, instead of
        # the workflow narrowing itself to this one file.
        command = "python3 tests/run_all.py"
        self.assertIn(command, workflow)
        self.assertLess(workflow.index(command), workflow.index('- name: Build Release APKs'))
        self.assertTrue((ROOT / 'tests/test_shard_native_wire_ci.py').is_file())


if __name__ == '__main__':
    unittest.main()
