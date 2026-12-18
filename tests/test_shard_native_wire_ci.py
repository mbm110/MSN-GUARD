"""Compile/run the real native packet fixture only on GitHub Actions.

Local unittest discovery is source-only: never invokes a compiler on the VPS.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.environ.get('GITHUB_ACTIONS') == 'true', 'native compilation is CI-only')
class ShardNativeWireCI(unittest.TestCase):
    def test_real_lwip_udp443_emits_icmp_both_families(self):
        src = ROOT / 'app/src/main/cpp/hev/third-part/lwip/src'
        with tempfile.TemporaryDirectory(prefix='shard-wire-', dir=os.environ['RUNNER_TEMP']) as temp:
            binary = Path(temp) / 'shard-wire'
            sources = sorted((src / 'core').glob('*.c'))
            sources += sorted((src / 'core/ipv4').glob('*.c'))
            sources += sorted((src / 'core/ipv6').glob('*.c'))
            command = ['cc', '-std=gnu11', '-O1', '-g', '-fsanitize=address,undefined',
                       '-fno-omit-frame-pointer', '-I' + str(src / 'include'),
                       '-I' + str(src / 'ports/include'),
                       str(ROOT / 'tests/native/shard_quic_lwip.c'),
                       *map(str, sources), '-o', str(binary)]
            subprocess.run(command, check=True, cwd=ROOT, timeout=120)
            subprocess.run([str(binary)], check=True, cwd=ROOT, timeout=30,
                           env={**os.environ, 'ASAN_OPTIONS': 'detect_leaks=0'})


if __name__ == '__main__':
    unittest.main()
