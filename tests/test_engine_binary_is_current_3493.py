"""3.4.93: the committed engine must be the engine the source describes.

3.4.92 fixed the cohort bug in Go and CI proved it — the Go test failed with the
field log's 320 and passed at 3288. The APK still behaved like 3.4.90, because
the APK build packs `app/src/main/jniLibs/**/libstormdns.so` and nobody committed
the rebuilt binary: both blobs were still the ones from 0dc7916f (3.4.90), so the
phone ran an engine that sized the download MTU against the user's wait target.

This file locks that shut. The two blob hashes below are the STALE 3.4.90 blobs;
the .so must never be those again, and its bytes must be the artifact the
MasterDNS binary workflow produced for this source tree.

    run 48506371421 (head 603c2605), artifact `masterdns-binaries`,
    out/arm64-v8a/libstormdns.so     sha256 7648f0de…0d211f8
    out/armeabi-v7a/libstormdns.so   sha256 69bf4813…5f2dacd

Both were copied byte-for-byte into app/src/main/jniLibs/, so the pins are the
artifact's own digests, not a fresh measurement of whatever is committed.
"""

import hashlib
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
JNI = ROOT / "app/src/main/jniLibs"

STALE_BLOBS = {
    "arm64-v8a": "03785a4a45a103dcaa423733af71f08987701931",
    "armeabi-v7a": "3db5f29e61731b0ac6ca307b2dcdaf2df20fb9f3",
}

# The artifacts of the MasterDNS binary workflow at 603c2605.
ARTIFACT_SHA256 = {
    "arm64-v8a": "7648f0dedd8ab246fe735c8f2c836f99dcdcc60f2ea97d68e68b7af3e0d211f8",
    "armeabi-v7a": "69bf4813ee40327ad2b5e4d7aa706ae96367b603fc6051a1d661c961a5f2dacd",
}


def blob_hash(abi: str) -> str:
    """git's object id for a file: sha1 over 'blob <len>\\0' + contents."""
    data = (JNI / abi / "libstormdns.so").read_bytes()
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def sha256(abi: str) -> str:
    return hashlib.sha256((JNI / abi / "libstormdns.so").read_bytes()).hexdigest()


class TheEngineIsRebuiltFromTheCurrentSource(unittest.TestCase):
    def test_neither_abi_is_the_stale_blob(self):
        for abi, stale in STALE_BLOBS.items():
            with self.subTest(abi=abi):
                self.assertNotEqual(
                    blob_hash(abi), stale,
                    f"{abi}/libstormdns.so is still the 3.4.90 blob — the APK would "
                    f"keep the cohort bug while CI stays green",
                )

    def test_each_abi_is_exactly_the_workflow_artifact(self):
        for abi, digest in ARTIFACT_SHA256.items():
            with self.subTest(abi=abi):
                self.assertEqual(
                    sha256(abi), digest,
                    f"{abi}/libstormdns.so is not the binary the engine workflow built "
                    f"from this source tree",
                )

    def test_the_binaries_are_real_arm_elfs(self):
        for abi in STALE_BLOBS:
            with self.subTest(abi=abi):
                path = JNI / abi / "libstormdns.so"
                self.assertEqual(path.read_bytes()[:4], b"\x7fELF")
                self.assertGreater(path.stat().st_size, 1_000_000)


class TheEngineNoLongerCarriesTheBug(unittest.TestCase):
    def test_the_removed_function_is_really_gone(self):
        # 3.4.92 deleted poolMTUTarget; a binary that still names it is an engine
        # from before the fix, whatever its git history says.
        for abi in STALE_BLOBS:
            with self.subTest(abi=abi):
                blob = (JNI / abi / "libstormdns.so").read_bytes()
                self.assertNotIn(b"poolMTUTarget", blob)
                self.assertIn(b"poolMTUCohortCount", blob)
                # Go keeps function names in pclntab even when stripped, so the
                # absence above is meaningful only if names are visible at all.
                self.assertIn(b"finalizeValidResolvers", blob)


class VersionAndShape(unittest.TestCase):
    def test_version_moved_one_step(self):
        gradle = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn("versionCode = 601", gradle)
        self.assertIn('versionName = "3.4.93"', gradle)


if __name__ == "__main__":
    unittest.main()
