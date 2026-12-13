"""3.5: four APKs, and the universal one is ARM only.

The v3.4.5 universal was built from a split config that included x86_64, and
`isUniversalApk` packs every ABI in `include()` — so the "universal" carried the
emulator libraries and weighed 225 MB. The emulator still needs its own APK; it
does not need a place inside the file every phone downloads.

These checks pin the arrangement in the workflow, because the thing that failed
here failed quietly: a universal with an extra ABI installs fine and works fine,
it is only wrong in size and content. The published artifact is checked for real
after the build (`unzip -l` on the downloaded APK, recorded in the release run);
this file keeps the recipe from drifting back.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")


def step(name: str) -> str:
    start = WORKFLOW.index(f"- name: {name}")
    nxt = WORKFLOW.find("\n      - name: ", start + 1)
    return WORKFLOW[start:nxt if nxt != -1 else len(WORKFLOW)]


BUILD = step("Build Release APKs")


class TheUniversalIsBuiltFromTheArmPair(unittest.TestCase):
    def test_the_universal_build_lists_the_two_arm_abis(self):
        self.assertIn("-PtargetAbi=arm64-v8a,armeabi-v7a", BUILD)

    def test_the_universal_build_comes_first_and_is_stashed(self):
        # The ARM APKs leave the outputs directory before the next invocation,
        # otherwise the x86_64 run overwrites app-universal-release.apk and the
        # published universal becomes the emulator one.
        self.assertLess(
            BUILD.index("-PtargetAbi=arm64-v8a,armeabi-v7a"),
            BUILD.index("mv app/build/outputs/apk/release/*.apk dist/"),
        )
        self.assertLess(
            BUILD.index("mv app/build/outputs/apk/release/*.apk dist/"),
            BUILD.index("-PtargetAbi=x86_64"),
        )

    def test_the_emulator_build_is_its_own_and_only_its_split_is_kept(self):
        tail = BUILD[BUILD.index("-PtargetAbi=x86_64"):]
        self.assertIn("mv app/build/outputs/apk/release/app-x86_64-release.apk dist/", tail)
        # Its one-ABI universal is discarded, never published.
        self.assertIn("rm -f app/build/outputs/apk/release/app-universal-release.apk", tail)

    def test_nothing_reaches_into_the_universal_after_signing(self):
        # No zip surgery on a signed APK: the universal is what Gradle wrote.
        self.assertNotIn("zip -d", BUILD)
        self.assertNotIn("apksigner sign", BUILD)

    def test_the_split_recipe_is_the_gradle_projects_own_knob(self):
        self.assertIn('project.findProperty("targetAbi")', GRADLE)
        self.assertIn("isUniversalApk = true", GRADLE)

    def test_packaging_is_limited_by_abi_filters(self):
        # The first 3.5 attempt changed only splits.include and the universal
        # still carried lib/x86_64 and lib/x86: `isUniversalApk` packs every ABI
        # the merge produced. abiFilters is what actually limits it.
        self.assertIn("abiFilters += targetAbis", GRADLE)
        self.assertLess(GRADLE.index("abiFilters += targetAbis"), GRADLE.index("splits {"))

    def test_the_filter_follows_the_same_property(self):
        at = GRADLE.index("val targetAbis")
        block = GRADLE[at:GRADLE.index("val releaseKeystore", at)]
        self.assertIn('listOf("arm64-v8a", "armeabi-v7a", "x86_64")', block)


class EveryArtifactComesFromTheSameBuild(unittest.TestCase):
    def test_all_steps_work_on_the_dist_directory(self):
        for name in ("Verify APK signatures", "Rename versioned APKs", "Upload APKs"):
            with self.subTest(step=name):
                self.assertIn("dist/", step(name))

    def test_the_unit_tests_run_once_not_twice(self):
        self.assertEqual(BUILD.count("testReleaseUnitTest"), 1)

    def test_the_arm64_shortcut_artifact_points_at_the_renamed_file(self):
        arm = step("Upload ARM64 APK only")
        self.assertIn("dist/MSN-GUARD-v${{ env.APP_VERSION }}-arm64-v8a.apk", arm)


class TheSignatureIsTheSameAsEveryReleaseBefore(unittest.TestCase):
    def test_the_existing_keystore_property_is_untouched(self):
        self.assertIn('project.findProperty("aetheryKeystore")', GRADLE)
        self.assertIn("-PaetheryKeystore=release.keystore", BUILD)

    def test_all_three_schemes_stay_on(self):
        for flag in ("enableV1Signing = true", "enableV2Signing = true", "enableV3Signing = true"):
            with self.subTest(flag=flag):
                self.assertIn(flag, GRADLE)

    def test_the_workflow_still_proves_all_three(self):
        verify = step("Verify APK signatures")
        self.assertIn("Verified using v1 scheme", verify)
        self.assertIn("for scheme in 2 3; do", verify)


class VersionAndShape(unittest.TestCase):
    def test_version_is_the_release_version(self):
        self.assertIn("versionCode = 616", GRADLE)
        self.assertIn('versionName = "3.5.14"', GRADLE)

    def test_the_asset_names_are_the_ones_the_release_needs(self):
        # The x86_64 split is renamed with the generic rule; the release uploads
        # it as -x86_64-emulator.apk (the name every release has used).
        self.assertIn('abi=$(basename "$apk" | sed', WORKFLOW)
        self.assertNotIn("x86_64-emulator", WORKFLOW)


if __name__ == "__main__":
    unittest.main()
