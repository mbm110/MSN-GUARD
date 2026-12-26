"""3.5.47 (649): the ECH helper check is a three-state verdict.

Static source contracts for the ShardCoreCheck gap:

 1. the verdict is a three-state value: Accepted / Refused / Unchecked — no
    nullable string that makes "accepted" and "not checked" the same `null`;
 2. only a definite verdict (Accepted or Refused with the core's own words) is
    cached; Unchecked (missing binary, unwritable dir/file, start failure, the
    8 s deadline, anything thrown) is never cached and is checked again next
    round;
 3. one unique temp file per run — no naming by a hash of the helper text;
 4. the Unchecked answer is reported as a reason, so only that node leaves the
    batch, while the JVM path that injects no checker keeps `null`;
 5. real JVM execution tests (ShardCoreCheckTest) cover every required case
    with a real ProcessBuilder and real temp files.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


GRADLE = read("app", "build.gradle.kts")
CORE_CHECK = read("app", "src", "main", "java", "com", "msnguard", "vpn", "ShardCoreCheck.kt")
CONFIGS = read("app", "src", "main", "java", "com", "msnguard", "vpn", "ShardConfigs.kt")
TESTER = read("app", "src", "main", "java", "com", "msnguard", "vpn", "ShardRealDelayTester.kt")
JVM = read("app", "src", "test", "java", "com", "msnguard", "vpn", "ShardCoreCheckTest.kt")
MANAGER = read("app", "src", "main", "java", "com", "msnguard", "vpn", "ShardManager.kt")


class Version(unittest.TestCase):
    def test_version_is_649_and_3_5_47(self):
        self.assertIn("versionCode = 653", GRADLE)
        self.assertIn('versionName = "3.5.51"', GRADLE)

    def test_no_stale_648_pin_survives_elsewhere(self):
        for f in os.listdir(os.path.join(ROOT, "tests")):
            if not f.startswith("test_") or not f.endswith(".py") or f == "test_v2_gaps_649.py":
                continue
            with open(os.path.join(ROOT, "tests", f), encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotIn("versionCode = 648", text, f)
            self.assertNotIn('versionName = "3.5.46"', text, f)


class FourStateVerdict(unittest.TestCase):
    def test_verdict_has_three_answers_and_no_nullable_confusion(self):
        self.assertIn("sealed class Verdict", CORE_CHECK)
        self.assertIn("object Accepted : Verdict()", CORE_CHECK)
        self.assertIn("data class Refused(val reason: String) : Verdict()", CORE_CHECK)
        self.assertIn("data class Unchecked(val reason: String) : Verdict()", CORE_CHECK)
        # the old shape let "accepted" and "not checked" both be null
        self.assertNotIn("ConcurrentHashMap<String, String>()", CORE_CHECK)

    def test_unchecked_is_reported_as_a_reason(self):
        self.assertIn('is Verdict.Unchecked -> "not checked: " + v.reason', CORE_CHECK)
        self.assertIn('fun outboundProblem(', CORE_CHECK)
        self.assertIn('cancel: () -> Boolean = { false },', CORE_CHECK)
        # the tester still hands the core's verdict to probeBatch
        # 3.5.51 piece-two item 5: the tester judges the helper inside the node's own
        # tunnel config; the single path runs the core over the tunnel's whole config.
        self.assertIn("ShardManager.checkAndBuild(", TESTER)
        self.assertIn("context, node, \"127.0.0.1\", port, \"warning\", cancel = { cancelFlag() },", TESTER)
        # 3.5.60 item 3: the helper-only shell (echHelperProblem) is gone — the
        # one build lives in ShardManager, and ShardConfigs no longer holds a
        # second check entry point
        self.assertIn("fun checkAndBuild(", MANAGER)
        self.assertNotIn("fun echHelperProblem(", CONFIGS)
        self.assertIn('is Verdict.Unchecked -> "not checked: " + v.reason', CORE_CHECK)
        self.assertIn('if (tunnelCheck != null || why.startsWith("echOutbound")) why else "echOutbound: $why"', CONFIGS)
        # the JVM path that injects no checker keeps its default
        self.assertIn("helperCheck: ((JSONObject) -> String?)? = null,", CONFIGS)


class AcceptedOnlyOnTheCoresOwnSuccessLine(unittest.TestCase):
    def test_verdict_from_test_output(self):
        # 3.5.48: all three are needed for a definite accept
        self.assertIn("if (!truncated && exit == 0 && okLine && errors.isEmpty()) return Verdict.Accepted", CORE_CHECK)
        self.assertIn('else "the core exited 0 without \\"Configuration OK\\""', CORE_CHECK)
        self.assertIn("return Verdict.Unchecked(\"the core crashed (exit $exit)\")", CORE_CHECK)
        self.assertIn("fun verdictFromTestOutput(exit: Int, output: String, truncated: Boolean = false): Verdict", CORE_CHECK)
        # the reason is the core's words alone, never a repeated prefix
        self.assertIn("private fun stripRefusalPrefixes(line: String): String", CORE_CHECK)
        self.assertIn("REFUSAL_PREFIXES", CORE_CHECK)
        self.assertNotIn('.substringAfter("Failed to start: ", failLine)', CORE_CHECK)

    def test_problem_from_test_output_carries_every_non_accepted_answer(self):
        body = CORE_CHECK[CORE_CHECK.index("fun problemFromTestOutput("):]
        body = body[:body.index("\n    }")]
        self.assertIn("is Verdict.Accepted -> null", body)
        self.assertIn("is Verdict.Refused -> v.reason", body)
        self.assertIn("is Verdict.Unchecked -> v.reason", body)


class CacheHoldsDefiniteVerdictsOnly(unittest.TestCase):
    def test_only_accepted_and_refused_are_cached(self):
        cache = CORE_CHECK[CORE_CHECK.index("internal fun checkCached("):]
        cache = cache[:cache.index("internal fun clearCache()")]
        # 3.5.50 item 5: the cap is enforced on insert through putCapped, which
        # empties a full table so the newest verdict still lands.
        self.assertIn("is Verdict.Accepted -> putCapped(key, Decided(null))", cache)
        self.assertIn("is Verdict.Refused -> putCapped(key, Decided(v.reason))", cache)
        self.assertIn("if (cache.size >= CACHE_LIMIT) cache.clear()", CORE_CHECK)
        self.assertEqual(2, cache.count("putCapped(key, Decided("), "only Accepted and Refused may be cached")

    def test_a_cached_accept_or_refusal_is_returned_without_running_again(self):
        cache = CORE_CHECK[CORE_CHECK.index("internal fun checkCached("):]
        cache = cache[:cache.index("internal fun clearCache()")]
        first = cache.index("cache[key]?.let")
        probe = cache.index("val v = probe()")
        self.assertLess(first, probe)


class TimeoutUnchanged(unittest.TestCase):
    def test_the_existing_eight_second_deadline_is_kept(self):
        self.assertIn("const val CHECK_TIMEOUT_MS = 8_000L", CORE_CHECK)
        self.assertIn("timeoutMs = CHECK_TIMEOUT_MS,", CORE_CHECK)

    def test_the_deadline_answer_says_so_and_is_unchecked(self):
        self.assertIn('timedOut -> "the core did not finish checking it in time"', CORE_CHECK)
        self.assertIn("if (!finished) {", CORE_CHECK)


class EveryNonDefiniteWayOutIsUnchecked(unittest.TestCase):
    def test_missing_binary(self):
        self.assertIn('if (bin == null || !bin.exists()) return Verdict.Unchecked("core binary not found")', CORE_CHECK)

    def test_temp_dir_or_file_failure(self):
        self.assertIn('return Verdict.Unchecked("temp dir not writable")', CORE_CHECK)
        self.assertIn('Verdict.Unchecked("the check could not run: " + (e.message ?: e.javaClass.simpleName))', CORE_CHECK)
        self.assertIn("val file = newTempFile(dir)", CORE_CHECK)

    def test_nothing_falls_back_to_null(self):
        self.assertNotIn("if (bin == null || !bin.exists()) return null", CORE_CHECK)
        self.assertIn('if (bin == null || !bin.exists()) return Verdict.Unchecked("core binary not found")', CORE_CHECK)


class OneUniqueTempFilePerRun(unittest.TestCase):
    def test_no_hash_based_temp_name(self):
        self.assertNotIn("toHexString", CORE_CHECK)
        self.assertNotIn("hashCode()", CORE_CHECK)

    def test_uuid_name_is_created_atomically(self):
        self.assertIn("internal fun newTempFile(dir: File): File", CORE_CHECK)
        self.assertIn('File(dir, "ech-" + UUID.randomUUID().toString() + ".json")', CORE_CHECK)
        self.assertIn("if (f.createNewFile()) return f", CORE_CHECK)
        self.assertIn("import java.util.UUID", CORE_CHECK)

    def test_the_temp_file_is_removed_on_every_path(self):
        self.assertIn("} finally {\n                try { file.delete() } catch (_: Exception) {}", CORE_CHECK)


class RealJvmTests(unittest.TestCase):
    """The gap's cases are covered by execution tests, not only text pins."""

    REQUIRED = (
        "fun acceptedByTheCoreIsADefiniteAccept",
        "fun refusedByTheCoreKeepsTheCoresOwnWords",
        "fun aMissingCoreBinaryIsUnchecked",
        "fun aCoreThatCannotStartIsUnchecked",
        "fun aTempDirThatCannotBeCreatedIsUnchecked",
        "fun aTempFileThatCannotBeWrittenIsUnchecked",
        "fun theDeadlineIsUncheckedAndLeavesNoTempFile",
        "fun aDefiniteAcceptIsCached",
        "fun aDefiniteRefusalIsCached",
        "fun anUncheckedVerdictIsNotCachedAndIsCheckedAgainNextRound",
        "fun aTimedOutCheckIsNotCachedAndRunsAgainNextRound",
        "fun newTempFileIsUniqueUnderConcurrency",
        "fun twoHelpersWithTheSameHashNeverShareATempFile",
        "fun concurrentChecksOfOneHelperDoNotOverwriteEachOther",
        "fun oneBadHelperLeavesOnlyItsOwnNodeOutAndKeepsTheRestHealthy",
        "fun exitZeroWithoutTheSuccessLineIsNotAPass",
    )

    def test_every_required_case_has_a_jvm_test(self):
        for name in self.REQUIRED:
            self.assertIn(name, JVM, name)

    def test_the_jvm_test_drives_the_real_process_and_real_files(self):
        self.assertIn("ShardCoreCheck.runProcessAt(", JVM)
        self.assertIn("newTempFile(", JVM)
        self.assertIn("ShardConfigs.probeBatch(context, nodes, 20000)", JVM)
        self.assertIn("#!/bin/sh", JVM)

    def test_the_jvm_test_asserts_the_unchecked_never_reads_as_accepted(self):
        self.assertIn("ShardCoreCheck.problemFromTestOutput(0, \"\")", JVM)
        self.assertIn("is Verdict.Unchecked", JVM)

    def test_the_bad_helper_leaves_only_its_node(self):
        self.assertIn("intArrayOf(-1, 20001, 20002)", JVM)
        # 3.5.60 item 3: the helper-only shell is gone — the field name is carried
        # once by the batch prefix, never again by a second single-path shell
        self.assertNotIn('?.let { "echOutbound: $it" }', CONFIGS)
        self.assertIn('if (tunnelCheck != null || why.startsWith("echOutbound")) why else "echOutbound: $why"', CONFIGS)


if __name__ == "__main__":
    unittest.main()
