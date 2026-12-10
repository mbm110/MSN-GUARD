"""3.4.92: the download MTU follows the cohort of eight, not the early-start wait.

What the field log showed (setting 40, 3.4.91): the session waited 2m44s for 40
healthy resolvers — the wait worked — and then announced `download 320` on a pool
whose eighth largest download MTU is 3288. The cause is a single argument:
`finalizeValidResolvers` sized the download MTU with `need = poolMTUTarget`,
which was the user's wait target. At 40 that asks for the 40th largest value.

The rule of 3.4.84 is a cohort of eight, and it does not move when the user asks
to wait for forty. These checks pin the separation at the source, because the Go
test that proves the arithmetic lives in engine/internal/client and only runs in
CI.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENGINE = ROOT / "engine/internal/client"


def read(name):
    return (ENGINE / name).read_text(encoding="utf-8")


STATE = read("resolver_runtime_state.go")
POOL = read("mtu_pool.go")
MTU = read("mtu.go")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")


def finalize_body():
    at = STATE.index("func (c *Client) finalizeValidResolvers(")
    return STATE[at:STATE.index("\nfunc ", at + 10)]


class TheDownloadMTUAsksForTheCohort(unittest.TestCase):
    def test_finalize_uses_the_cohort(self):
        self.assertIn("need := c.poolMTUCohortCount(len(valid))", finalize_body())

    def test_it_no_longer_reads_the_wait_target(self):
        body = finalize_body()
        self.assertNotIn("poolMTUTarget", body)
        self.assertNotIn("initialMTUEarlyStartTarget", body)

    def test_the_cohort_is_eight(self):
        self.assertIn("const poolMTUCohort = 8", POOL)

    def test_the_cohort_is_the_3_4_84_number_and_says_so(self):
        at = POOL.index("const poolMTUCohort = 8")
        doc = POOL[max(0, at - 1600):at]
        self.assertIn("3.4.84", doc)

    def test_the_old_target_is_gone(self):
        # Leaving it behind would let the next reader wire the setting back into
        # the MTU by accident.
        for name in ("resolver_runtime_state.go", "mtu_pool.go", "mtu.go"):
            self.assertNotIn("func (c *Client) poolMTUTarget(", read(name))
            self.assertNotIn("c.poolMTUTarget(", read(name))

    def test_a_small_pool_is_its_own_cohort(self):
        at = POOL.index("func (c *Client) poolMTUCohortCount(")
        body = POOL[at:POOL.index("\n}\n", at)]
        self.assertIn("if valid < 1 {", body)
        self.assertIn("if valid < poolMTUCohort {", body)
        self.assertIn("return valid", body)


class TheWaitStillFollowsTheSetting(unittest.TestCase):
    def test_the_wait_keeps_reading_the_configured_number(self):
        # The setting's one job: how many healthy resolvers to wait for. It is
        # read in mtu.go where the session waits, and rendered into the TOML.
        # Two call sites in mtu.go, both on the waiting paths (the initial scan and
        # the rescan); the definition is not a call.
        self.assertEqual(MTU.count("c.initialMTUEarlyStartTarget("), 2)
        self.assertIn("if want := c.cfg.MTUEarlyStartTarget; want > 0 {", MTU)

    def test_the_doc_no_longer_claims_to_size_the_cohort(self):
        at = MTU.index("// initialMTUEarlyStartTarget is")
        doc = MTU[at:MTU.index("func (c *Client) initialMTUEarlyStartTarget(", at)]
        self.assertNotIn("through poolMTUTarget", doc)
        self.assertIn("3.4.92", doc)

    def test_the_toml_key_is_unchanged(self):
        engine = (ROOT / "app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt").read_text(encoding="utf-8")
        self.assertIn('"MTU_EARLY_START_TARGET = ${config.healthyResolvers}"', engine)


class VersionAndShape(unittest.TestCase):
    def test_version_moved_one_step(self):
        self.assertIn("versionCode = 601", GRADLE)
        self.assertIn('versionName = "3.4.93"', GRADLE)


if __name__ == "__main__":
    unittest.main()
