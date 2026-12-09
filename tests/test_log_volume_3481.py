#!/usr/bin/env python3
"""3.4.81 (work 2 + 3) — the log has to hold a whole connect.

The 3.4.80 field log was 16 seconds of a five-minute session:

  * every WD_RESOLVERS line carries the whole pool, ~2,000 chars after the
    per-line clamp, and the engine prints ~6/s while the pool churns;
  * ConnectionLog's mirror cap was 256 KB, which that fills in ~20 s, and the
    rotation keeps the newer half — so the export began mid-connect and the
    boot lines that explain the slowness were gone.

Fixed in two places, pinned here:

  1. MasterDnsEngine.record() reduces a WD_RESOLVERS line to its COUNTS before
     the clamp, using exactly MasterDnsStats' counting rules, and leaves every
     other line alone. The raw line still reaches the three stats readers, so
     nothing on screen changes.
  2. ConnectionLog holds 1,000 entries and a 2 MB mirror.

This file also pins the negative: the clamp itself (MAX_LOG_LINE) is untouched,
and the summary never leaks into the shared ConnectionLog.
"""

import re
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
ENGINE = (APP / "MasterDnsEngine.kt").read_text(encoding="utf-8")
STATS = (APP / "MasterDnsStats.kt").read_text(encoding="utf-8")
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")


def body_of(text, marker):
    at = text.index(marker)
    indent = text.rindex("\n", 0, at) + 1
    pad = at - indent
    lines = text[at:].splitlines(keepends=True)
    out = [lines[0]]
    for line in lines[1:]:
        out.append(line)
        if line.rstrip("\n") == " " * pad + "}":
            break
    return "".join(out)


class Version(unittest.TestCase):
    def test_the_build_is_3_4_81(self):
        self.assertIn("versionCode = 590", GRADLE)
        self.assertIn('versionName = "3.4.82"', GRADLE)


class ThePoolLineIsSummarised(unittest.TestCase):
    def setUp(self):
        self.record = body_of(ENGINE, "private fun record(")
        self.summary = body_of(ENGINE, "private fun summarizePool(")

    def test_the_summary_runs_before_the_clamp(self):
        self.assertLess(self.record.index("summarizePool(line)"),
                        self.record.index("MAX_LOG_LINE"))

    def test_the_raw_line_reaches_the_readers_first(self):
        # The three parsers must still see the IPs: only the buffers are summarised.
        first_offer = self.record.index("MasterDnsStats.")
        self.assertLess(first_offer, self.record.index("summarizePool(line)"))

    def test_only_pool_lines_are_touched(self):
        self.assertIn('if (!line.contains("WD_RESOLVERS")) return line', self.summary)
        # two early exits: the fast path above, and the regex miss — both give
        # back the original line, which is what keeps this helper non-invasive.
        self.assertEqual(2, self.summary.count("return line"))

    def test_counts_only_in_the_output(self):
        # The rendered line keeps the engine's shape, with numbers where the IPs were.
        self.assertIn('append("WD_RESOLVERS active=")', self.summary)
        self.assertIn('append(" standby=")', self.summary)
        self.assertIn('append(" valid=")', self.summary)

    def test_the_counting_rules_match_the_stats_parser(self):
        # Same rule as MasterDnsStats.count(): '-' and blanks are zero, the
        # comma separates labels. Two counters that disagree would put one number
        # in the log and another on the MAIN screen.
        self.assertIn("list.split(',').count { it.isNotBlank() && it != \"-\" }", STATS)
        self.assertIn("list.split(',').count { it.isNotBlank() && it != \"-\" }", ENGINE)

    def test_the_regex_accepts_a_line_without_standby(self):
        pattern = re.search(r'POOL_LINE = Regex\("""(.*?)"""\)', ENGINE, re.S).group(1)
        m = re.match(pattern.replace("\\s", r"\s"), "WD_RESOLVERS active=1.1.1.1,2.2.2.2 valid=3.3.3.3")
        self.assertIsNotNone(m)
        self.assertEqual("1.1.1.1,2.2.2.2", m.group(1))
        self.assertEqual("3.3.3.3", m.group(3))

    def test_markup_is_stripped_before_matching(self):
        self.assertIn("MARKUP.replace(ANSI.replace(line", self.summary)


class TheCapIsRaised(unittest.TestCase):
    def setUp(self):
        self.connlog = SERVICE[SERVICE.index("object ConnectionLog"):]

    def test_a_thousand_entries(self):
        self.assertIn("private const val MAX_ENTRIES = 1000", self.connlog)

    def test_a_two_megabyte_mirror(self):
        self.assertIn("private const val MAX_FILE_BYTES = 2L * 1024 * 1024", self.connlog)

    def test_the_rotation_still_keeps_the_newer_half(self):
        self.assertIn("val keep = lines.drop(lines.size / 2)", self.connlog)


class TheClampIsUntouched(unittest.TestCase):
    def test_the_per_line_budget_is_still_two_thousand(self):
        self.assertIn("internal const val MAX_LOG_LINE = 2_000", ENGINE)

    def test_the_summary_does_not_leak_into_the_shared_log(self):
        connlog = SERVICE[SERVICE.index("object ConnectionLog"):]
        self.assertNotIn("WD_RESOLVERS", connlog)
        self.assertNotIn("summarizePool", connlog)

    def test_the_other_transports_are_not_summarised(self):
        # Only MasterDnsEngine imports the helper; the Psiphon/WireGuard paths
        # call ConnectionLog directly and keep their own lines.
        for name in ("PsiphonEngine.kt", "WgEngine.kt", "Tun2ProxyEngine.kt"):
            path = APP / name
            if path.exists():
                self.assertNotIn("summarizePool", path.read_text(encoding="utf-8"), name)


if __name__ == "__main__":
    unittest.main()
