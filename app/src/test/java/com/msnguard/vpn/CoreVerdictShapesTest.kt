package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.50 item 2: a definite refusal is only the core's own rejection, said in
 * its own words, and no error line in any shape may stand beside a success
 * line and still be read as an accept.
 */
class CoreVerdictShapesTest {

    private fun verdict(exit: Int, text: String, truncated: Boolean = false) =
        ShardCoreCheck.verdictFromTestOutput(exit, text, truncated)

    @Test fun aTimestampedFailureBesideTheSuccessLineIsNotAnAccept() {
        val out = listOf(
            "2026/12/22 10:00:00.123456 [Info] core: starting",
            "2026/12/22 10:00:00.234567 [Info] Configuration OK.",
            "2026/12/22 10:00:00.345678 [Error] failed to build outbound: bad thing",
        ).joinToString("\n")
        val v = verdict(0, out)
        assertTrue("a failure line in the core's log shape is not an accept: $v", v is ShardCoreCheck.Verdict.Unchecked)
    }

    @Test fun aBracketedErrorLineIsNotAnAccept() {
        val out = "Configuration OK.\n[Error] something broke while loading"
        val v = verdict(0, out)
        assertTrue("an [Error] line beside the success line is not an accept: $v", v is ShardCoreCheck.Verdict.Unchecked)
    }

    @Test fun anErrorLevelLineIsNotAnAccept() {
        val out = "Configuration OK.\nerror: unknown inbound protocol"
        val v = verdict(0, out)
        assertTrue("an error: line beside the success line is not an accept: $v", v is ShardCoreCheck.Verdict.Unchecked)
    }

    @Test fun aTimestampedRefusalKeepsOnlyTheCoresOwnWords() {
        val out = "2026/12/22 10:00:00.123456 [Error] Failed to start: failed to load config files: " +
            "[/data/user/0/x/files/shard/ech-1.json]: failed to decode config: unknown protocol: bogus\n"
        val v = verdict(23, out)
        assertTrue("expected Refused, got $v", v is ShardCoreCheck.Verdict.Refused)
        assertEquals(
            "the reason is the core's own words, with no timestamp or prefix left on it",
            "the core refuses it: failed to decode config: unknown protocol: bogus",
            (v as ShardCoreCheck.Verdict.Refused).reason,
        )
    }

    @Test fun anOutOfMemoryFailureIsUncheckedNeverRefused() {
        val out = "2026/12/22 10:00:00 [Error] runtime: out of memory\nFailed to start: failed to load config: bad\n"
        val v = verdict(23, out)
        assertTrue("an out-of-memory run is never a definite refusal: $v", v is ShardCoreCheck.Verdict.Unchecked)
    }

    @Test fun aCleanAcceptStillAccepts() {
        assertEquals(ShardCoreCheck.Verdict.Accepted, verdict(0, "Configuration OK.\n"))
    }
}
