"""3.5.56 — FOREIGN IP: one second handshake round, in that state alone.

The order: in the MASQUE Foreign IP state only, when the first round of the
handshake runs out of time, the connect itself must start a second round with
fresh candidates so the user does not have to press the button again. The
third path, family four and the helper stay exactly as they are.

Why the second round cannot simply be "the next loop iteration": the assisted
handshake keeps a failure counter whose backoff grows 5 s -> 10 s -> 20 s ->
40 s -> 60 s, and every candidate of a race is given 8 s (the h3 lane
deadline). After one full round the backoff outlives the candidate budget, so
every later candidate waits out its whole budget before it can send a
handshake packet. The second round therefore has to start at once and with the
handoff backoff cleared; otherwise "another round" is a round that never
dials.

What the second round is fresh in: the race draws a new TLS fingerprint, a new
opener and a new name rotation per round (`race_with_one_refresh`), and each
candidate opens a new QUIC connection. The address pool itself is fixed
(four IPv4 anycast edges for the assisted shape: 162.159.198.{1,2} and
162.159.199.{1,2}), so "fresh candidates" cannot mean new addresses — this
test pins that reading instead of inventing one.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "core/aether/src"


def read(rel):
    return (CORE / rel).read_text(encoding="utf-8")


def need(text, fragment, why):
    if fragment not in text:
        raise AssertionError(why)


def refuse(text, fragment, why):
    if fragment in text:
        raise AssertionError(why)


def body(text, start, end):
    i = text.index(start)
    return text[i:text.index(end, i)]


MASQUE = read("modes/masque.rs")
HANDOFF = read("handoff.rs")
RACE = read("masque_race.rs")
RUN = body(MASQUE, "async fn run_masque_race(", "pub(crate) async fn run_masque_tunnel(")
ONCE = body(MASQUE, "fn race_once(", "async fn race_round(")
PRED = body(MASQUE, "fn second_round_earned(", "/// A loser that came back ready")
WON = RUN[RUN.index("Ok(win) => {"):RUN.index("Err(RaceEnd::Setup(reason))")]
ARM = RUN[RUN.index("if second_round_earned("):RUN.index('log::warn!("[-] no MASQUE candidate won')]
TESTS = MASQUE[MASQUE.index("mod tests"):]
UNIT = body(TESTS, "fn masque_race_foreign_second_round_runs_once_after_a_timeout", "\n    #[test]")
BEGUN = body(HANDOFF, "pub(crate) fn begin_round()", "pub(crate) async fn exit_refused(")


class TheSecondRoundIsEarnedOnlyByATimeoutInTheAssistedState(unittest.TestCase):
    def test_a_round_that_ran_out_of_time_is_its_own_end(self):
        # RaceEnd must carry the timeout apart from the generic exhaustion,
        # or run_masque_race cannot tell "ran out of time" from "nothing left".
        need(ONCE, "masque_race::Failure::Timeout => RaceEnd::TimedOut",
             "a timed-out round must end as RaceEnd::TimedOut")

    def test_the_predicate_requires_the_assisted_state(self):
        need(PRED, "assisted &&", "the second round must be gated on the assisted state")
        need(PRED, "!already_ran &&", "the second round must run once, not every round")
        need(PRED, "matches!(end, RaceEnd::TimedOut)", "only a timed-out round earns it")

    def test_the_predicate_is_a_pure_function(self):
        refuse(PRED, "async fn", "the predicate must be a pure fn")
        refuse(PRED, "handoff::", "the predicate must not touch the handoff itself")
        refuse(PRED, "log::", "the predicate must not log")

    def test_only_the_foreign_state_alone_earns_it(self):
        # Deleting the assisted gate widens the second chance to every shape.
        refuse(PRED, "true &&", "no unconditional gate")
        refuse(PRED, "|| matches!", "no alternative route into the second round")

    def test_a_unit_test_pins_the_truth_table(self):
        for line in (
            "second_round_earned(true, false, &RaceEnd::TimedOut)",
            "second_round_earned(true, true, &RaceEnd::TimedOut)",
            "second_round_earned(false, false, &RaceEnd::TimedOut)",
            "second_round_earned(true, false, &RaceEnd::Exhausted)",
        ):
            need(UNIT, line, f"the unit test must pin {line}")


class TheSecondRoundStartsAtOnceWithTheBackoffCleared(unittest.TestCase):
    def test_run_masque_race_arms_one_second_round(self):
        need(RUN, "let mut second_round = false;", "the flag must exist")
        need(RUN, "if second_round_earned(shape.assisted, second_round, &end) {",
             "the arm must ask the predicate with the shape's assisted flag")

    def test_the_second_round_clears_the_handoff_backoff(self):
        need(RUN, "crate::handoff::begin_round();", "the second round must clear the backoff")

    def test_the_second_round_starts_without_the_reconnect_sleep(self):
        # The arm must `continue` before the shared sleep, or the "second
        # chance" waits two seconds and becomes the ordinary loop.
        need(ARM, "continue;", "the second round must not wait for the reconnect sleep")

    def test_a_won_tunnel_rearms_the_second_round_for_the_next_cycle(self):
        need(WON, "second_round = false;", "a won tunnel must re-arm the next cycle")

    def test_the_log_line_says_it_is_the_foreign_state(self):
        need(RUN, "FOREIGN IP: the first handshake round ran out of time",
             "the log must name the state and the reason")

    def test_the_handoff_module_offers_begin_round(self):
        need(HANDOFF, "pub(crate) fn begin_round()", "handoff::begin_round must exist")
        need(BEGUN, "forget();", "begin_round must clear the handoff failure counters")

    def test_the_pool_is_the_fixed_four_ipv4_edges_the_note_claims(self):
        # The docstring's "four IPv4 anycast edges" is the code's own pool:
        # two prefixes (198, 199) times two endings (1, 2), H3 and IPv4 only.
        need(RACE, "Pool::Free => vec![198, 199]", "the pool is two /24 prefixes")
        need(RACE, "for last in [1u8, 2]", "two endings per prefix")
        need(RACE, "for third in self.prefixes()", "prefix loop")


class Mutants(unittest.TestCase):
    """Removing the real call must turn the named check red."""

    def test_removing_the_begin_round_call_reds_the_check(self):
        mutated = RUN.replace("crate::handoff::begin_round();", "", 1)
        with self.assertRaises(AssertionError):
            need(mutated, "crate::handoff::begin_round();", "call removed")

    def test_removing_the_assisted_gate_reds_the_check(self):
        mutated = PRED.replace("assisted && !already_ran &&", "!already_ran &&", 1)
        with self.assertRaises(AssertionError):
            need(mutated, "assisted &&", "gate removed")

    def test_removing_the_timeout_mapping_reds_the_check(self):
        mutated = ONCE.replace("masque_race::Failure::Timeout => RaceEnd::TimedOut,", "", 1)
        with self.assertRaises(AssertionError):
            need(mutated, "masque_race::Failure::Timeout => RaceEnd::TimedOut", "mapping removed")

    def test_removing_the_continue_reds_the_check(self):
        mutated = ARM.replace("continue;", "", 1)
        with self.assertRaises(AssertionError):
            need(mutated, "continue;", "continue removed")

    def test_removing_begin_round_from_the_handoff_module_reds_the_check(self):
        mutated = HANDOFF.replace("pub(crate) fn begin_round() {", "pub(crate) fn begin_round_gone() {", 1)
        with self.assertRaises(AssertionError):
            need(mutated, "pub(crate) fn begin_round()", "fn removed")

    def test_removing_the_rearm_reds_the_check(self):
        mutated = WON.replace("second_round = false;", "", 1)
        with self.assertRaises(AssertionError):
            need(mutated, "second_round = false;", "rearm removed")


if __name__ == "__main__":
    unittest.main()
