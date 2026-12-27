//! The WireGuard / warp-in-warp endpoint race.
//!
//! One race for every shape a WireGuard hop is dialled from: direct, chained
//! through an upstream, the NAT64 translation of the inner hop and both
//! warp-in-warp layers. The plan always carries both families — no setting
//! narrows it to one — at most fourteen candidates are on the wire at once,
//! the second family opens 250 ms behind the first, one candidate gets seven
//! seconds and the whole race eighty. The winner is the first candidate whose
//! handshake *and* data plane both answered; every other candidate is
//! cancelled and its session closed.
//!
//! The numbers are not new: they are the ones the WireGuard scan already runs
//! with (`wg_prober.rs`: `per_probe_timeout` 7 s, `overall_deadline` 80 s, the
//! 54-entry `wireguard::WG_PORTS` table). The state machine here only decides
//! who is admitted when, and who wins.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};

/// The most candidates that may be in flight at the same time.
pub(crate) const TOTAL_LIMIT: usize = 14;
/// The family that opens second waits this long behind the first.
pub(crate) const FAMILY_DELAY_MS: u64 = 250;
/// One candidate's own deadline, counted from the moment it was admitted.
pub(crate) const CANDIDATE_MS: u64 = 7_000;
/// The whole race, counted from the moment it started.
pub(crate) const BUDGET_MS: u64 = 80_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    V6,
    V4,
}

impl Family {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Family::V6 => "IPv6",
            Family::V4 => "IPv4",
        }
    }
}

/// Split a plan into the family that opens first (IPv6, the family the scan
/// already prefers) and the one that follows it 250 ms later.
pub(crate) fn split(candidates: &[SocketAddr]) -> (VecDeque<SocketAddr>, VecDeque<SocketAddr>) {
    let mut first = VecDeque::new();
    let mut second = VecDeque::new();
    for candidate in candidates {
        match candidate.ip() {
            IpAddr::V6(_) => first.push_back(*candidate),
            IpAddr::V4(_) => second.push_back(*candidate),
        }
    }
    (first, second)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Admission {
    pub id: u64,
    pub target: SocketAddr,
    pub deadline_ms: u64,
    pub family: Family,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// Every candidate was tried and none passed.
    Exhausted,
    /// The budget ran out with candidates still untried.
    Budget,
}

pub(crate) struct Race {
    first: VecDeque<SocketAddr>,
    second: VecDeque<SocketAddr>,
    /// True when the plan carried a first-family candidate, so the second
    /// family really is the second one and has to wait for its gate.
    gate: bool,
    started_ms: u64,
    live: Vec<u64>,
    next_id: u64,
    winner: Option<u64>,
    end: Option<End>,
    tried: usize,
}

impl Race {
    pub(crate) fn new(
        first: VecDeque<SocketAddr>,
        second: VecDeque<SocketAddr>,
        now_ms: u64,
    ) -> Race {
        Race {
            gate: !first.is_empty(),
            first,
            second,
            started_ms: now_ms,
            live: Vec::new(),
            next_id: 1,
            winner: None,
            end: None,
            tried: 0,
        }
    }

    pub(crate) fn winner(&self) -> Option<u64> {
        self.winner
    }

    pub(crate) fn end(&self) -> Option<End> {
        self.end
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.winner.is_some() || self.end.is_some()
    }

    pub(crate) fn in_flight(&self) -> usize {
        self.live.len()
    }

    pub(crate) fn queued(&self) -> usize {
        self.first.len() + self.second.len()
    }

    pub(crate) fn tried(&self) -> usize {
        self.tried
    }

    /// The moment the second family opens.
    pub(crate) fn second_family_at(&self) -> u64 {
        self.started_ms + FAMILY_DELAY_MS
    }

    /// The race's own deadline.
    pub(crate) fn budget_at(&self) -> u64 {
        self.started_ms + BUDGET_MS
    }

    /// The moment the driver should call `admit` again when nothing completes
    /// first, or `None` when there is nothing to wait for.
    pub(crate) fn wake(&self, now_ms: u64) -> Option<u64> {
        if self.is_finished() || self.live.len() >= TOTAL_LIMIT {
            return None;
        }
        if !self.first.is_empty() {
            return Some(now_ms);
        }
        if self.second.is_empty() {
            return None;
        }
        if !self.gate || now_ms >= self.second_family_at() {
            return Some(now_ms);
        }
        Some(self.second_family_at())
    }

    /// Admit as many candidates as the limit allows right now. The first family
    /// always goes first; the second one only once its 250 ms gate is open.
    pub(crate) fn admit(&mut self, now_ms: u64) -> Vec<Admission> {
        let mut out = Vec::new();
        if self.is_finished() {
            return out;
        }
        if now_ms >= self.budget_at() {
            self.end = Some(End::Budget);
            return out;
        }
        while self.live.len() < TOTAL_LIMIT {
            let next = if let Some(target) = self.first.pop_front() {
                Some((target, Family::V6))
            } else if !self.second.is_empty() && (!self.gate || now_ms >= self.second_family_at())
            {
                self.second.pop_front().map(|target| (target, Family::V4))
            } else {
                None
            };
            let Some((target, family)) = next else { break };
            let id = self.next_id;
            self.next_id += 1;
            self.live.push(id);
            self.tried += 1;
            out.push(Admission {
                id,
                target,
                deadline_ms: now_ms + CANDIDATE_MS,
                family,
            });
        }
        out
    }

    /// One candidate finished. `ok` is the race's own proof — handshake and
    /// data plane both answered. The first success wins the race.
    pub(crate) fn complete(&mut self, id: u64, ok: bool) {
        if let Some(pos) = self.live.iter().position(|live| *live == id) {
            self.live.remove(pos);
        }
        if ok && self.winner.is_none() && self.end.is_none() {
            self.winner = Some(id);
            return;
        }
        if self.winner.is_none()
            && self.end.is_none()
            && self.first.is_empty()
            && self.second.is_empty()
            && self.live.is_empty()
        {
            self.end = Some(End::Exhausted);
        }
    }

    /// The race is over: nothing more is admitted.
    pub(crate) fn terminate(&mut self, end: End) {
        if self.winner.is_none() {
            self.end = Some(end);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("an address")
    }

    fn plan(v6: usize, v4: usize) -> (VecDeque<SocketAddr>, VecDeque<SocketAddr>) {
        let mut first = VecDeque::new();
        let mut second = VecDeque::new();
        for i in 0..v6 {
            first.push_back(addr(&format!("[2606:4700:d0::{i:x}]:2408")));
        }
        for i in 0..v4 {
            second.push_back(addr(&format!("162.159.192.{}:2408", i + 1)));
        }
        (first, second)
    }

    #[test]
    fn the_plan_always_carries_both_families() {
        let candidates = vec![
            addr("[2606:4700:d0::1]:2408"),
            addr("162.159.192.1:2408"),
            addr("[2606:4700:d0::2]:2408"),
        ];
        let (first, second) = split(&candidates);
        assert_eq!(first.len(), 2, "every IPv6 candidate opens first");
        assert_eq!(second.len(), 1, "every IPv4 candidate follows");
        assert!(first.iter().all(|c| c.is_ipv6()));
        assert!(second.iter().all(|c| c.is_ipv4()));
    }

    #[test]
    fn fourteen_is_the_most_in_flight_and_the_second_family_waits_250_ms() {
        let (first, second) = plan(15, 20);
        let mut race = Race::new(first, second, 0);
        let admitted = race.admit(0);
        assert_eq!(admitted.len(), TOTAL_LIMIT, "no more than fourteen at once");
        assert_eq!(race.in_flight(), TOTAL_LIMIT);
        assert!(admitted.iter().all(|a| a.family == Family::V6),
            "the second family has not opened yet");
        assert!(race.admit(0).is_empty(), "the limit holds");
        assert_eq!(race.second_family_at(), FAMILY_DELAY_MS);
        assert_eq!(race.wake(FAMILY_DELAY_MS - 1), None,
            "a full race has nothing to wake for");

        // Free one slot before the gate: still only the first family.
        race.complete(admitted[0].id, false);
        let early = race.admit(FAMILY_DELAY_MS - 1);
        assert_eq!(early.len(), 1);
        assert_eq!(early[0].family, Family::V6);

        // Free another slot after the gate: the second family is admitted.
        race.complete(admitted[1].id, false);
        let late = race.admit(FAMILY_DELAY_MS);
        assert_eq!(late.len(), 1);
        assert_eq!(late[0].family, Family::V4, "IPv4 opens 250 ms behind IPv6");
    }

    #[test]
    fn a_plan_without_a_first_family_opens_the_other_at_once() {
        let (first, second) = plan(0, 30);
        let mut race = Race::new(first, second, 0);
        let admitted = race.admit(0);
        assert_eq!(admitted.len(), TOTAL_LIMIT);
        assert!(admitted.iter().all(|a| a.family == Family::V4));
    }

    #[test]
    fn the_first_candidate_that_answered_wins_and_nothing_more_is_admitted() {
        let (first, second) = plan(20, 20);
        let mut race = Race::new(first, second, 0);
        let admitted = race.admit(0);
        race.complete(admitted[3].id, false);
        race.complete(admitted[5].id, true);
        assert_eq!(race.winner(), Some(admitted[5].id));
        assert!(race.is_finished());
        assert!(race.admit(0).is_empty(), "a decided race admits nobody");
        race.complete(admitted[6].id, true);
        assert_eq!(race.winner(), Some(admitted[5].id), "the first winner stands");
    }

    #[test]
    fn every_candidate_gets_seven_seconds_from_its_own_admission() {
        let (first, second) = plan(1, 1);
        let mut race = Race::new(first, second, 1_000);
        let admitted = race.admit(1_000);
        assert_eq!(admitted[0].deadline_ms, 1_000 + CANDIDATE_MS);
        assert_eq!(CANDIDATE_MS, 7_000);
    }

    #[test]
    fn eighty_seconds_is_the_whole_race() {
        let (first, second) = plan(1, 1);
        let mut race = Race::new(first, second, 0);
        assert_eq!(race.budget_at(), BUDGET_MS);
        assert_eq!(BUDGET_MS, 80_000);
        race.terminate(End::Budget);
        assert_eq!(race.end(), Some(End::Budget));
        assert!(race.admit(0).is_empty());
    }

    #[test]
    fn a_plan_that_runs_out_with_no_winner_is_exhausted() {
        let (first, second) = plan(1, 1);
        let mut race = Race::new(first, second, 0);
        let admitted = race.admit(0);
        assert_eq!(admitted.len(), 1, "the second family is still behind its gate");
        assert_eq!(admitted[0].family, Family::V6);
        race.complete(admitted[0].id, false);
        let later = race.admit(FAMILY_DELAY_MS);
        assert_eq!(later.len(), 1);
        assert_eq!(later[0].family, Family::V4);
        race.complete(later[0].id, false);
        assert_eq!(race.end(), Some(End::Exhausted));
        assert!(race.is_finished());
    }
}
