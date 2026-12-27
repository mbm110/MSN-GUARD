//! The MASQUE connection race: fixed anycast pools, sliding admission across
//! the two carriers, family delays, per-candidate deadlines and the winner rule.
//!
//! Ported from the reference race: endpoint_race.rs:259-525,
//! endpoint_race/automatic.rs:108-330, endpoints.rs:11-193, recovery.rs:4-9.
//! Every number here is the reference's own; none of them is a local guess.

use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};

/// Total candidates in flight at once (recovery.rs:6). Governs both lane caps.
pub(crate) const TOTAL_LIMIT: usize = 14;
/// H3 lane cap (recovery.rs:7).
pub(crate) const H3_LIMIT: usize = 8;
/// H2 lane cap (recovery.rs:8).
pub(crate) const H2_LIMIT: usize = 10;
/// The H2 lane opens this long after zero when an H3 candidate exists
/// (recovery.rs:9).
pub(crate) const LANE_GATE_MS: u64 = 250;
/// The second family starts this long after the first (endpoint_race.rs:15).
pub(crate) const FAMILY_DELAY_MS: u64 = 250;
/// Per-candidate H3 deadline, after family delay and slot (automatic.rs:224).
pub(crate) const H3_DEADLINE_MS: u64 = 8_000;
/// Per-candidate H2 deadline, after family delay and slot (endpoints.rs:12).
pub(crate) const H2_DEADLINE_MS: u64 = 2_000;
/// H3 batch re-entry interval (recovery.rs:4).
pub(crate) const H3_RETRY_MS: u64 = 1_000;
/// H2 batch size: queue order unit, not an entry barrier (endpoints.rs:11).
pub(crate) const H2_BATCH: usize = 10;
/// H2 candidates per family in one batch while both remain (endpoint_race.rs:485).
pub(crate) const H2_PER_FAMILY: usize = 5;
/// IPv6 hosts generated per prefix for the H2 pool (endpoints.rs:13).
pub(crate) const H2_V6_PER_PREFIX: usize = 256;
/// One authenticated refresh then one full rerun get this long (endpoints.rs:15).
pub(crate) const PIN_REFRESH_MS: u64 = 60_000;
/// H3 winner rule: path capacity at least this many bytes (h3.rs:1930-2010).
pub(crate) const H3_MIN_PATH_MTU: usize = 1280;

/// Free: prefixes 198 and 199. Plus: 199 only (endpoints.rs:184-193).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pool {
    Free,
    Plus,
}

/// The IP family choice the user made. `Auto` is the reference's Auto: both
/// families, IPv6 preferred (endpoint_race.rs:401-413).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Family {
    Auto,
    PreferV4,
    V4Only,
    V6Only,
}

impl Family {
    pub(crate) fn parse(value: &str) -> Family {
        match value.trim().to_ascii_lowercase().as_str() {
            "v6" | "ipv6" => Family::V6Only,
            "both" | "dual" | "auto" | "all" => Family::Auto,
            "prefer-v4" | "prefer_v4" | "v4-first" => Family::PreferV4,
            _ => Family::V4Only,
        }
    }

    pub(crate) fn ipv4(self) -> bool {
        !matches!(self, Family::V6Only)
    }

    pub(crate) fn ipv6(self) -> bool {
        !matches!(self, Family::V4Only)
    }

    /// Only "prefer IPv4" or "IPv4 only" makes IPv4 preferred.
    pub(crate) fn prefer_v4(self) -> bool {
        matches!(self, Family::PreferV4 | Family::V4Only)
    }
}

/// The race's endpoint policy (endpoints.rs:36-107).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Policy {
    pub pool: Pool,
    pub port: u16,
    pub ipv4: bool,
    pub ipv6: bool,
    pub tcp: bool,
    pub udp: bool,
    pub prefer_v4: bool,
}

impl Policy {
    /// `h2_only` is the carrier the user picked: the H2 lane alone. Otherwise
    /// both lanes race, H3 from zero and H2 from +250 ms.
    pub(crate) fn new(pool: Pool, port: u16, family: Family, h2_only: bool) -> Policy {
        Policy {
            pool,
            port,
            ipv4: family.ipv4(),
            ipv6: family.ipv6(),
            tcp: true,
            udp: !h2_only,
            prefer_v4: family.prefer_v4(),
        }
    }

    /// The h3 lane alone: the pin an assisted handshake (foreign IP or a
    /// chained hop) keeps, so not one h2 candidate is built for it.
    pub(crate) fn h3_only(self) -> Policy {
        Policy {
            tcp: false,
            udp: true,
            ..self
        }
    }

    /// The h2 lane alone: the user's own h2 choice, and an HTTP upstream that
    /// carries TCP alone, so not one h3 candidate is built for it.
    pub(crate) fn h2_only(self) -> Policy {
        Policy {
            tcp: true,
            udp: false,
            ..self
        }
    }

    /// IPv4 alone: the assisted handshake hands its connection over on an IPv4
    /// gateway and refuses an IPv6 one.
    pub(crate) fn ipv4_only(self) -> Policy {
        Policy {
            ipv4: true,
            ipv6: false,
            prefer_v4: true,
            ..self
        }
    }

    /// endpoints.rs:58-107, step for step.
    pub(crate) fn permits(self, endpoint: SocketAddr, h3: bool) -> bool {
        if self.port == 0 || endpoint.port() != self.port {
            return false;
        }
        let third = match endpoint.ip() {
            IpAddr::V4(ip) if self.ipv4 => {
                let o = ip.octets();
                if o[..2] != [162, 159] {
                    return false;
                }
                // The .1 hosts serve ordinary HTTPS certificates over TCP rather
                // than the enrolled MASQUE key; H3 only.
                if !h3 && o[3] == 1 {
                    return false;
                }
                if h3 && !matches!(o[3], 1 | 2) {
                    return false;
                }
                u16::from(o[2])
            }
            IpAddr::V6(ip) if self.ipv6 => {
                let s = ip.segments();
                if s[..2] != [0x2606, 0x4700] {
                    return false;
                }
                if !h3 && s[3..] == [0u16, 0, 0, 0, 1] {
                    return false;
                }
                if h3 && (s[3..7] != [0u16, 0, 0, 0] || !matches!(s[7], 1 | 2)) {
                    return false;
                }
                match s[2] {
                    0x103 => 198,
                    0x104 => 199,
                    _ => return false,
                }
            }
            _ => return false,
        };
        let pool_matches = third == 199 || (self.pool == Pool::Free && third == 198);
        pool_matches && if h3 { self.udp } else { self.tcp }
    }

    fn prefixes(self) -> Vec<u8> {
        match self.pool {
            Pool::Free => vec![198, 199],
            Pool::Plus => vec![199],
        }
    }

    /// Fixed anycast hosts, never scanner guesses (endpoints.rs:119-146).
    /// Free: 8 (two prefixes, endings 1 and 2, each v4 and v6). Plus: 4.
    pub(crate) fn h3_candidates(self) -> Vec<SocketAddr> {
        let mut out = Vec::with_capacity(8);
        for third in self.prefixes() {
            for last in [1u8, 2] {
                let v4 = SocketAddr::new(Ipv4Addr::new(162, 159, third, last).into(), self.port);
                let v6 = SocketAddr::new(
                    Ipv6Addr::new(
                        0x2606,
                        0x4700,
                        if third == 198 { 0x103 } else { 0x104 },
                        0,
                        0,
                        0,
                        0,
                        u16::from(last),
                    )
                    .into(),
                    self.port,
                );
                for endpoint in [v4, v6] {
                    if self.permits(endpoint, true) {
                        out.push(endpoint);
                    }
                }
            }
        }
        out
    }

    /// 255 IPv4 hosts per prefix, not 256: host 1 is excluded (endpoints.rs:148-161).
    pub(crate) fn h2_v4_candidates(self) -> Vec<SocketAddr> {
        if !self.tcp || !self.ipv4 {
            return Vec::new();
        }
        let mut out = Vec::new();
        for third in self.prefixes() {
            for last in 0u16..=255 {
                let endpoint =
                    SocketAddr::new(Ipv4Addr::new(162, 159, third, last as u8).into(), self.port);
                if self.permits(endpoint, false) {
                    out.push(endpoint);
                }
            }
        }
        out
    }

    pub(crate) fn v6_prefixes(self) -> Vec<Ipv6Addr> {
        if self.port == 0 || !self.tcp || !self.ipv6 {
            return Vec::new();
        }
        self.prefixes()
            .into_iter()
            .map(|third| {
                Ipv6Addr::new(
                    0x2606,
                    0x4700,
                    if third == 198 { 0x103 } else { 0x104 },
                    0,
                    0,
                    0,
                    0,
                    0,
                )
            })
            .collect()
    }

    pub(crate) fn h3_count(self) -> usize {
        self.h3_candidates().len()
    }

    /// The whole H2 pool size without generating it.
    pub(crate) fn h2_count(self) -> usize {
        let v4 = self.h2_v4_candidates().len();
        let v6 = self.v6_prefixes().len() * H2_V6_PER_PREFIX;
        v4 + v6
    }
}

/// One candidate with the delay its family gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub endpoint: SocketAddr,
    pub delay_ms: u64,
}

fn shuffle(addresses: &mut [SocketAddr], rng: &mut dyn FnMut() -> u64) {
    for index in (1..addresses.len()).rev() {
        let choice = (rng() % (index as u64 + 1)) as usize;
        addresses.swap(index, choice);
    }
}

/// The H2 pool: every IPv4 host but .1, 256 IPv6 hosts per prefix (::2 seeded),
/// each family shuffled, then the known ending-2 hosts put back at the end so
/// `pop` hands them out first (endpoint_race.rs:420-484).
pub(crate) fn h2_candidates(
    policy: Policy,
    rng: &mut dyn FnMut() -> u64,
) -> Result<(Vec<SocketAddr>, Vec<SocketAddr>), String> {
    let mut ipv4 = policy.h2_v4_candidates();
    let mut ipv6 = Vec::new();
    for prefix in policy.v6_prefixes() {
        let mut addresses: HashSet<Ipv6Addr> = HashSet::with_capacity(H2_V6_PER_PREFIX);
        addresses.insert(Ipv6Addr::from(u128::from(prefix) | 2));
        for _ in 0..2048 {
            if addresses.len() == H2_V6_PER_PREFIX {
                break;
            }
            let random = ((rng() as u128) << 64) | rng() as u128;
            let suffix = random & ((1u128 << 80) - 1);
            let address = Ipv6Addr::from(u128::from(prefix) | suffix);
            if suffix != 0
                && policy.permits(SocketAddr::new(address.into(), policy.port), false)
            {
                addresses.insert(address);
            }
        }
        if addresses.len() != H2_V6_PER_PREFIX {
            return Err("automatic IPv6 candidate generation exhausted".to_owned());
        }
        ipv6.extend(
            addresses
                .into_iter()
                .map(|address| SocketAddr::new(address.into(), policy.port)),
        );
    }
    shuffle(&mut ipv4, rng);
    shuffle(&mut ipv6, rng);
    let seeds = Policy { udp: true, ..policy }.h3_candidates();
    for candidates in [&mut ipv4, &mut ipv6] {
        let known: Vec<SocketAddr> = seeds
            .iter()
            .copied()
            .filter(|endpoint| candidates.contains(endpoint))
            .collect();
        candidates.retain(|endpoint| !known.contains(endpoint));
        candidates.extend(known.into_iter().rev());
    }
    Ok((ipv4, ipv6))
}

/// H3 targets with the family delay: preferred family from zero, the other from
/// +250 ms (endpoint_race.rs:404-418).
pub(crate) fn h3_targets(policy: Policy) -> Vec<Target> {
    let prefer_v4 = policy.prefer_v4;
    let candidates = policy.h3_candidates();
    // The second family waits 250 ms only while the preferred family has
    // something to send: with none of it, the delay is dropped.
    let preferred_present = candidates
        .iter()
        .any(|endpoint| endpoint.is_ipv4() == prefer_v4);
    candidates
        .into_iter()
        .map(|endpoint| Target {
            endpoint,
            delay_ms: if !preferred_present || endpoint.is_ipv4() == prefer_v4 {
                0
            } else {
                FAMILY_DELAY_MS
            },
        })
        .collect()
}

/// Five per family while both remain, then fill from what is left; the second
/// family's delay disappears when the first family had nothing
/// (endpoint_race.rs:486-525).
pub(crate) fn next_h2_batch(
    preferred: &mut Vec<SocketAddr>,
    alternate: &mut Vec<SocketAddr>,
) -> Vec<Target> {
    let mut targets = Vec::with_capacity(H2_BATCH);
    let preferred_count = if alternate.is_empty() {
        H2_BATCH
    } else {
        H2_PER_FAMILY
    };
    for _ in 0..preferred_count {
        let Some(endpoint) = preferred.pop() else {
            break;
        };
        targets.push(Target {
            endpoint,
            delay_ms: 0,
        });
    }
    let alternate_delay = if targets.is_empty() {
        0
    } else {
        FAMILY_DELAY_MS
    };
    while targets.len() < H2_BATCH {
        let Some(endpoint) = alternate.pop() else {
            break;
        };
        targets.push(Target {
            endpoint,
            delay_ms: alternate_delay,
        });
    }
    while targets.len() < H2_BATCH {
        let Some(endpoint) = preferred.pop() else {
            break;
        };
        targets.push(Target {
            endpoint,
            delay_ms: 0,
        });
    }
    targets
}

pub(crate) struct Plan {
    pub h3: Vec<Target>,
    pub h2: VecDeque<Target>,
}

/// What narrows the fixed pool for one race: gateways the shape pins in front
/// of the race (`pinned`), whether the pool is skipped altogether (`only`),
/// addresses this race must not dial (`avoid`: an inner hop cannot use the
/// outer hop's own edge, and a pinned inner one is avoided by the outer race),
/// and the h2 lane's own dial override (`h2_pinned`: AETHER_MASQUE_H2_PEER,
/// where the h2 lane has that one endpoint alone).
#[derive(Clone, Copy, Default)]
pub(crate) struct Narrow<'a> {
    pub pinned: &'a [SocketAddr],
    pub only: bool,
    pub avoid: &'a [IpAddr],
    pub h2_pinned: &'a [SocketAddr],
}

/// targets() with the narrowing applied: pinned gateways first and never
/// delayed, the pooled candidates behind them, avoided addresses left out.
/// A pin is used exactly as given: the family and pool rules shape the pool,
/// and a gateway the user or the organization named is not filtered by them.
pub(crate) fn plan_for(
    policy: Policy,
    narrow: Narrow<'_>,
    rng: &mut dyn FnMut() -> u64,
) -> Result<Plan, String> {
    let mut pinned: Vec<SocketAddr> = Vec::new();
    for endpoint in narrow.pinned.iter().copied() {
        if !narrow.avoid.contains(&endpoint.ip()) && !pinned.contains(&endpoint) {
            pinned.push(endpoint);
        }
    }
    let mut h3 = Vec::new();
    if policy.udp {
        for endpoint in &pinned {
            h3.push(Target {
                endpoint: *endpoint,
                delay_ms: 0,
            });
        }
        if !narrow.only {
            for target in h3_targets(policy) {
                if !pinned.contains(&target.endpoint)
                    && !narrow.avoid.contains(&target.endpoint.ip())
                {
                    h3.push(target);
                }
            }
        }
    }
    if !h3.iter().any(|target| target.delay_ms == 0) {
        for target in &mut h3 {
            target.delay_ms = 0;
        }
    }
    let mut h2 = VecDeque::new();
    if policy.tcp {
        if narrow.h2_pinned.is_empty() {
            for endpoint in &pinned {
                h2.push_back(Target {
                    endpoint: *endpoint,
                    delay_ms: 0,
                });
            }
        }
        if !narrow.h2_pinned.is_empty() {
            // The h2 lane's dial override is the whole h2 lane: every pooled h2
            // candidate would dial that same address, so the pool is skipped.
            for endpoint in narrow.h2_pinned.iter().copied() {
                if !narrow.avoid.contains(&endpoint.ip()) && !h2.iter().any(|t| t.endpoint == endpoint)
                {
                    h2.push_back(Target {
                        endpoint,
                        delay_ms: 0,
                    });
                }
            }
        } else if !narrow.only {
            let (v4, v6) = h2_candidates(policy, rng)?;
            let (mut preferred, mut alternate) = if policy.prefer_v4 {
                (v4, v6)
            } else {
                (v6, v4)
            };
            for candidates in [&mut preferred, &mut alternate] {
                candidates.retain(|endpoint| {
                    !pinned.contains(endpoint) && !narrow.avoid.contains(&endpoint.ip())
                });
            }
            while !preferred.is_empty() || !alternate.is_empty() {
                h2.extend(next_h2_batch(&mut preferred, &mut alternate));
            }
        }
    }
    Ok(Plan { h3, h2 })
}

/// targets() of automatic.rs:66-106: H3 filtered to its carriers, all delays
/// dropped when the preferred family has no candidate, H2 batches queued.
pub(crate) fn plan(policy: Policy, rng: &mut dyn FnMut() -> u64) -> Result<Plan, String> {
    plan_for(policy, Narrow::default(), rng)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lane {
    H3 = 0,
    H2 = 1,
}

impl Lane {
    pub(crate) fn deadline_ms(self) -> u64 {
        match self {
            Lane::H3 => H3_DEADLINE_MS,
            Lane::H2 => H2_DEADLINE_MS,
        }
    }

    pub(crate) fn limit(self) -> usize {
        match self {
            Lane::H3 => H3_LIMIT,
            Lane::H2 => H2_LIMIT,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Lane::H3 => "h3",
            Lane::H2 => "h2",
        }
    }
}

impl std::fmt::Display for Lane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// Why one candidate did not come back ready. Pin rejection is evidence about a
/// candidate, not permission to change trust (endpoint_race.rs:41-46).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Closed,
    Timeout,
    PinMismatch,
    PathMtu,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    Exhausted,
    NetworkChanged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Admission {
    pub id: u64,
    pub lane: Lane,
    pub target: Target,
}

/// The candidate's deadline: after its family delay and after it holds a slot.
pub(crate) fn candidate_deadline_ms(admitted_at_ms: u64, target: &Target, lane: Lane) -> u64 {
    admitted_at_ms + target.delay_ms + lane.deadline_ms()
}

static NETWORK_GENERATION: AtomicU64 = AtomicU64::new(0);

/// A network change bumps this; a race started on the old generation ends with
/// an explicit error instead of continuing on a dead network
/// (automatic.rs:155-159, 285-297).
pub(crate) fn network_generation() -> u64 {
    NETWORK_GENERATION.load(Ordering::SeqCst)
}

pub(crate) fn note_network_change() -> u64 {
    NETWORK_GENERATION.fetch_add(1, Ordering::SeqCst) + 1
}

/// The sliding admission state machine of automatic.rs:108-330.
pub(crate) struct Race {
    h3: VecDeque<Target>,
    h2: VecDeque<Target>,
    h3_targets: Vec<Target>,
    h3_completed: bool,
    h3_restart: Option<u64>,
    h2_start: u64,
    in_flight: [usize; 2],
    next_carrier: usize,
    next_id: u64,
    generation: u64,
    pub terminal: Option<End>,
    pub winner: Option<u64>,
    pub pin_rejected: bool,
    pub path_mtu_rejected: bool,
    /// How many candidates came back failed, and how many of those failed by
    /// running out of time. `exhausted_failure` reports a timeout only when
    /// every failure of the round was one: a round that also saw a closed or
    /// unrelated failure is not "the handshake ran out of time".
    failed: usize,
    timed_out: usize,
}

impl Race {
    pub(crate) fn new(plan: Plan, generation: u64, now_ms: u64) -> Race {
        let h3_targets = plan.h3.clone();
        let h3: VecDeque<Target> = plan.h3.into_iter().collect();
        let h2_start = now_ms
            + if h3.is_empty() {
                0
            } else {
                LANE_GATE_MS
            };
        let h3_completed = h3.is_empty();
        Race {
            h3,
            h2: plan.h2,
            h3_targets,
            h3_completed,
            h3_restart: None,
            h2_start,
            in_flight: [0, 0],
            next_carrier: 0,
            next_id: 0,
            generation,
            terminal: None,
            winner: None,
            pin_rejected: false,
            path_mtu_rejected: false,
            failed: 0,
            timed_out: 0,
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn network_changed(&self, generation: u64) -> bool {
        generation != self.generation
    }

    pub(crate) fn terminate(&mut self, end: End) {
        if self.terminal.is_none() {
            self.terminal = Some(end);
        }
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.terminal.is_some() || self.winner.is_some()
    }

    pub(crate) fn total_in_flight(&self) -> usize {
        self.in_flight[0] + self.in_flight[1]
    }

    pub(crate) fn in_flight(&self, lane: Lane) -> usize {
        self.in_flight[lane as usize]
    }

    pub(crate) fn queued(&self) -> (usize, usize) {
        (self.h3.len(), self.h2.len())
    }

    /// The next timer the driver has to wake for: the H2 gate or the H3 re-entry.
    pub(crate) fn wake(&self, now_ms: u64) -> Option<u64> {
        [Some(self.h2_start), self.h3_restart]
            .into_iter()
            .flatten()
            .filter(|at| *at > now_ms)
            .min()
    }

    /// automatic.rs:161-172: end when nothing is left, re-enter H3 one second
    /// after its queue drained, only while H2 work remains.
    pub(crate) fn tick(&mut self, now_ms: u64) {
        if self.is_finished() {
            return;
        }
        if self.h3_completed && self.h2.is_empty() && self.in_flight[1] == 0 {
            self.terminal = Some(End::Exhausted);
            return;
        }
        if self.h3.is_empty() && self.in_flight[0] == 0 && !self.h3_targets.is_empty() {
            let restart = *self.h3_restart.get_or_insert(now_ms + H3_RETRY_MS);
            if now_ms >= restart {
                self.h3.extend(self.h3_targets.iter().copied());
                self.h3_restart = None;
            }
        }
    }

    /// automatic.rs:173-210: fill free slots up to the total cap, alternating
    /// between the lanes, never past a lane's own cap, and never opening H2
    /// before its gate — a fast H3 failure does not move the gate.
    pub(crate) fn admit(&mut self, now_ms: u64) -> Vec<Admission> {
        let mut out = Vec::new();
        if self.is_finished() {
            return out;
        }
        loop {
            if self.total_in_flight() >= TOTAL_LIMIT {
                break;
            }
            let ready = [
                !self.h3.is_empty() && self.in_flight[0] < H3_LIMIT,
                !self.h2.is_empty() && now_ms >= self.h2_start && self.in_flight[1] < H2_LIMIT,
            ];
            let lane = if ready[self.next_carrier] {
                self.next_carrier
            } else if ready[1 - self.next_carrier] {
                1 - self.next_carrier
            } else {
                break;
            };
            self.next_carrier = 1 - lane;
            let target = if lane == 0 {
                self.h3.pop_front()
            } else {
                self.h2.pop_front()
            };
            let Some(target) = target else {
                break;
            };
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            self.in_flight[lane] += 1;
            out.push(Admission {
                id,
                lane: if lane == 0 { Lane::H3 } else { Lane::H2 },
                target,
            });
        }
        out
    }

    /// A candidate came back. `failure` None means it returned a live
    /// connection: the first one wins and the race stops admitting
    /// (automatic.rs:298-311).
    pub(crate) fn complete(&mut self, id: u64, lane: Lane, failure: Option<Failure>) {
        let index = lane as usize;
        self.in_flight[index] = self.in_flight[index].saturating_sub(1);
        if lane == Lane::H3 && self.h3.is_empty() && self.in_flight[0] == 0 {
            self.h3_completed = true;
        }
        match failure {
            None => {
                if self.winner.is_none() {
                    self.winner = Some(id);
                }
            }
            Some(Failure::PinMismatch) => self.pin_rejected = true,
            Some(Failure::PathMtu) => self.path_mtu_rejected = true,
            Some(failure) => {
                self.failed = self.failed.saturating_add(1);
                if failure == Failure::Timeout {
                    self.timed_out = self.timed_out.saturating_add(1);
                }
            }
        }
    }

    /// What the drained race asks for: a pin rejection is retried once after
    /// one authenticated refresh, with a 60 s deadline.
    pub(crate) fn exhausted_failure(&self) -> Failure {
        if self.pin_rejected {
            Failure::PinMismatch
        } else if self.path_mtu_rejected {
            Failure::PathMtu
        } else if self.failed > 0 && self.timed_out == self.failed {
            Failure::Timeout
        } else {
            Failure::Closed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lcg(seed: u64) -> impl FnMut() -> u64 {
        let mut state = seed;
        move || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state >> 17
        }
    }

    fn ep(text: &str) -> SocketAddr {
        text.parse().expect("an address")
    }

    fn free(family: Family, h2_only: bool) -> Policy {
        Policy::new(Pool::Free, 443, family, h2_only)
    }

    fn plus(family: Family, h2_only: bool) -> Policy {
        Policy::new(Pool::Plus, 443, family, h2_only)
    }

    fn built(policy: Policy, seed: u64) -> Plan {
        let mut rng = lcg(seed);
        plan(policy, &mut rng).expect("a plan")
    }

    fn synthetic(h3: usize, h2: usize) -> Race {
        let target = Target {
            endpoint: ep("162.159.199.2:443"),
            delay_ms: 0,
        };
        Race::new(
            Plan {
                h3: vec![target; h3],
                h2: VecDeque::from(vec![target; h2]),
            },
            0,
            0,
        )
    }

    #[test]
    fn the_contract_numbers_are_the_references() {
        assert_eq!(TOTAL_LIMIT, 14);
        assert_eq!(H3_LIMIT, 8);
        assert_eq!(H2_LIMIT, 10);
        assert_eq!(LANE_GATE_MS, 250);
        assert_eq!(FAMILY_DELAY_MS, 250);
        assert_eq!(H3_DEADLINE_MS, 8_000);
        assert_eq!(H2_DEADLINE_MS, 2_000);
        assert_eq!(H3_RETRY_MS, 1_000);
        assert_eq!(H2_BATCH, 10);
        assert_eq!(H2_PER_FAMILY, 5);
        assert_eq!(H2_V6_PER_PREFIX, 256);
        assert_eq!(PIN_REFRESH_MS, 60_000);
        assert_eq!(H3_MIN_PATH_MTU, 1_280);
        // The total cap governs over both lane caps together.
        assert!(TOTAL_LIMIT > H3_LIMIT && TOTAL_LIMIT > H2_LIMIT);
        assert!(H3_LIMIT + H2_LIMIT > TOTAL_LIMIT);
    }

    #[test]
    fn h3_candidates_are_the_fixed_anycast_hosts() {
        let free_hosts = free(Family::Auto, false).h3_candidates();
        assert_eq!(free_hosts.len(), 8);
        for expected in [
            "162.159.198.1:443",
            "162.159.198.2:443",
            "162.159.199.1:443",
            "162.159.199.2:443",
            "[2606:4700:103::1]:443",
            "[2606:4700:103::2]:443",
            "[2606:4700:104::1]:443",
            "[2606:4700:104::2]:443",
        ] {
            assert!(free_hosts.contains(&ep(expected)), "{expected}");
        }
        let plus = plus(Family::Auto, false).h3_candidates();
        assert_eq!(plus.len(), 4);
        for expected in [
            "162.159.199.1:443",
            "162.159.199.2:443",
            "[2606:4700:104::1]:443",
            "[2606:4700:104::2]:443",
        ] {
            assert!(plus.contains(&ep(expected)), "{expected}");
        }
        assert!(!plus.iter().any(|endpoint| endpoint.to_string().contains("198")));
        // Port is the configured port, default 443.
        let custom = Policy::new(Pool::Free, 8443, Family::Auto, false);
        assert!(custom
            .h3_candidates()
            .iter()
            .all(|endpoint| endpoint.port() == 8443));
        assert_eq!(custom.h3_candidates()[0], ep("162.159.198.1:8443"));
        // An H2-only pick has no H3 lane at all.
        assert!(free(Family::Auto, true).h3_candidates().is_empty());
        assert!(free_hosts.len() == 8);
    }

    #[test]
    fn the_family_restriction_keeps_only_its_own_family() {
        let v4 = free(Family::V4Only, false).h3_candidates();
        assert_eq!(v4.len(), 4);
        assert!(v4.iter().all(|endpoint| endpoint.is_ipv4()));
        let v6 = free(Family::V6Only, false).h3_candidates();
        assert_eq!(v6.len(), 4);
        assert!(v6.iter().all(|endpoint| endpoint.is_ipv6()));
        assert!(free(Family::V4Only, false).v6_prefixes().is_empty());
        assert!(free(Family::V6Only, false).h2_v4_candidates().is_empty());
        assert_eq!(
            free(Family::V4Only, false).v6_prefixes(),
            Vec::<Ipv6Addr>::new()
        );
    }

    #[test]
    fn the_h2_ipv4_pool_is_255_hosts_per_prefix_host_one_excluded() {
        let v4 = free(Family::Auto, false).h2_v4_candidates();
        assert_eq!(v4.len(), 510);
        for third in [198u8, 199] {
            let in_prefix: Vec<&SocketAddr> = v4
                .iter()
                .filter(|endpoint| matches!(endpoint.ip(), IpAddr::V4(ip) if ip.octets()[2] == third))
                .collect();
            assert_eq!(in_prefix.len(), 255);
            assert!(!in_prefix.iter().any(|endpoint| endpoint.ip().to_string().ends_with(".1")));
            assert!(v4.contains(&ep(&format!("162.159.{third}.0:443"))));
            assert!(v4.contains(&ep(&format!("162.159.{third}.2:443"))));
            assert!(v4.contains(&ep(&format!("162.159.{third}.255:443"))));
            assert!(!v4.contains(&ep(&format!("162.159.{third}.1:443"))));
        }
        let plus = plus(Family::Auto, false).h2_v4_candidates();
        assert_eq!(plus.len(), 255);
        assert!(plus
            .iter()
            .all(|endpoint| endpoint.ip().to_string().starts_with("162.159.199.")));
    }

    #[test]
    fn the_h2_pool_sizes_are_the_references_own_count() {
        // The reference pool: Free 510 + 512 = 1022, Plus 255 + 256 = 511.
        // endpoints.rs:148-193 and its own test assert 1022.
        assert_eq!(free(Family::Auto, false).h2_count(), 1022);
        assert_eq!(free(Family::V4Only, false).h2_count(), 510);
        assert_eq!(free(Family::V6Only, false).h2_count(), 512);
        assert_eq!(plus(Family::Auto, false).h2_count(), 511);
        assert_eq!(plus(Family::V4Only, false).h2_count(), 255);
        assert_eq!(plus(Family::V6Only, false).h2_count(), 256);
        assert_eq!(free(Family::Auto, false).h3_count(), 8);
        assert_eq!(plus(Family::Auto, false).h3_count(), 4);
        assert_eq!(free(Family::Auto, true).h3_count(), 0);
        let h2_only = built(free(Family::Auto, true), 7);
        assert!(h2_only.h3.is_empty());
        assert_eq!(h2_only.h2.len(), 1022);
        let racing = built(free(Family::Auto, false), 7);
        assert_eq!(racing.h2.len(), 1022);
        assert_eq!(racing.h3.len(), 8);
    }

    #[test]
    fn the_h3_targets_carry_the_family_delay() {
        let auto = h3_targets(free(Family::Auto, false));
        let delays: Vec<u64> = auto.iter().map(|target| target.delay_ms).collect();
        // v4 second, v6 first (Auto prefers v6).
        assert_eq!(delays, vec![250, 0, 250, 0, 250, 0, 250, 0]);
        let prefer_v4 = h3_targets(free(Family::PreferV4, false));
        let delays: Vec<u64> = prefer_v4.iter().map(|target| target.delay_ms).collect();
        assert_eq!(delays, vec![0, 250, 0, 250, 0, 250, 0, 250]);
        let v4_only = h3_targets(free(Family::V4Only, false));
        assert!(v4_only.iter().all(|target| target.delay_ms == 0));
        assert!(v4_only.iter().all(|target| target.endpoint.is_ipv4()));
        assert!(v4_only.len() == 4);
    }

    #[test]
    fn a_missing_preferred_family_removes_the_second_family_delay() {
        let odd = Policy {
            pool: Pool::Free,
            port: 443,
            ipv4: false,
            ipv6: true,
            tcp: true,
            udp: true,
            prefer_v4: true,
        };
        let targets = h3_targets(odd);
        assert_eq!(targets.len(), 4);
        assert!(targets.iter().all(|target| target.delay_ms == 0));
        assert!(targets.iter().all(|target| target.endpoint.is_ipv6()));
        let planned = built(odd, 3);
        assert!(planned.h2.iter().take(10).all(|target| target.delay_ms == 0));
    }

    #[test]
    fn the_first_h2_batch_gives_five_preferred_five_second_family() {
        let batch = next_h2_batch(
            &mut vec![ep("162.159.198.10:443"), ep("162.159.198.11:443")],
            &mut vec![ep("[2606:4700:103::9]:443"), ep("[2606:4700:103::8]:443")],
        );
        assert_eq!(batch.len(), 4);
        // preferred first, its delay zero
        assert_eq!(batch[0].endpoint, ep("162.159.198.11:443"));
        assert_eq!(batch[0].delay_ms, 0);
        assert_eq!(batch[1].endpoint, ep("162.159.198.10:443"));
        assert_eq!(batch[1].delay_ms, 0);
        assert_eq!(batch[2].endpoint, ep("[2606:4700:103::8]:443"));
        assert_eq!(batch[2].delay_ms, FAMILY_DELAY_MS);

        // The reference's own shape: five zero, five at FAMILY_DELAY.
        let mut preferred: Vec<SocketAddr> = (0..6).map(|i| ep(&format!("162.159.198.{i}:443"))).collect();
        let mut alternate: Vec<SocketAddr> = (0..6)
            .map(|i| ep(&format!("[2606:4700:103::{i}]:443")))
            .collect();
        let batch = next_h2_batch(&mut preferred, &mut alternate);
        assert_eq!(batch.len(), 10);
        assert!(batch[..5].iter().all(|target| target.delay_ms == 0));
        assert!(batch[5..].iter().all(|target| target.delay_ms == FAMILY_DELAY_MS));
        assert_eq!(preferred.len(), 1);
        assert_eq!(alternate.len(), 1);
        // A lone family fills the batch with no delay at all.
        let mut only: Vec<SocketAddr> = (0..12).map(|i| ep(&format!("162.159.198.{i}:443"))).collect();
        let batch = next_h2_batch(&mut only, &mut Vec::new());
        assert_eq!(batch.len(), 10);
        assert!(batch.iter().all(|target| target.delay_ms == 0));
        // An empty preferred family hands the whole batch to the second at zero.
        let mut second: Vec<SocketAddr> = (0..10).map(|i| ep(&format!("[2606:4700:103::{i}]:443"))).collect();
        let batch = next_h2_batch(&mut Vec::new(), &mut second);
        assert_eq!(batch.len(), 10);
        assert!(batch.iter().all(|target| target.delay_ms == 0));
    }

    #[test]
    fn the_known_ending_two_hosts_lead_each_family() {
        let plan = built(free(Family::Auto, false), 11);
        let first: Vec<SocketAddr> = plan.h2.iter().take(10).map(|t| t.endpoint).collect();
        // The batch is five preferred (IPv6) then five second family (IPv4);
        // the known ending-2 host of each family leads its own five.
        assert_eq!(first[0], ep("[2606:4700:103::2]:443"));
        assert_eq!(first[1], ep("[2606:4700:104::2]:443"));
        assert_eq!(first[5], ep("162.159.198.2:443"));
        assert_eq!(first[6], ep("162.159.199.2:443"));
        assert!(first[5].is_ipv4());
        assert_eq!(plan.h2[0].delay_ms, 0);
        assert_eq!(plan.h2[5].delay_ms, FAMILY_DELAY_MS);

        let plan = built(plus(Family::Auto, false), 11);
        let first: Vec<SocketAddr> = plan.h2.iter().take(10).map(|t| t.endpoint).collect();
        assert_eq!(first[0], ep("[2606:4700:104::2]:443"));
        assert_eq!(first[5], ep("162.159.199.2:443"));

        let v4 = built(free(Family::V4Only, false), 5);
        let first: Vec<SocketAddr> = v4.h2.iter().take(4).map(|t| t.endpoint).collect();
        assert_eq!(first[0], ep("162.159.198.2:443"));
        assert_eq!(first[1], ep("162.159.199.2:443"));
    }

    #[test]
    fn the_pool_is_shuffled_per_run_not_a_fixed_point() {
        let a = built(free(Family::Auto, false), 1);
        let b = built(free(Family::Auto, false), 2);
        let a: Vec<SocketAddr> = a.h2.iter().skip(4).map(|t| t.endpoint).collect();
        let b: Vec<SocketAddr> = b.h2.iter().skip(4).map(|t| t.endpoint).collect();
        assert_ne!(a, b, "two runs must not walk the pool in the same order");
        assert_eq!(a.len(), b.len());
        let mut sorted = a.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 1022 - 4, "no duplicates, known hosts excluded");
    }

    #[test]
    fn h3_starts_at_zero_and_h2_opens_at_250ms() {
        let mut race = Race::new(built(free(Family::Auto, false), 9), 0, 0);
        let first = race.admit(0);
        assert_eq!(first.len(), 8);
        assert!(first.iter().all(|admission| admission.lane == Lane::H3));
        // Auto prefers IPv6: the preferred family starts at zero, IPv4 follows
        // 250 ms behind it.
        for admission in &first {
            let expected = if admission.target.endpoint.is_ipv6() {
                0
            } else {
                FAMILY_DELAY_MS
            };
            assert_eq!(admission.target.delay_ms, expected);
        }
        assert_eq!(race.total_in_flight(), 8);
        assert!(race.admit(249).is_empty());
        let at_gate = race.admit(250);
        assert_eq!(at_gate.len(), 6);
        assert!(at_gate.iter().all(|admission| admission.lane == Lane::H2));
        assert_eq!(race.total_in_flight(), 14);
        assert_eq!(race.in_flight(Lane::H3), 8);
        assert_eq!(race.in_flight(Lane::H2), 6);
        assert!(race.admit(250).is_empty(), "the total cap governs");
    }

    #[test]
    fn a_fast_h3_failure_does_not_move_the_h2_gate() {
        let mut race = Race::new(built(free(Family::Auto, false), 4), 0, 0);
        let first = race.admit(0);
        assert_eq!(first.len(), 8);
        race.tick(0);
        for admission in first {
            race.complete(admission.id, admission.lane, Some(Failure::Other));
        }
        race.tick(10);
        assert!(race.admit(10).is_empty());
        assert!(race.admit(249).is_empty());
        let at_gate = race.admit(250);
        assert_eq!(at_gate.len(), 10);
        assert!(at_gate.iter().all(|admission| admission.lane == Lane::H2));
    }

    #[test]
    fn no_h3_candidate_starts_h2_at_zero() {
        let mut race = Race::new(built(free(Family::Auto, true), 4), 0, 0);
        assert!(race.queued().0 == 0);
        assert_eq!(race.wake(0), None);
        let first = race.admit(0);
        assert_eq!(first.len(), 10);
        assert!(first.iter().all(|admission| admission.lane == Lane::H2));
        assert_eq!(
            first.iter().filter(|a| a.target.delay_ms == 0).count(),
            5
        );
        assert_eq!(
            first.iter().filter(|a| a.target.delay_ms == FAMILY_DELAY_MS).count(),
            5
        );
    }

    #[test]
    fn the_second_family_of_the_first_h2_batch_arrives_500ms_after_zero() {
        let batch = next_h2_batch(
            &mut (0..6)
                .map(|i| ep(&format!("[2606:4700:104::{i}]:443")))
                .collect::<Vec<_>>(),
            &mut (0..6)
                .map(|i| ep(&format!("162.159.199.{i}:443")))
                .collect::<Vec<_>>(),
        );
        assert_eq!(batch[0].delay_ms, 0);
        assert_eq!(batch[5].delay_ms, FAMILY_DELAY_MS);
        assert_eq!(LANE_GATE_MS + batch[5].delay_ms, 500);
    }

    #[test]
    fn the_total_cap_governs_both_lane_caps() {
        let mut race = synthetic(20, 6);
        let admissions = race.admit(250);
        assert_eq!(admissions.len(), 14);
        assert_eq!(race.in_flight(Lane::H3), 8);
        assert_eq!(race.in_flight(Lane::H2), 6);
        assert!(race.admit(250).is_empty());
        assert_eq!(race.total_in_flight(), TOTAL_LIMIT);
    }

    #[test]
    fn each_lane_keeps_its_own_cap() {
        let mut h3 = synthetic(20, 0);
        assert_eq!(h3.admit(0).len(), 8);
        assert_eq!(h3.in_flight(Lane::H3), H3_LIMIT);
        assert!(h3.admit(0).is_empty());
        let mut h2 = synthetic(0, 20);
        assert_eq!(h2.admit(0).len(), 10);
        assert_eq!(h2.in_flight(Lane::H2), H2_LIMIT);
        assert!(h2.admit(0).is_empty());
    }

    #[test]
    fn admission_slides_one_in_turn_between_the_lanes() {
        let mut race = synthetic(20, 20);
        let admissions = race.admit(250);
        assert_eq!(admissions.len(), 14);
        let lanes: Vec<Lane> = admissions.iter().map(|a| a.lane).collect();
        for (index, lane) in lanes.iter().enumerate() {
            assert_eq!(*lane, if index % 2 == 0 { Lane::H3 } else { Lane::H2 });
        }
        assert_eq!(race.in_flight(Lane::H3), 7);
        assert_eq!(race.in_flight(Lane::H2), 7);
        // One slot frees in H2; the next admission is the lane whose turn it is.
        race.complete(admissions[1].id, Lane::H2, Some(Failure::Other));
        let more = race.admit(250);
        assert_eq!(more.len(), 1);
        assert_eq!(more[0].lane, Lane::H3);
    }

    #[test]
    fn the_h2_batch_is_a_queue_unit_not_a_barrier() {
        let mut race = synthetic(0, 20);
        let first = race.admit(0);
        assert_eq!(first.len(), 10);
        // Completing one candidate frees one slot right away, not a batch.
        race.complete(first[0].id, Lane::H2, Some(Failure::Other));
        let more = race.admit(0);
        assert_eq!(more.len(), 1);
        assert_eq!(more[0].lane, Lane::H2);
        assert_eq!(race.total_in_flight(), 10);
    }

    #[test]
    fn the_h3_batch_reenters_every_second_only_while_h2_remains() {
        let mut race = Race::new(built(free(Family::Auto, false), 6), 0, 0);
        let first = race.admit(0);
        assert_eq!(first.len(), 8);
        race.tick(0);
        for admission in first {
            race.complete(admission.id, admission.lane, Some(Failure::Other));
        }
        race.tick(0);
        assert_eq!(race.wake(0), Some(250));
        race.tick(250);
        let h2 = race.admit(250);
        assert_eq!(h2.len(), 10);
        assert_eq!(race.wake(250), Some(1_000));
        race.tick(999);
        assert_eq!(race.queued().0, 0);
        assert!(race.admit(999).is_empty());
        race.tick(1_000);
        assert_eq!(race.queued().0, 8, "the H3 batch is back");
        let again = race.admit(1_000);
        assert_eq!(again.len(), 4);
        assert!(again.iter().all(|admission| admission.lane == Lane::H3));
        assert_eq!(race.total_in_flight(), 14);
        // Drain H2 completely: the race ends and H3 stops re-entering.
        for admission in h2.into_iter().chain(again) {
            race.complete(admission.id, admission.lane, Some(Failure::Other));
        }
        let mut rounds = 0;
        loop {
            let admissions = race.admit(1_000);
            for admission in &admissions {
                race.complete(admission.id, admission.lane, Some(Failure::Other));
            }
            race.tick(1_000);
            if race.terminal.is_some() {
                break;
            }
            rounds += 1;
            assert!(rounds < 400, "the race must drain");
        }
        assert_eq!(race.terminal, Some(End::Exhausted));
        assert!(race.admit(1_000).is_empty());
        race.tick(9_000);
        assert!(race.admit(9_000).is_empty(), "no H3 re-entry after the end");
    }

    #[test]
    fn the_h3_restart_is_cancelled_when_h2_has_drained() {
        let mut race = synthetic(4, 0);
        let first = race.admit(0);
        assert_eq!(first.len(), 4);
        race.tick(0);
        for admission in first {
            race.complete(admission.id, admission.lane, Some(Failure::Other));
        }
        race.tick(0);
        assert_eq!(race.terminal, Some(End::Exhausted));
        assert!(race.admit(0).is_empty());
        race.tick(9_000);
        assert!(race.admit(9_000).is_empty());
    }

    #[test]
    fn the_deadline_starts_after_the_family_delay_and_the_slot() {
        let target = Target {
            endpoint: ep("162.159.199.2:443"),
            delay_ms: FAMILY_DELAY_MS,
        };
        assert_eq!(
            candidate_deadline_ms(1_000, &target, Lane::H3),
            1_000 + 250 + 8_000
        );
        assert_eq!(
            candidate_deadline_ms(1_000, &target, Lane::H2),
            1_000 + 250 + 2_000
        );
        let immediate = Target {
            endpoint: ep("162.159.199.2:443"),
            delay_ms: 0,
        };
        assert_eq!(candidate_deadline_ms(1_000, &immediate, Lane::H2), 3_000);
        assert_eq!(candidate_deadline_ms(0, &immediate, Lane::H3), 8_000);
        assert_eq!(Lane::H3.deadline_ms(), 8_000);
        assert_eq!(Lane::H2.deadline_ms(), 2_000);
        assert_eq!(Lane::H3.limit(), 8);
        assert_eq!(Lane::H2.limit(), 10);
    }

    #[test]
    fn the_first_ready_candidate_wins_and_nothing_else_is_admitted() {
        let mut race = synthetic(4, 4);
        let first = race.admit(0);
        assert_eq!(first.len(), 4, "h3 only before the gate");
        let admissions = race.admit(LANE_GATE_MS);
        assert_eq!(admissions.len(), 4, "h2 opens at its gate");
        race.complete(admissions[3].id, admissions[3].lane, None);
        assert_eq!(race.winner, Some(admissions[3].id));
        assert!(race.is_finished());
        assert!(race.admit(0).is_empty());
        race.complete(admissions[0].id, admissions[0].lane, None);
        assert_eq!(race.winner, Some(admissions[3].id));
    }

    #[test]
    fn a_pin_mismatch_rejects_only_that_candidate() {
        let mut race = synthetic(4, 0);
        let admissions = race.admit(0);
        race.complete(admissions[0].id, Lane::H3, Some(Failure::PinMismatch));
        assert!(race.pin_rejected);
        assert_eq!(race.terminal, None);
        assert_eq!(race.winner, None);
        race.complete(admissions[1].id, Lane::H3, None);
        assert_eq!(race.winner, Some(admissions[1].id));
    }

    #[test]
    fn a_drained_race_with_a_pin_rejection_asks_for_one_refresh() {
        let mut race = synthetic(2, 0);
        let admissions = race.admit(0);
        race.tick(0);
        race.complete(admissions[0].id, Lane::H3, Some(Failure::PinMismatch));
        race.complete(admissions[1].id, Lane::H3, Some(Failure::Other));
        race.tick(0);
        assert_eq!(race.terminal, Some(End::Exhausted));
        assert_eq!(race.exhausted_failure(), Failure::PinMismatch);
        assert_eq!(PIN_REFRESH_MS, 60_000);
    }

    #[test]
    fn a_round_whose_every_failure_ran_out_of_time_reports_the_timeout() {
        let mut race = synthetic(2, 0);
        let admissions = race.admit(0);
        race.tick(0);
        race.complete(admissions[0].id, Lane::H3, Some(Failure::Timeout));
        race.complete(admissions[1].id, Lane::H3, Some(Failure::Timeout));
        race.tick(0);
        assert_eq!(race.terminal, Some(End::Exhausted));
        assert_eq!(race.exhausted_failure(), Failure::Timeout);
    }

    #[test]
    fn a_round_with_one_unrelated_failure_is_not_a_timeout() {
        let mut race = synthetic(2, 0);
        let admissions = race.admit(0);
        race.tick(0);
        race.complete(admissions[0].id, Lane::H3, Some(Failure::Timeout));
        race.complete(admissions[1].id, Lane::H3, Some(Failure::Other));
        race.tick(0);
        assert_eq!(race.exhausted_failure(), Failure::Closed);
    }

    #[test]
    fn a_round_with_no_failure_recorded_stays_closed() {
        let race = synthetic(2, 0);
        assert_eq!(race.exhausted_failure(), Failure::Closed);
    }

    #[test]
    fn an_undersized_path_loser_keeps_the_race_going() {
        let mut race = synthetic(2, 0);
        let admissions = race.admit(0);
        race.tick(0);
        race.complete(admissions[0].id, Lane::H3, Some(Failure::PathMtu));
        assert!(race.path_mtu_rejected);
        assert_eq!(race.terminal, None);
        assert_eq!(race.winner, None);
        race.complete(admissions[1].id, Lane::H3, Some(Failure::Other));
        race.tick(0);
        assert_eq!(race.terminal, Some(End::Exhausted));
        assert_eq!(race.exhausted_failure(), Failure::PathMtu);
    }

    #[test]
    fn a_network_change_ends_the_race_on_its_own_generation() {
        let mut race = synthetic(4, 4);
        let bumped = note_network_change();
        assert!(bumped > 0);
        assert!(race.network_changed(bumped));
        assert!(!race.network_changed(race.generation()));
        race.terminate(End::NetworkChanged);
        assert_eq!(race.terminal, Some(End::NetworkChanged));
        assert!(race.admit(0).is_empty());
        assert!(race.is_finished());
    }

    #[test]
    fn the_family_choice_maps_the_way_the_reference_reads_it() {
        assert_eq!(Family::parse("both"), Family::Auto);
        assert_eq!(Family::parse("v6"), Family::V6Only);
        assert_eq!(Family::parse("v4"), Family::V4Only);
        assert_eq!(Family::parse("prefer-v4"), Family::PreferV4);
        assert_eq!(Family::parse(""), Family::V4Only);
        assert_eq!(Family::Auto.prefer_v4(), false);
        assert_eq!(Family::Auto.ipv4(), true);
        assert_eq!(Family::Auto.ipv6(), true);
        assert_eq!(Family::PreferV4.prefer_v4(), true);
        assert_eq!(Family::PreferV4.ipv6(), true);
        assert_eq!(Family::V4Only.prefer_v4(), true);
        assert_eq!(Family::V4Only.ipv6(), false);
        assert_eq!(Family::V6Only.prefer_v4(), false);
        assert_eq!(Family::V6Only.ipv4(), false);

        let free_auto = free(Family::Auto, false);
        assert_eq!(
            free_auto,
            Policy {
                pool: Pool::Free,
                port: 443,
                ipv4: true,
                ipv6: true,
                tcp: true,
                udp: true,
                prefer_v4: false,
            }
        );
        let only_h2 = free(Family::Auto, true);
        assert_eq!((only_h2.tcp, only_h2.udp), (true, false));
    }

    #[test]
    fn the_h2_only_race_never_waits_on_an_h3_gate() {
        let mut race = Race::new(built(free(Family::Auto, true), 2), 3, 0);
        assert_eq!(race.generation(), 3);
        assert_eq!(race.wake(0), None);
        let admissions = race.admit(0);
        assert_eq!(admissions.len(), 10);
        assert!(admissions.iter().all(|a| a.lane == Lane::H2));
        for admission in &admissions[..2] {
            race.complete(admission.id, Lane::H2, Some(Failure::Other));
        }
        let more = race.admit(0);
        assert_eq!(more.len(), 2);
        assert_eq!(race.total_in_flight(), 10);
    }

    #[test]
    fn the_port_zero_policy_permits_nothing() {
        let zero = Policy::new(Pool::Free, 0, Family::Auto, false);
        assert!(zero.h3_candidates().is_empty());
        assert!(zero.h2_v4_candidates().is_empty());
        assert_eq!(zero.h2_count(), 0);
        let eight = Policy::new(Pool::Free, 8443, Family::Auto, false);
        assert!(eight.permits(ep("162.159.199.2:8443"), true));
        assert!(!eight.permits(ep("162.159.199.2:443"), true));
        assert!(!eight.permits(ep("162.159.199.1:8443"), false));
        assert!(eight.permits(ep("162.159.199.1:8443"), true));
    }

    /// A pinned gateway is the whole race: both lanes, that one endpoint, no
    /// pool behind it — and it is used exactly as given, even outside the pool.
    #[test]
    fn a_pinned_gateway_is_raced_alone_on_both_lanes() {
        let pinned = [ep("203.0.113.7:8443")];
        let mut rng = lcg(11);
        let plan = plan_for(
            free(Family::Auto, false),
            Narrow {
                pinned: &pinned,
                only: true,
                avoid: &[],
                h2_pinned: &[],
            },
            &mut rng,
        )
        .expect("a plan");

        assert_eq!(plan.h3.len(), 1, "one pinned h3 candidate, no pool");
        assert_eq!(plan.h3[0].endpoint, pinned[0]);
        assert_eq!(plan.h3[0].delay_ms, 0);
        assert_eq!(plan.h2.len(), 1, "one pinned h2 candidate, no pool");
        assert_eq!(plan.h2[0].endpoint, pinned[0]);
        assert_eq!(plan.h2[0].delay_ms, 0);
    }

    /// The pool behind a pin keeps every number it has without one: 14 in
    /// flight, 8 h3, 10 h2, the h2 lane gated, the pinned gateway from zero.
    #[test]
    fn the_pool_behind_a_pin_keeps_the_same_race() {
        let pinned = [ep("162.159.199.2:443")];
        let mut rng = lcg(12);
        let plan = plan_for(
            free(Family::Auto, false),
            Narrow {
                pinned: &pinned,
                only: false,
                avoid: &[],
                h2_pinned: &[],
            },
            &mut rng,
        )
        .expect("a plan");

        assert_eq!(plan.h3.len(), 8, "the pinned one is not added twice");
        assert_eq!(plan.h3[0].endpoint, pinned[0], "the pin is first");
        assert_eq!(plan.h3[0].delay_ms, 0);
        assert_eq!(plan.h2.len(), 1022, "the whole free pool is still queued");
        assert_eq!(plan.h2[0].endpoint, pinned[0], "the pin is first here too");

        let mut race = Race::new(plan, 0, 0);
        let admissions = race.admit(0);
        assert_eq!(admissions.len(), 8, "h3 fills its eight slots at zero");
        assert!(admissions.iter().any(|a| a.target.endpoint == pinned[0]));
        assert_eq!(
            race.admit(0).len(),
            0,
            "the h2 gate is 250 ms away and h3 is full"
        );
        assert_eq!(race.wake(0), Some(LANE_GATE_MS));
    }

    /// The organization's endpoint is raced first, alone; the pool is the
    /// second round and is never raced as one with it.
    #[test]
    fn an_assigned_endpoint_is_its_own_round_before_the_pool() {
        let assigned = [ep("203.0.113.9:443")];
        let mut rng = lcg(13);
        let alone = plan_for(
            free(Family::Auto, false),
            Narrow {
                pinned: &assigned,
                only: true,
                avoid: &[],
                h2_pinned: &[],
            },
            &mut rng,
        )
        .expect("a plan");
        assert_eq!(alone.h3.len(), 1);
        assert_eq!(alone.h2.len(), 1);
        assert_eq!(alone.h2[0].endpoint, assigned[0]);
    }

    /// An avoided address is in neither lane: the inner hop of MASQUE over
    /// MASQUE never dials the edge that carries the outer one.
    #[test]
    fn an_avoided_address_is_in_no_lane() {
        let outer = ep("162.159.199.2:443");
        let avoid = [outer.ip()];
        let mut rng = lcg(14);
        let plan = plan_for(
            free(Family::Auto, false),
            Narrow {
                pinned: &[outer],
                only: false,
                avoid: &avoid,
                h2_pinned: &[],
            },
            &mut rng,
        )
        .expect("a plan");

        assert!(plan.h3.iter().all(|target| target.endpoint.ip() != outer.ip()));
        assert!(plan.h2.iter().all(|target| target.endpoint.ip() != outer.ip()));
        assert_eq!(plan.h3.len(), 7, "the avoided seed leaves seven");
        assert_eq!(plan.h2.len(), 1021, "and 1021 of the free pool");
    }

    /// The h3 pin: the h3 lane alone, no h2 candidate built at all — the shape
    /// the assisted handshake keeps, on IPv4 alone.
    #[test]
    fn the_h3_pin_builds_the_h3_lane_alone() {
        let policy = free(Family::Auto, false).h3_only().ipv4_only();
        assert!(policy.udp && !policy.tcp);
        assert!(policy.ipv4 && !policy.ipv6 && policy.prefer_v4);
        let mut rng = lcg(15);
        let plan = plan(policy, &mut rng).expect("a plan");
        assert_eq!(plan.h3.len(), 4, "two prefixes, two endings, IPv4 alone");
        assert!(plan.h2.is_empty(), "not one h2 candidate exists");

        let mut race = Race::new(plan, 0, 0);
        let admissions = race.admit(0);
        assert_eq!(admissions.len(), 4);
        assert!(admissions.iter().all(|a| a.lane == Lane::H3));
        // The h2 gate is still a timer of the race, and it admits nothing: the
        // h2 queue is empty and the h3 lane has no candidate left to re-enter.
        assert_eq!(race.wake(0), Some(LANE_GATE_MS));
        assert!(
            race.admit(LANE_GATE_MS).is_empty(),
            "the gate admits nothing when not one h2 candidate exists"
        );
    }

    /// An HTTP upstream carries TCP alone: the h2 lane alone, whatever the
    /// stored rows say.
    #[test]
    fn the_h2_only_shape_builds_the_h2_lane_alone() {
        let policy = free(Family::Auto, false).h2_only();
        assert!(policy.tcp && !policy.udp);
        let mut rng = lcg(16);
        let plan = plan(policy, &mut rng).expect("a plan");
        assert!(plan.h3.is_empty(), "not one h3 candidate exists");
        assert_eq!(plan.h2.len(), 1022, "the whole free pool is queued for h2");
    }

    /// The h2 dial override (AETHER_MASQUE_H2_PEER) is the whole h2 lane: one
    /// candidate on that endpoint, while the h3 lane still races the pool.
    #[test]
    fn the_h2_dial_override_is_the_whole_h2_lane() {
        let dialled = [ep("203.0.113.20:443")];
        let mut rng = lcg(17);
        let plan = plan_for(
            free(Family::Auto, false),
            Narrow {
                pinned: &[],
                only: false,
                avoid: &[],
                h2_pinned: &dialled,
            },
            &mut rng,
        )
        .expect("a plan");

        assert_eq!(plan.h3.len(), 8, "the h3 lane keeps its own pool");
        assert_eq!(plan.h2.len(), 1, "the h2 lane is the override alone");
        assert_eq!(plan.h2[0].endpoint, dialled[0]);
        assert_eq!(plan.h2[0].delay_ms, 0);
    }
}
