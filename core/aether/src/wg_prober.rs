use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::stream::StreamExt;
use rand::RngExt;

use crate::aethernoize::AetherNoizeConfig;
use crate::error::{AetherError, Result};
use crate::prober::IpScan;
use crate::wireguard;

#[derive(Debug, Clone, Copy)]
pub struct WgProbeResult {
    pub ip: IpAddr,
    pub port: u16,
    pub rtt: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WgScanMode {
    Turbo,
    Balanced,
    Thorough,
    Verified,
    Ironclad,
}

impl WgScanMode {
    pub fn parse(s: &str) -> WgScanMode {
        match s.trim().to_lowercase().as_str() {
            "turbo" | "fast" => WgScanMode::Turbo,
            "thorough" | "deep" | "pro" => WgScanMode::Thorough,
            "verified" | "proven" | "stealth" | "quiet" => WgScanMode::Verified,
            "ironclad" | "real" | "verify" | "guaranteed" => WgScanMode::Ironclad,
            _ => WgScanMode::Balanced,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            WgScanMode::Turbo => "turbo",
            WgScanMode::Balanced => "balanced",
            WgScanMode::Thorough => "thorough",
            WgScanMode::Verified => "verified",
            WgScanMode::Ironclad => "ironclad",
        }
    }

    fn strategy(&self) -> WgStrategy {
        match self {
            WgScanMode::Turbo => WgStrategy {
                concurrency: 12,
                per_probe_timeout: Duration::from_millis(5000),
                overall_deadline: Duration::from_secs(30),
                quiet_after_first: Duration::from_secs(0),
                target_successes: 1,
                early_exit_first: true,
                full_subnet: false,
                sample_per_cidr: 40,
                pool_port_waves: 1,
            },
            WgScanMode::Balanced => WgStrategy {
                concurrency: 8,
                per_probe_timeout: Duration::from_millis(7000),
                overall_deadline: Duration::from_secs(80),
                quiet_after_first: Duration::from_secs(12),
                target_successes: 5,
                early_exit_first: false,
                full_subnet: false,
                sample_per_cidr: 120,
                pool_port_waves: 3,
            },
            WgScanMode::Thorough => WgStrategy {
                concurrency: 10,
                per_probe_timeout: Duration::from_millis(9000),
                overall_deadline: Duration::from_secs(250),
                quiet_after_first: Duration::from_secs(25),
                target_successes: 0,
                early_exit_first: false,
                full_subnet: true,
                sample_per_cidr: 0,
                pool_port_waves: 4,
            },
            WgScanMode::Verified => WgStrategy {
                concurrency: 10,
                per_probe_timeout: Duration::from_millis(5000),
                overall_deadline: Duration::from_secs(60),
                quiet_after_first: Duration::from_secs(8),
                target_successes: 6,
                early_exit_first: false,
                full_subnet: false,
                sample_per_cidr: 48,
                pool_port_waves: 4,
            },
            WgScanMode::Ironclad => WgStrategy {
                concurrency: 4,
                per_probe_timeout: Duration::from_millis(15000),
                overall_deadline: Duration::from_secs(180),
                quiet_after_first: Duration::from_secs(15),
                target_successes: 3,
                early_exit_first: false,
                full_subnet: false,
                sample_per_cidr: 120,
                pool_port_waves: 3,
            },
        }
    }
}

const WG_IRONCLAD_TCPING_TIMEOUT: Duration = Duration::from_secs(10);

struct WgStrategy {
    concurrency: usize,
    per_probe_timeout: Duration,
    overall_deadline: Duration,
    quiet_after_first: Duration,
    target_successes: usize,
    early_exit_first: bool,
    full_subnet: bool,
    sample_per_cidr: usize,
    pool_port_waves: usize,
}

#[derive(Clone)]
pub struct WgProbe {
    pub private_key: Arc<[u8; 32]>,
    pub peer_public_key: Arc<[u8; 32]>,
    pub client_id: [u8; 3],
    pub local_ipv4: Ipv4Addr,
    pub aethernoize: AetherNoizeConfig,
    pub ports: Vec<u16>,
    pub ip: IpScan,
    pub excluded: HashSet<SocketAddr>,
}

pub async fn hunt_best_wg_endpoint(probe: &WgProbe, mode: WgScanMode) -> Result<WgProbeResult> {
    hunt_wg_endpoints(probe, mode, 1)
        .await?
        .into_iter()
        .next()
        .ok_or(AetherError::NoCleanEndpoint)
}

/// The WireGuard / warp-in-warp endpoint race.
///
/// Both families are always in the plan, in the candidate order the scan
/// builds. At most fourteen are on the wire at once, the second family opens
/// 250 ms behind the first, each candidate gets seven seconds and the whole
/// race eighty. A candidate wins only when its handshake *and* data plane
/// answered; every other candidate is cancelled and its session closed.
pub async fn race_wg_endpoint(probe: &WgProbe, mode: WgScanMode) -> Result<WgProbeResult> {
    use crate::wg_race;

    let st = mode.strategy();
    let timeout = st.per_probe_timeout;
    let mut effective_ip = probe.ip;
    if probe.ip.want_v6() && !crate::prober::host_has_ipv6().await {
        if probe.ip.want_v4() {
            log::warn!("[-] host has no IPv6 route; racing the IPv4 family alone");
            effective_ip = IpScan::V4;
        } else {
            log::warn!("[-] host has no IPv6 route; the IPv6 family needs native IPv6");
            return Err(AetherError::NoCleanEndpoint);
        }
    }
    let candidates = build_wg_candidates(&st, &probe.ports, effective_ip, &probe.excluded);
    let plan: Vec<SocketAddr> = candidates
        .iter()
        .map(|(ip, port)| SocketAddr::new(*ip, *port))
        .collect();
    let (first, second) = wg_race::split(&plan);
    log::info!(
        "[*] wireguard race mode={} ip={} candidates={} (v6 {} / v4 {}) concurrency={} per_candidate={:?} budget={:?}",
        mode.label(),
        effective_ip.label(),
        plan.len(),
        first.len(),
        second.len(),
        wg_race::TOTAL_LIMIT,
        timeout,
        std::time::Duration::from_millis(wg_race::BUDGET_MS),
    );
    if plan.is_empty() {
        return Err(AetherError::NoCleanEndpoint);
    }

    let ironclad = mode == WgScanMode::Ironclad;
    let started = Instant::now();
    let mut race = wg_race::Race::new(first, second, 0);
    let mut tasks: tokio::task::JoinSet<(u64, Option<(WgProbeResult, Option<wireguard::EstablishedSession>)>)> =
        tokio::task::JoinSet::new();
    let mut won: Option<(WgProbeResult, Option<wireguard::EstablishedSession>)> = None;

    loop {
        let now = started.elapsed().as_millis() as u64;
        for admission in race.admit(now) {
            log::info!(
                "[*] race candidate {} admitted at {} ({} family)",
                admission.id,
                admission.target,
                admission.family.label()
            );
            let probe = (*probe).clone();
            let budget = std::time::Duration::from_millis(admission.deadline_ms - now);
            let deadline = timeout.min(budget);
            tasks.spawn(async move {
                let result = verify_race_candidate(&probe, admission.target, deadline, ironclad).await;
                (admission.id, result)
            });
        }
        if race.is_finished() {
            break;
        }
        let wake = race.wake(now);
        let joined = match wake {
            Some(at) => {
                let delay = std::time::Duration::from_millis(at.saturating_sub(now).max(1));
                tokio::select! {
                    biased;
                    joined = tasks.join_next() => Some(joined),
                    _ = tokio::time::sleep(delay) => None,
                }
            }
            None => Some(tasks.join_next().await),
        };
        let joined = match joined {
            Some(Some(joined)) => joined,
            _ => {
                // A task that ended abnormally leaks its slot; with nothing on
                // the wire and nothing to wake for, the race is over.
                let now = started.elapsed().as_millis() as u64;
                if tasks.is_empty() && race.wake(now).is_none() && !race.is_finished() {
                    race.terminate(wg_race::End::Exhausted);
                    break;
                }
                continue;
            }
        };
        match joined {
            Ok((id, Some(result))) => {
                race.complete(id, true);
                log::info!(
                    "[+] race won by {}:{} rtt={:?}",
                    result.0.ip,
                    result.0.port,
                    result.0.rtt
                );
                won = Some(result);
                break;
            }
            Ok((id, None)) => {
                race.complete(id, false);
            }
            Err(error) => {
                log::warn!("[-] a race candidate task ended abnormally: {error}");
            }
        }
        if !race.is_finished() && race.queued() == 0 && race.in_flight() == 0 {
            race.terminate(wg_race::End::Exhausted);
            break;
        }
    }

    // Losers are cancelled and collected. A loser that came back ready after
    // the race was decided is shut down explicitly, not merely dropped.
    tasks.abort_all();
    while let Some(joined) = tasks.join_next().await {
        if let Ok((_, Some((_, Some(session))))) = joined {
            log::info!("[*] race loser came back ready after the race was decided; shutting it down");
            session.shutdown();
        }
    }

    let ready_ms = started.elapsed().as_millis();
    match won {
        Some((result, session)) => {
            if let Some(session) = session {
                session.shutdown();
            }
            log::info!(
                "[+] wireguard race won: {}:{} family={} ready {} ms; {} candidates tried",
                result.ip,
                result.port,
                effective_ip.label(),
                ready_ms,
                race.tried()
            );
            Ok(result)
        }
        None => {
            log::warn!(
                "[-] wireguard race ended without a winner after {} candidates in {} ms",
                race.tried(),
                ready_ms
            );
            Err(AetherError::NoCleanEndpoint)
        }
    }
}

/// One candidate of the race: the same handshake + data-plane proof the scan
/// uses, top level. `None` means this candidate failed; it never panics the
/// race.
async fn verify_race_candidate(
    probe: &WgProbe,
    peer: SocketAddr,
    timeout: Duration,
    ironclad: bool,
) -> Option<(WgProbeResult, Option<wireguard::EstablishedSession>)> {
    let (rtt, session) = match wireguard::verify_endpoint_keep_session(
        &wireguard::Probe {
            peer,
            private_key: *probe.private_key,
            peer_public: *probe.peer_public_key,
            client_id: probe.client_id,
            local_ipv4: probe.local_ipv4,
            aethernoize: &probe.aethernoize,
            keepalive: None,
        },
        timeout,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            log::trace!("wg race {peer} -> {e}");
            return None;
        }
    };
    if !ironclad {
        return Some((
            WgProbeResult {
                ip: peer.ip(),
                port: peer.port(),
                rtt,
            },
            Some(session),
        ));
    }
    let params = crate::tunnelping::WgPingParams {
        local_ipv4: probe.local_ipv4,
        local_ipv6: "::1".parse().unwrap(),
        aethernoize: probe.aethernoize.clone(),
    };
    match crate::tunnelping::wg_http_ping_established(session, &params, WG_IRONCLAD_TCPING_TIMEOUT)
        .await
    {
        Ok(http_rtt) => Some((
            WgProbeResult {
                ip: peer.ip(),
                port: peer.port(),
                rtt: http_rtt,
            },
            None,
        )),
        Err(e) => {
            log::trace!("[-] ironclad wg race {peer} failed real http check: {e}");
            None
        }
    }
}

pub async fn hunt_wg_endpoints(
    probe: &WgProbe,
    mode: WgScanMode,
    want: usize,
) -> Result<Vec<WgProbeResult>> {
    let want = want.max(1);
    let mut found: Vec<WgProbeResult> = Vec::new();
    let mut avoid: HashSet<SocketAddr> = probe.excluded.clone();
    while found.len() < want {
        let mut round = probe.clone();
        round.excluded = avoid.clone();
        let win = race_wg_endpoint(&round, mode).await?;
        if found.iter().any(|pr| pr.ip == win.ip) {
            return Ok(found);
        }
        found.push(win);
        for port in &round.ports {
            avoid.insert(SocketAddr::new(found[found.len() - 1].ip, *port));
        }
        if round.ports.is_empty() {
            avoid.insert(SocketAddr::new(found[found.len() - 1].ip, 2408));
        }
    }
    Ok(found)
}

/// The same race for the inner hop of warp-in-warp: every candidate is dialled
/// through its own loopback forwarder on the outer tunnel, so both WoW layers
/// race the same way. The forwarders are dropped with the race.
pub async fn race_wg_endpoint_through(
    probe: &WgProbe,
    mode: WgScanMode,
    outer: &crate::netstack::StackHandle,
) -> Result<WgProbeResult> {
    use crate::wg_race;

    let st = mode.strategy();
    let timeout = st.per_probe_timeout;
    let candidates = build_wg_candidates(&st, &probe.ports, probe.ip, &probe.excluded);
    let plan: Vec<SocketAddr> = candidates
        .iter()
        .map(|(ip, port)| SocketAddr::new(*ip, *port))
        .collect();
    let (first, second) = wg_race::split(&plan);
    log::info!(
        "[*] inner wireguard race: candidates={} (v6 {} / v4 {}) concurrency={} per_candidate={:?} budget={:?}",
        plan.len(),
        first.len(),
        second.len(),
        wg_race::TOTAL_LIMIT,
        timeout,
        std::time::Duration::from_millis(wg_race::BUDGET_MS),
    );
    if plan.is_empty() {
        return Err(AetherError::NoCleanEndpoint);
    }

    let ironclad = mode == WgScanMode::Ironclad;
    let started = Instant::now();
    let mut race = wg_race::Race::new(first, second, 0);
    type InnerResult = Option<(WgProbeResult, Option<wireguard::EstablishedSession>)>;
    let mut tasks: tokio::task::JoinSet<(u64, InnerResult)> = tokio::task::JoinSet::new();
    let mut guards: std::collections::HashMap<u64, crate::relay::TaskGuard> =
        std::collections::HashMap::new();
    let mut won: InnerResult = None;

    loop {
        let now = started.elapsed().as_millis() as u64;
        for admission in race.admit(now) {
            let forwarder = match crate::relay::spawn_udp_forwarder(outer, admission.target).await {
                Ok((forwarder, guard)) => {
                    guards.insert(admission.id, guard);
                    forwarder
                }
                Err(error) => {
                    log::debug!(
                        "[-] inner race candidate {} has no forwarder: {error}",
                        admission.target
                    );
                    race.complete(admission.id, false);
                    continue;
                }
            };
            log::info!(
                "[*] inner race candidate {} admitted: {} via {forwarder} ({} family)",
                admission.id,
                admission.target,
                admission.family.label()
            );
            let probe = (*probe).clone();
            let budget = std::time::Duration::from_millis(admission.deadline_ms - now);
            let deadline = timeout.min(budget);
            tasks.spawn(async move {
                let result =
                    verify_race_candidate(&probe, forwarder, deadline, ironclad).await.map(
                        |(mut found, session)| {
                            found.ip = admission.target.ip();
                            found.port = admission.target.port();
                            (found, session)
                        },
                    );
                (admission.id, result)
            });
        }
        if race.is_finished() {
            break;
        }
        let wake = race.wake(now);
        let joined = match wake {
            Some(at) => {
                let delay = std::time::Duration::from_millis(at.saturating_sub(now).max(1));
                tokio::select! {
                    biased;
                    joined = tasks.join_next() => Some(joined),
                    _ = tokio::time::sleep(delay) => None,
                }
            }
            None => Some(tasks.join_next().await),
        };
        let joined = match joined {
            Some(Some(joined)) => joined,
            _ => {
                // A task that ended abnormally leaks its slot; with nothing on
                // the wire and nothing to wake for, the race is over.
                let now = started.elapsed().as_millis() as u64;
                if tasks.is_empty() && race.wake(now).is_none() && !race.is_finished() {
                    race.terminate(wg_race::End::Exhausted);
                    break;
                }
                continue;
            }
        };
        match joined {
            Ok((id, Some(result))) => {
                race.complete(id, true);
                log::info!(
                    "[+] inner race won by {}:{} rtt={:?}",
                    result.0.ip,
                    result.0.port,
                    result.0.rtt
                );
                won = Some(result);
                break;
            }
            Ok((id, None)) => race.complete(id, false),
            Err(error) => log::warn!("[-] an inner race candidate task ended abnormally: {error}"),
        }
        if !race.is_finished() && race.queued() == 0 && race.in_flight() == 0 {
            race.terminate(wg_race::End::Exhausted);
            break;
        }
    }

    tasks.abort_all();
    while let Some(joined) = tasks.join_next().await {
        if let Ok((_, Some((_, Some(session))))) = joined {
            log::info!("[*] inner race loser came back ready after the race; shutting it down");
            session.shutdown();
        }
    }
    drop(guards);

    match won {
        Some((result, session)) => {
            if let Some(session) = session {
                session.shutdown();
            }
            log::info!(
                "[+] inner wireguard race won: {}:{} ready {} ms; {} candidates tried",
                result.ip,
                result.port,
                started.elapsed().as_millis(),
                race.tried()
            );
            Ok(result)
        }
        None => {
            log::warn!(
                "[-] inner wireguard race ended without a winner after {} candidates",
                race.tried()
            );
            Err(AetherError::NoCleanEndpoint)
        }
    }
}

#[allow(dead_code)]
fn distinct_by_ip(found: &[WgProbeResult]) -> Vec<WgProbeResult> {
    let mut sorted = found.to_vec();
    sorted.sort_by_key(|pr| pr.rtt);

    let mut seen = std::collections::HashSet::new();
    sorted.into_iter().filter(|pr| seen.insert(pr.ip)).collect()
}

fn build_wg_candidates(
    st: &WgStrategy,
    ports: &[u16],
    ip: IpScan,
    excluded: &HashSet<SocketAddr>,
) -> Vec<(IpAddr, u16)> {
    let ports: Vec<u16> = {
        let mut seen_port: HashSet<u16> = HashSet::new();
        let deduped: Vec<u16> = ports
            .iter()
            .copied()
            .filter(|p| seen_port.insert(*p))
            .collect();
        if deduped.is_empty() {
            vec![2408]
        } else {
            deduped
        }
    };

    let mut anchors: Vec<IpAddr> = Vec::new();
    let mut pool: Vec<IpAddr> = Vec::new();

    // Both: keep the same v6-first contract as Masque's prober — the handset
    // that can do v6 probes the v6 ranges first and falls back to v4 only when
    // they produce nothing, which matches the "both with v6 priority" UI label.
    if ip.want_v6() {
        for s in wireguard::WG_SEEDS_V6 {
            if let Ok(a) = s.parse::<Ipv6Addr>() {
                anchors.push(IpAddr::V6(a));
            }
        }
        let per = if st.sample_per_cidr == 0 {
            80
        } else {
            st.sample_per_cidr
        };
        let cidr6: Vec<Vec<Ipv6Addr>> = wireguard::wg_prefixes_v6()
            .iter()
            .map(|c| sample_cidr_v6(c, per, wireguard::WG_PREFIXES_V4))
            .collect();
        let max6 = cidr6.iter().map(|v| v.len()).max().unwrap_or(0);
        for i in 0..max6 {
            for hosts in &cidr6 {
                if let Some(a) = hosts.get(i) {
                    pool.push(IpAddr::V6(*a));
                }
            }
        }
    }

    if ip.want_v4() {
        for s in wireguard::wg_seeds_v4() {
            if let Ok(a) = s.parse::<Ipv4Addr>() {
                anchors.push(IpAddr::V4(a));
            }
        }
        let cidr_hosts: Vec<Vec<Ipv4Addr>> = wireguard::wg_prefixes_v4()
            .iter()
            .map(|c| {
                if st.full_subnet {
                    enumerate_cidr_v4(c)
                } else {
                    sample_cidr_v4(c, st.sample_per_cidr)
                }
            })
            .collect();
        let max_len = cidr_hosts.iter().map(|v| v.len()).max().unwrap_or(0);
        for i in 0..max_len {
            for hosts in &cidr_hosts {
                if let Some(a) = hosts.get(i) {
                    pool.push(IpAddr::V4(*a));
                }
            }
        }
    }

    let mut out: Vec<(IpAddr, u16)> = Vec::new();
    let mut seen: HashSet<(IpAddr, u16)> = HashSet::new();
    let port_count = ports.len();

    let mut push = |ip: IpAddr, port: u16| {
        if !excluded.contains(&SocketAddr::new(ip, port)) && seen.insert((ip, port)) {
            out.push((ip, port));
        }
    };

    let mut seen_ip: HashSet<IpAddr> = HashSet::new();
    let ips: Vec<IpAddr> = anchors
        .iter()
        .chain(pool.iter())
        .copied()
        .filter(|ip| seen_ip.insert(*ip))
        .collect();

    for wave in 0..st.pool_port_waves.max(1) {
        for (idx, candidate_ip) in ips.iter().enumerate() {
            push(*candidate_ip, ports[(idx + wave) % port_count]);
        }
    }

    out
}

fn parse_cidr_v4(cidr: &str) -> Option<(u32, u8)> {
    let (ip, prefix) = cidr.split_once('/')?;
    Some((
        u32::from(ip.parse::<Ipv4Addr>().ok()?),
        prefix.parse().ok()?,
    ))
}

fn enumerate_cidr_v4(cidr: &str) -> Vec<Ipv4Addr> {
    let (base, prefix) = match parse_cidr_v4(cidr) {
        Some(v) => v,
        None => return Vec::new(),
    };
    let host_bits = 32u32.saturating_sub(prefix as u32);
    if host_bits == 0 {
        return vec![Ipv4Addr::from(base)];
    }
    if host_bits > 12 {
        return Vec::new();
    }
    let size = 1u32 << host_bits;
    (1..size.saturating_sub(1))
        .map(|off| Ipv4Addr::from(base + off))
        .collect()
}

fn sample_cidr_v4(cidr: &str, n: usize) -> Vec<Ipv4Addr> {
    let (base, prefix) = match parse_cidr_v4(cidr) {
        Some(v) => v,
        None => return Vec::new(),
    };
    let host_bits = 32u32.saturating_sub(prefix as u32);
    let size = if host_bits >= 32 {
        u32::MAX
    } else {
        1u32 << host_bits
    };
    if size <= 2 {
        return vec![Ipv4Addr::from(base)];
    }

    let usable = size - 2;
    let want = (n as u32).min(usable);
    let mut rng = rand::rng();
    let mut chosen: HashSet<u32> = HashSet::with_capacity(want as usize);
    let mut out = Vec::with_capacity(want as usize);

    while (out.len() as u32) < want {
        let off = 1 + rng.random_range(0..usable);
        if chosen.insert(off) {
            out.push(Ipv4Addr::from(base + off));
        }
    }

    out
}

fn parse_cidr_v6(cidr: &str) -> Option<(u128, u8)> {
    let (ip, prefix) = cidr.split_once('/')?;
    Some((
        u128::from(ip.parse::<Ipv6Addr>().ok()?),
        prefix.parse().ok()?,
    ))
}

fn sample_cidr_v6(cidr: &str, n: usize, v4_cidrs: &[&str]) -> Vec<Ipv6Addr> {
    let (base, prefix) = match parse_cidr_v6(cidr) {
        Some(v) => v,
        None => return Vec::new(),
    };
    if 128u32.saturating_sub(prefix as u32) == 0 {
        return vec![Ipv6Addr::from(base)];
    }

    let v4: Vec<(u32, u8)> = v4_cidrs.iter().filter_map(|c| parse_cidr_v4(c)).collect();
    let mut rng = rand::rng();
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let embedded = if v4.is_empty() {
            rng.random::<u32>() as u128
        } else {
            let (b, p) = v4[rng.random_range(0..v4.len())];
            let host_bits = 32u32.saturating_sub(p as u32);
            let host = if host_bits == 0 {
                0
            } else {
                rng.random::<u32>() & ((1u32 << host_bits) - 1)
            };
            (b | host) as u128
        };
        out.push(Ipv6Addr::from(base | embedded));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn anchors_come_first_but_each_on_its_own_port() {
        let strategy = WgScanMode::Turbo.strategy();
        let ports = [2408, 500, 1701, 4500, 854];
        let candidates = build_wg_candidates(&strategy, &ports, IpScan::V4, &HashSet::new());

        for (idx, seed) in wireguard::wg_seeds_v4().iter().enumerate() {
            let ip = IpAddr::V4(seed.parse().expect("wireguard seed"));
            assert_eq!(
                candidates[idx],
                (ip, ports[idx % ports.len()]),
                "anchor {ip} should be tried once, on a port of its own"
            );
        }
    }

    #[test]
    fn the_front_of_the_scan_never_hammers_one_port() {
        let strategy = WgScanMode::Turbo.strategy();
        let ports = [2408, 500, 1701, 4500, 854];
        let candidates = build_wg_candidates(&strategy, &ports, IpScan::V4, &HashSet::new());

        let head: HashSet<u16> = candidates[..ports.len()].iter().map(|(_, p)| *p).collect();
        assert_eq!(
            head.len(),
            ports.len(),
            "the first candidates must spread across ports, not stack on 2408"
        );

        let on_2408 = candidates
            .iter()
            .take(20)
            .filter(|(_, p)| *p == 2408)
            .count();
        assert!(
            on_2408 <= 4,
            "port 2408 took {on_2408} of the first twenty slots"
        );
    }

    #[test]
    fn turbo_tries_every_address_once_before_repeating_any() {
        let strategy = WgScanMode::Turbo.strategy();
        let ports = [2408, 500, 1701, 4500, 854];
        let candidates = build_wg_candidates(&strategy, &ports, IpScan::V4, &HashSet::new());

        let mut per_ip: std::collections::HashMap<IpAddr, usize> = std::collections::HashMap::new();
        for (ip, _) in &candidates {
            *per_ip.entry(*ip).or_default() += 1;
        }

        let repeated = per_ip.values().filter(|count| **count > 1).count();
        assert!(
            repeated <= wireguard::wg_seeds_v4().len(),
            "only an anchor that the pool also sampled may appear twice, saw {repeated}"
        );
        assert!(
            per_ip.values().all(|count| *count <= 2),
            "no address should be tried more than twice in turbo"
        );
    }

    #[test]
    fn sampled_ips_receive_multiple_rotated_port_attempts() {
        let mut strategy = WgScanMode::Balanced.strategy();
        strategy.sample_per_cidr = 1;
        let candidates = build_wg_candidates(
            &strategy,
            &[2408, 500, 1701, 4500],
            IpScan::V4,
            &HashSet::new(),
        );
        let anchors: HashSet<IpAddr> = wireguard::wg_seeds_v4()
            .into_iter()
            .map(|seed| IpAddr::V4(seed.parse().expect("wireguard seed")))
            .collect();
        let mut ports_per_ip: HashMap<IpAddr, HashSet<u16>> = HashMap::new();

        for (ip, port) in candidates {
            if !anchors.contains(&ip) {
                ports_per_ip.entry(ip).or_default().insert(port);
            }
        }

        assert!(
            ports_per_ip.values().any(|ports| ports.len() >= 3),
            "sampled IPs should be tried across multiple port waves"
        );
    }

    fn result(ip: &str, port: u16, rtt_ms: u64) -> WgProbeResult {
        WgProbeResult {
            ip: ip.parse().unwrap(),
            port,
            rtt: Duration::from_millis(rtt_ms),
        }
    }

    #[test]
    fn two_ports_on_one_edge_count_as_a_single_choice() {
        let found = vec![
            result("162.159.192.1", 2408, 40),
            result("162.159.192.1", 500, 30),
            result("162.159.192.1", 1701, 50),
        ];
        let picked = distinct_by_ip(&found);
        assert_eq!(picked.len(), 1, "one address must not fill both gool hops");
        assert_eq!(picked[0].port, 500, "the quickest port on it is kept");
    }

    #[test]
    fn separate_edges_are_offered_quickest_first() {
        let found = vec![
            result("162.159.193.7", 2408, 90),
            result("162.159.192.1", 2408, 20),
            result("162.159.192.1", 500, 25),
            result("162.159.195.4", 4500, 55),
        ];
        let picked = distinct_by_ip(&found);
        assert_eq!(picked.len(), 3);
        assert_eq!(picked[0].ip.to_string(), "162.159.192.1");
        assert_eq!(picked[1].ip.to_string(), "162.159.195.4");
        assert_eq!(picked[2].ip.to_string(), "162.159.193.7");
        assert_ne!(
            picked[0].ip, picked[1].ip,
            "gool must get two different addresses"
        );
    }

    #[test]
    fn nothing_verified_means_nothing_offered() {
        assert!(distinct_by_ip(&[]).is_empty());
    }

    #[test]
    fn cooled_down_endpoint_is_excluded_from_the_scan() {
        let strategy = WgScanMode::Turbo.strategy();
        let peer: SocketAddr = "162.159.192.1:2408".parse().unwrap();
        let excluded = HashSet::from([peer]);
        let candidates =
            build_wg_candidates(&strategy, &[2408, 500, 1701, 4500], IpScan::V4, &excluded);

        assert!(!candidates.contains(&(peer.ip(), peer.port())));
    }
}
