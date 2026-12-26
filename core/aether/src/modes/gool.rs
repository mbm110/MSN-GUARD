use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::{
    count_tunnel_end, env_value, exit_policy_guard, masque_tunnel_mtu, noize_config, spread_hops,
    verified_scan_selected, Listeners, TunnelError, TunnelExit, INNER_MTU, TUNNEL_MTU,
};
use crate::error::{AetherError, Result};
use crate::modes::endpoints::{parse_endpoint, wiw_endpoints_with_fallback, WG_EXAMPLE_PORT};
use crate::modes::masque::{establish_masque, masque_startup_timeout, Hop};
use crate::modes::wireguard::{establish_wg, select_wg_peers, wg_reconnect_delay};
use crate::prompt::{select_ip_version, select_scan_mode_str, WIW_MANUAL_TIP};
use crate::provision::provision_gool;
use crate::relay::{join_outcome, spawn_udp_forwarder, TaskGuard};
use crate::{
    account, config, exitloc, handoff, masque_h2, nat64, netstack, prober, quic, socks, upstream,
    wireguard,
};


/// The file holding the last warp-in-warp pair that carried traffic. Kept apart from the
/// single-hop cache so a WoW session never clobbers the W1/masque one and vice versa.
fn gool_cache_path(config_path: &str) -> String {
    crate::provision::derive_sibling_path(config_path, "lastconn.gool")
}

fn load_gool_pair(path: &str) -> Option<(SocketAddr, SocketAddr)> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut peers = text.lines().filter_map(|line| line.trim().parse().ok());
    let outer = peers.next()?;
    let inner = peers.next()?;
    Some((outer, inner))
}

fn save_gool_pair(path: &str, outer: SocketAddr, inner: SocketAddr) {
    if let Err(e) = std::fs::write(path, format!("{outer}\n{inner}\n")) {
        log::debug!("[gool] failed to save the working pair to {path}: {e}");
    }
}

pub(crate) async fn run_gool(
    primary: account::Identity,
    secondary: account::Identity,
    listeners: Listeners,
    cache_path: String,
) -> Result<()> {
    let pinned = wiw_endpoints_with_fallback(&env_value)?;

    match (pinned.outer, pinned.inner) {
        (Some(outer), Some(inner)) => log::info!(
            "[+] warp-in-warp endpoints given by hand: {outer} (outer) and {inner} (inner); the scan is skipped"
        ),
        (Some(outer), None) => log::info!(
            "[+] outer warp-in-warp endpoint given by hand: {outer}; scanning for the inner one"
        ),
        (None, Some(inner)) => log::info!(
            "[+] inner warp-in-warp endpoint given by hand: {inner}; scanning for the outer one"
        ),
        (None, None) => {}
    }

    let mut outer_peer = pinned.outer;
    let mut inner_peer = pinned.inner;
    // The last pair that carried traffic is tried first: an end-to-end verified pair usually
    // keeps working on the same network, and it makes the next connect fast. The loop's own
    // 2-strike blacklist below drops the pair and scans fresh when it stops answering, which
    // is exactly the fallback a stale cache needs.
    if outer_peer.is_none() && inner_peer.is_none() {
        if let Some((outer, inner)) = load_gool_pair(&cache_path) {
            log::info!(
                "[*] trying the last working warp-in-warp pair first: {outer} (outer) and {inner} (inner)"
            );
            outer_peer = Some(outer);
            inner_peer = Some(inner);
        }
    }
    let mut consecutive_fails: u32 = 0;
    const MAX_CONSECUTIVE_FAILS: u32 = 2;
    let mut scan_settings: Option<(String, prober::IpScan)> = None;

    loop {
        if consecutive_fails >= MAX_CONSECUTIVE_FAILS {
            let mut rescanning = false;

            if pinned.outer.is_none() {
                if let Some(peer) = outer_peer.take() {
                    log::warn!(
                        "[-] outer endpoint {peer} failed {consecutive_fails} times in a row; blacklisting and rescanning"
                    );
                    rescanning = true;
                }
            }

            if pinned.inner.is_none() {
                if let Some(peer) = inner_peer.take() {
                    log::warn!(
                        "[-] inner endpoint {peer} failed {consecutive_fails} times in a row; blacklisting and rescanning"
                    );
                    rescanning = true;
                }
            }

            if !rescanning {
                log::warn!(
                    "[-] the endpoints you chose failed {consecutive_fails} times in a row; still retrying them, drop --wiw-outer/--wiw-inner to let the scan pick instead"
                );
            }

            consecutive_fails = 0;
        }

        let (peer, inner_peer_now) = match (outer_peer, inner_peer) {
            (Some(outer), Some(inner)) => (outer, inner),
            (known_outer, known_inner) => {
                let wanted =
                    usize::from(known_outer.is_none()) + usize::from(known_inner.is_none());
                let avoid: HashSet<IpAddr> = known_outer
                    .into_iter()
                    .chain(known_inner)
                    .map(|peer| peer.ip())
                    .collect();

                let (mode_str, ip) = match &scan_settings {
                    Some(settings) => settings.clone(),
                    None => {
                        let mode_str = select_scan_mode_str(WIW_MANUAL_TIP).await;
                        let ip = select_ip_version().await;
                        scan_settings.insert((mode_str, ip)).clone()
                    }
                };

                let found = match select_wg_peers(&primary, &mode_str, ip, wanted + 2, &avoid).await
                {
                    Ok(found) => found,
                    Err(e) => {
                        log::warn!("[-] no usable WARP endpoint found: {e}; rescanning shortly");
                        tokio::time::sleep(wg_reconnect_delay()).await;
                        continue;
                    }
                };

                let mut found = found;
                if verified_scan_selected(&scan_settings) {
                    spread_hops(&mut found);
                }

                // IPv6 first: on throttle-prone carriers the IPv4 UDP flows
                // die within seconds while IPv6 flows keep carrying sustained
                // traffic (the 3.2.36 field log: every IPv4-outer pair went
                // stale at ~11s, the first all-IPv6 pair carried the session),
                // so IPv6 candidates take both hops whenever the scan surfaced
                // any, and IPv4 stays the fallback when it did not. The extra
                // two candidates above are what leave a real choice. The
                // separate-edge rule of spread_hops is re-applied per hop here
                // because the IPv6 reorder changes the order it arranged.
                let outer = known_outer.or_else(|| {
                    let idx = found.iter().position(|p| p.is_ipv6()).unwrap_or(0);
                    (!found.is_empty()).then(|| found.remove(idx))
                });
                let inner = known_inner.or_else(|| {
                    let outer_net = outer.as_ref().map(|p| super::edge_network(p.ip()));
                    let idx = found
                        .iter()
                        .position(|p| p.is_ipv6() && outer_net != Some(super::edge_network(p.ip())))
                        .or_else(|| {
                            found
                                .iter()
                                .position(|p| outer_net != Some(super::edge_network(p.ip())))
                        })
                        .unwrap_or(0);
                    (!found.is_empty()).then(|| found.remove(idx))
                });

                match (outer, inner) {
                    (Some(outer), Some(inner)) => (outer, inner),
                    _ => {
                        log::warn!(
                            "[-] the scan only turned up one edge, so warp-in-warp would use it twice; rescanning"
                        );
                        outer_peer = pinned.outer;
                        inner_peer = pinned.inner;
                        tokio::time::sleep(wg_reconnect_delay()).await;
                        continue;
                    }
                }
            }
        };

        log::info!("[+] using cloudflare edge {peer} (outer) and {inner_peer_now} (inner)");
        outer_peer = Some(peer);
        inner_peer = Some(inner_peer_now);

        let started = Instant::now();
        match run_warp_in_warp(
            primary.clone(),
            secondary.clone(),
            peer,
            inner_peer_now,
            &listeners,
            &cache_path,
        )
        .await
        {
            Ok(()) => log::warn!("[-] gool tunnel closed; reconnecting"),
            Err(e) => log::warn!("[-] gool tunnel ended: {e}; reconnecting"),
        }
        consecutive_fails = count_tunnel_end(consecutive_fails, started.elapsed());

        tokio::time::sleep(wg_reconnect_delay()).await;
    }
}

async fn run_warp_in_warp(
    primary: account::Identity,
    secondary: account::Identity,
    peer: SocketAddr,
    inner_peer: SocketAddr,
    listeners: &Listeners,
    cache_path: &str,
) -> Result<()> {
    if inner_peer.ip() == peer.ip() {
        return Err(AetherError::from(TunnelError::SameEdge(peer.ip())));
    }

    let mut tasks = TaskGuard::new();

    log::info!("[*] establishing outer WARP tunnel to {peer}...");
    let (outer_stack, mut outer_exit) =
        establish_wg(&primary, peer, TUNNEL_MTU, true, 5, "outer").await?;
    tasks.push(outer_exit.abort_handle());

    let (forwarder, _forwarder_guard) = spawn_udp_forwarder(&outer_stack, inner_peer).await?;
    log::info!("[+] inner endpoint {inner_peer} tunneled through outer warp via {forwarder}");

    log::info!("[*] establishing inner WARP tunnel (warp-in-warp)...");
    let (inner_stack, mut inner_exit) =
        establish_wg(&secondary, forwarder, INNER_MTU, false, 20, "inner").await?;
    tasks.push(inner_exit.abort_handle());

    let policy = exitloc::Policy::from_env();
    exitloc::settle(&inner_stack, &policy, "warp-in-warp").await?;
    // Both hops validated end-to-end (handshake and data plane) and the exit settled, so this
    // pair carried real traffic: remember it so the next session connects fast instead of
    // re-hunting. The next run tries it first and falls back to a fresh scan through the
    // 2-strike blacklist when it no longer answers.
    save_gool_pair(cache_path, peer, inner_peer);
    log::info!(
        "[+] gool: remembered the working pair {peer} (outer) + {inner_peer} (inner) for the next connect"
    );

    #[derive(PartialEq)]
    enum Winner {
        Outer,
        Inner,
        Policy,
    }

    let (outcome, winner) = tokio::select! {
        result = &mut outer_exit => (join_outcome("outer wireguard tunnel", result), Winner::Outer),
        result = &mut inner_exit => (join_outcome("inner wireguard tunnel", result), Winner::Inner),
        never = listeners.serve(&inner_stack) => match never {},
        reason = exit_policy_guard(&inner_stack, &policy) => (Err(reason), Winner::Policy),
    };

    if winner != Winner::Outer {
        outer_exit.abort();
        let _ = outer_exit.await;
    }
    if winner != Winner::Inner {
        inner_exit.abort();
        let _ = inner_exit.await;
    }

    drop(inner_stack);
    drop(outer_stack);

    outcome
}

pub(crate) fn gool_classic() -> bool {
    matches!(
        crate::settings::var("AETHER_GOOL_MODE").as_deref(),
        Ok("wiw") | Ok("wg") | Ok("classic")
    ) || [
        "AETHER_WIW_OUTER_PEER",
        "AETHER_WIW_INNER_PEER",
        "AETHER_WIW_PEERS",
    ]
    .iter()
    .any(|key| env_value(key).is_some())
}

fn gool_inner_peers(identity: &account::Identity) -> Result<Vec<SocketAddr>> {
    if let Some(value) = env_value("AETHER_GOOL_INNER") {
        return Ok(vec![parse_endpoint(&value)?]);
    }
    let assigned = identity.assigned_endpoint.trim().parse::<IpAddr>();
    let (known, unknown): (Vec<IpAddr>, Vec<IpAddr>) = assigned
        .into_iter()
        .partition(|ip| wireguard::known_endpoint(*ip));
    let seeds = wireguard::wg_seeds_v4()
        .into_iter()
        .filter_map(|host| host.parse().ok());
    let mut peers: Vec<SocketAddr> = Vec::new();
    for ip in known.into_iter().chain(seeds).chain(unknown) {
        let peer = SocketAddr::new(ip, WG_EXAMPLE_PORT);
        if !peers.contains(&peer) {
            peers.push(peer);
        }
    }
    Ok(peers)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InnerRoute {
    edge: SocketAddr,
    dial: SocketAddr,
    nat64: Option<nat64::Prefix>,
}

impl std::fmt::Display for InnerRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.nat64 {
            Some(prefix) => write!(f, "{} through the NAT64 {prefix}", self.edge),
            None => write!(f, "{}", self.edge),
        }
    }
}

const NAT64_ANSWER_WAIT: Duration = Duration::from_secs(4);

async fn nat64_answers(outer: &netstack::StackHandle, prefix: &nat64::Prefix) -> bool {
    let through = IpAddr::V6(prefix.embed(Ipv4Addr::new(1, 1, 1, 1)));
    let dialled = outer.open_tcp(SocketAddr::new(through, 443));
    matches!(
        tokio::time::timeout(NAT64_ANSWER_WAIT, dialled).await,
        Ok(Ok(_))
    )
}

async fn gool_inner_routes(
    outer: &netstack::StackHandle,
    identity: &account::Identity,
    policy: Option<&exitloc::Policy>,
    strict: bool,
) -> Result<Vec<InnerRoute>> {
    let edges = gool_inner_peers(identity)?;
    let setting = match nat64::setting()? {
        nat64::Setting::Auto if !strict && handoff::via().is_some() => nat64::Setting::Off,
        given => given,
    };
    let mut prefixes = nat64::prefixes(&setting, policy, &identity.device_id);
    if strict {
        if prefixes.is_empty() {
            return Err(AetherError::Masque(
                "strict NAT64: no eligible prefix for this setting and exit policy".into(),
            ));
        }
        // Even without fallback, the native planner emits direct routes for IPv6-only
        // peers. Keep only translated dials. Test each by carrying the actual hop
        // rather than racing TCP probes before the first WireGuard attempt.
        let mut routes = plan_routes(edges, &prefixes, false);
        routes.retain(|route| route.nat64.is_some());
        if routes.is_empty() {
            return Err(AetherError::Masque(
                "strict NAT64: no IPv4 inner endpoint to translate".into(),
            ));
        }
        return Ok(routes);
    }
    let auto = setting == nat64::Setting::Auto;
    if auto && edges.iter().any(SocketAddr::is_ipv4) {
        if prefixes.is_empty() {
            log::warn!(
                "[-] gool knows no NAT64 in a country --exit-loc accepts, so it dials its wireguard hop directly; --handshake-via can reach other countries"
            );
        } else {
            let answers = prefixes.iter().map(|prefix| nat64_answers(outer, prefix));
            let mut answers = futures::future::join_all(answers).await.into_iter();
            prefixes.retain(|prefix| {
                let answered = answers.next().unwrap_or(false);
                if !answered {
                    log::info!("[-] the NAT64 {prefix} does not answer, leaving it out");
                }
                answered
            });
            if prefixes.is_empty() {
                log::warn!("[-] no NAT64 answers, {DIRECT_INNER_HOP}");
            }
        }
    }
    Ok(plan_routes(edges, &prefixes, auto))
}

fn plan_routes(
    edges: Vec<SocketAddr>,
    prefixes: &[nat64::Prefix],
    fall_back: bool,
) -> Vec<InnerRoute> {
    let mut routes = Vec::new();
    let first_v4 = edges.iter().find_map(|edge| match edge.ip() {
        IpAddr::V4(ip) => Some((*edge, ip)),
        IpAddr::V6(_) => None,
    });
    if let Some((edge, ip)) = first_v4 {
        routes.extend(prefixes.iter().map(|prefix| InnerRoute {
            edge,
            dial: SocketAddr::new(IpAddr::V6(prefix.embed(ip)), edge.port()),
            nat64: Some(*prefix),
        }));
    }
    if routes.is_empty() || fall_back {
        routes.extend(edges.into_iter().map(|edge| InnerRoute {
            edge,
            dial: edge,
            nat64: None,
        }));
    }
    routes
}

async fn gool_inner_identity(
    outer: &netstack::StackHandle,
    inner_path: &str,
) -> Result<account::Identity> {
    if let Some(identity) = config::load(inner_path)? {
        log::info!("[+] loaded the gool wireguard identity from {inner_path}");
        return Ok(identity);
    }

    let listener = socks::bind_listener("socks5", "127.0.0.1:0".parse().unwrap(), "--bind").await?;
    let through = listener.local_addr()?;
    let stack = outer.clone();
    let socks_task = tokio::spawn(async move { socks::serve_own(listener, stack).await });
    let _socks_guard = TaskGuard(vec![socks_task.abort_handle()]);

    log::info!("[*] registering the gool wireguard identity through the masque tunnel");
    let tunnel = upstream::Upstream::parse(&format!("socks5h://{through}"))?;
    let identity = upstream::through(tunnel, provision_gool(inner_path)).await?;
    log::info!(
        "[+] gool wireguard identity registered from inside warp and saved to {inner_path}: device={} ipv4={}",
        identity.device_id,
        identity.ipv4
    );
    Ok(identity)
}

const GOOL_INNER_ATTEMPTS: u32 = 2;

const DIRECT_INNER_HOP: &str =
    "so gool dials its wireguard hop directly and comes out where you connect from";

struct InnerHop {
    route: InnerRoute,
    stack: netstack::StackHandle,
    exit: TunnelExit,
    _forwarder: TaskGuard,
}

async fn nat64_stage<T>(
    strict: bool,
    stage: &str,
    work: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    if !strict {
        return work.await;
    }
    let started = Instant::now();
    let result = work.await;
    let ms = started.elapsed().as_millis();
    match &result {
        Ok(_) => log::info!("[+] strict NAT64 {stage} {ms}ms"),
        Err(e) => log::warn!("[-] strict NAT64 {stage} {ms}ms failed: {e}"),
    }
    result
}

async fn settle_inner(
    stack: &netstack::StackHandle,
    policy: &Option<exitloc::Policy>,
    strict: bool,
) -> Result<()> {
    // A configured policy already traces and logs the exit before its verdict.
    if !strict || policy.is_some() {
        return exitloc::settle(stack, policy, "gool").await;
    }
    // As in settle without a policy, observation must not delay readiness.
    let stack = stack.clone();
    tokio::spawn(async move {
        let started = Instant::now();
        let trace = exitloc::trace_through(&stack).await;
        let ms = started.elapsed().as_millis();
        match trace {
            Ok((body, rtt)) => {
                let exit = exitloc::parse_exit(&body, rtt);
                log::info!("[+] gool exit: {}", exit.describe());
                if let Some(country) = exit.country {
                    log::info!("[+] strict NAT64 observed exit country={country} {ms}ms");
                } else {
                    log::warn!("[-] strict NAT64 exit trace {ms}ms: missing country");
                }
            }
            Err(e) => log::warn!("[-] strict NAT64 exit trace {ms}ms failed: {e}"),
        }
    });
    Ok(())
}

async fn establish_inner(
    outer: &netstack::StackHandle,
    identity: &account::Identity,
    policy: &Option<exitloc::Policy>,
    strict: bool,
) -> Result<InnerHop> {
    let mut last_error = AetherError::from(TunnelError::NoWireGuardEndpoint);
    let mut through_nat64 = false;
    let routes = nat64_stage(
        strict,
        "routes",
        gool_inner_routes(outer, identity, policy.as_ref(), strict),
    )
    .await?;
    for route in routes {
        if strict {
            log::info!("[*] strict NAT64 trying {route}");
        }
        if through_nat64 && route.nat64.is_none() {
            log::warn!("[-] no NAT64 carried the wireguard hop, {DIRECT_INNER_HOP}");
        }
        through_nat64 = route.nat64.is_some();
        let (forwarder, guard) = match nat64_stage(
            strict,
            "forwarder",
            spawn_udp_forwarder(outer, route.dial),
        )
        .await
        {
            Ok(pair) => pair,
            Err(e) if strict => {
                last_error = e;
                continue;
            }
            Err(e) => return Err(e),
        };
        log::info!("[*] wireguard to {route} rides inside the masque tunnel via {forwarder}");
        let attempts = if through_nat64 {
            1
        } else {
            GOOL_INNER_ATTEMPTS
        };
        for attempt in 1..=attempts {
            let (stack, exit) =
                match nat64_stage(
                    strict,
                    "wireguard",
                    establish_wg(identity, forwarder, INNER_MTU, false, 25, "inner"),
                )
                .await
                {
                    Ok(hop) => hop,
                    Err(e) => {
                        log::warn!("[-] inner wireguard {route} attempt {attempt} failed: {e}");
                        last_error = e;
                        continue;
                    }
                };
            match nat64_stage(strict, "settle", settle_inner(&stack, policy, strict)).await {
                Ok(()) => {
                    return Ok(InnerHop {
                        route,
                        stack,
                        exit,
                        _forwarder: guard,
                    })
                }
                Err(e) => {
                    exit.abort();
                    if !through_nat64 {
                        return Err(e);
                    }
                    log::warn!("[-] inner wireguard {route}: {e}");
                    last_error = e;
                }
            }
            break;
        }
    }
    if strict {
        log::warn!("[-] strict NAT64 exhausted all routes; no direct fallback: {last_error}");
    }
    Err(last_error)
}

pub(crate) async fn run_gool_tunnel(
    identity: &account::Identity,
    peer: SocketAddr,
    ech: Option<Vec<u8>>,
    listeners: &Listeners,
    inner_path: &str,
) -> Result<()> {
    let h2 = masque_h2::enabled();
    let dial = if h2 { masque_h2::h2_peer(peer) } else { peer };

    let strict = crate::settings::flag("AETHER_NAT64_STRICT");
    let outer = establish_masque(
        identity,
        Hop {
            peer: dial,
            ech,
            noize: noize_config(),
            h2,
            mtu: masque_tunnel_mtu(),
            datagram: quic::MAX_DATAGRAM_SIZE,
            outer: true,
            startup: masque_startup_timeout(),
            label: "outer",
            min_path_mtu: 0,
            candidate: false,
            opener: None,
            fingerprint: None,
        },
    );
    let mut outer = nat64_stage(strict, "outer", outer).await?;
    let inner_identity = nat64_stage(
        strict,
        "identity",
        gool_inner_identity(&outer.stack, inner_path),
    )
    .await?;
    let policy = exitloc::Policy::from_env();
    let InnerHop {
        route,
        stack: inner_stack,
        exit: mut inner_exit,
        _forwarder: _forwarder_guard,
    } = establish_inner(&outer.stack, &inner_identity, &policy, strict).await?;
    // The masque hop carries the wireguard one and the exit settled inside establish_inner,
    // so this pair carried real traffic: remember it for the next connect.
    save_gool_pair(&gool_cache_path(inner_path), peer, route.edge);
    if let Some(prefix) = &route.nat64 {
        nat64::remember(prefix);
    }
    if inner_identity.assigned_endpoint != route.edge.ip().to_string()
        && env_value("AETHER_GOOL_INNER").is_none()
    {
        let remembered = account::Identity {
            assigned_endpoint: route.edge.ip().to_string(),
            ..inner_identity.clone()
        };
        if config::save(inner_path, &remembered).is_ok() {
            log::info!(
                "[+] gool remembers {} as its wireguard endpoint",
                route.edge.ip()
            );
        }
    }

    log::info!("[+] gool ready: masque {peer} carries wireguard {route}");

    #[derive(PartialEq)]
    enum Winner {
        Outer,
        Inner,
        Policy,
    }

    let (outcome, winner) = tokio::select! {
        result = &mut outer.exit => (join_outcome("outer masque tunnel", result), Winner::Outer),
        result = &mut inner_exit => (join_outcome("inner wireguard tunnel", result), Winner::Inner),
        never = listeners.serve(&inner_stack) => match never {},
        reason = exit_policy_guard(&inner_stack, &policy) => (Err(reason), Winner::Policy),
    };

    if winner != Winner::Outer {
        outer.exit.abort();
        let _ = (&mut outer.exit).await;
    }
    if winner != Winner::Inner {
        inner_exit.abort();
        let _ = (&mut inner_exit).await;
    }

    outcome
}