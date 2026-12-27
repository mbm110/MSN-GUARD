use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use super::{
    count_tunnel_end, exit_policy_guard, masque_tunnel_mtu, noize_config, noize_profile,
    parse_local_v4, team_endpoint, Listeners, TunnelError, TunnelExit,
};
use crate::error::{AetherError, Result};
use crate::opener::Opener;
use crate::relay::TaskGuard;
use crate::{
    account, consts, dns, exitloc, lastconn, masque_h2, masque_race, masque_settings, netstack,
    noize, quic, tls,
};

pub(crate) async fn resolve_ech() -> Result<Option<Vec<u8>>> {
    let setting = crate::settings::var(tls::SESSION_ECH_OPTION.variable).ok();
    if setting.as_deref().is_some_and(|value| !value.is_empty()) {
        if let Some(key) = account::api_ech_in_use() {
            log::info!(
                "[+] offering the ECHConfigList the WARP API took ({} bytes)",
                key.len()
            );
            return Ok(Some(key));
        }
    }
    let key = tls::ech_key(&tls::SESSION_ECH_OPTION, setting.as_deref(), || {
        dns::fetch_ech_config(&dns::SESSION_ECH)
    })
    .await?;
    if key.is_none() {
        log::info!("[+] ECH off; the server name goes out in cleartext");
    }
    Ok(key)
}

pub(crate) fn masque_reconnect_delay() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_MASQUE_RECONNECT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(2);
    std::time::Duration::from_secs(secs)
}

pub(crate) fn masque_startup_timeout() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_MASQUE_STARTUP_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(30);
    std::time::Duration::from_secs(secs)
}

pub(crate) async fn quick_verify_masque_peer(
    identity: &account::Identity,
    peer: SocketAddr,
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
    over: Option<&str>,
) -> bool {
    // Explicit jobs check only their requested name, without changing the session.
    let names = match over {
        Some(name) => vec![name.to_owned()],
        None => match crate::sni::candidates() {
            Ok(names) => names,
            Err(e) => {
                log::warn!("[-] {e}");
                return false;
            }
        },
    };
    for name in names {
        let verified = verify_name(identity, peer, ech.clone(), noize.clone(), name.clone()).await;
        if verified {
            log::info!("[+] MASQUE SNI {name} verified at {peer}");
            if over.is_none() {
                crate::sni::in_use(&name);
            }
            return true;
        }
        log::warn!("[-] MASQUE SNI {name} verification failed at {peer}");
    }
    false
}

async fn verify_name(
    identity: &account::Identity,
    peer: SocketAddr,
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
    sni: String,
) -> bool {
    let opener = match crate::opener::current() {
        Ok(opener) => opener,
        Err(e) => {
            log::warn!("[-] {e}");
            return false;
        }
    };
    let vp = quic::VerifyParams {
        peer,
        sni: sni.clone(),
        authority: quic::default_authority().to_string(),
        path: quic::default_path().to_string(),
        cert_pem: identity.cert_pem.clone(),
        key_pem: identity.key_pem.clone(),
        ech_config_list: ech.clone(),
        noize,
        timeout: std::time::Duration::from_secs(5),
        local_ipv4: parse_local_v4(&identity.ipv4),
        opener,
    };

    if masque_h2::enabled() {
        let cfg = masque_h2::H2TunnelConfig {
            peer: masque_h2::h2_peer(peer),
            sni,
            authority: quic::default_authority().to_string(),
            path: quic::default_path().to_string(),
            cert_pem: identity.cert_pem.clone(),
            key_pem: identity.key_pem.clone(),
            local_ipv4: parse_local_v4(&identity.ipv4),
            quiet: true,
            pin_endpoint: true,
            expected_pins: consts::MASQUE_PINS,
            ech_config_list: ech,
            // A verify dial counts its bytes too, so the scan's verdict and the
            // live tunnel's keepalive are measured the same way.
            wire: Some(std::sync::Arc::new(crate::fragment::WireStats::default())),
            accept_on_connect: false,
            fingerprint: None,
        };
        return masque_h2::verify_h2(&cfg, std::time::Duration::from_secs(5))
            .await
            .is_ok();
    }

    quic::verify_masque(&vp).await.is_ok()
}

fn pinned_peer() -> Option<String> {
    crate::settings::var("AETHER_PEER").ok()
}

/// The shape of one MASQUE connect: the pins the settings give, the carrier a
/// shape pins, and the one thing the winner's hop carries. Every shape is a
/// narrowing of the race — the same pools, the same lane gates, the same
/// deadlines — and no shape has a single-candidate path.
#[derive(Clone, Default)]
pub(crate) struct MasqueShape {
    /// Gateways pinned in front of the race (a manual gateway, a hand-pinned
    /// hop of a chain).
    pub(crate) pinned: Vec<SocketAddr>,
    /// The pin is the whole race: no pool behind it.
    pub(crate) only: bool,
    /// The endpoint the organization assigned: its own race first, the pool
    /// behind it.
    pub(crate) assigned: Option<SocketAddr>,
    /// The h2 lane's dial override (AETHER_MASQUE_H2_PEER).
    pub(crate) h2_peer: Option<SocketAddr>,
    /// The assisted handshake (AETHER_HANDSHAKE_VIA): the h3 lane and IPv4 alone.
    pub(crate) assisted: bool,
    /// The upstream proxy is HTTP, which carries TCP alone.
    pub(crate) http_upstream: bool,
    /// The WireGuard identity path the winner's hop carries.
    pub(crate) gool_inner: Option<String>,
}

impl MasqueShape {
    /// The policy of this shape: the stored rows first, then the two pins the
    /// shape makes itself.
    pub(crate) fn policy(&self, choices: masque_settings::Choices) -> masque_race::Policy {
        let mut policy = choices.policy();
        if self.assisted {
            policy = policy.h3_only().ipv4_only();
        }
        if self.http_upstream {
            policy = policy.h2_only();
        }
        policy
    }

    /// The plans of this race, in order. A manual pin is its own plan; the
    /// organization's endpoint is the first plan alone and the pool the second;
    /// everything else is one plan — the pin (if any) first, the pool behind.
    fn plans(
        &self,
        choices: masque_settings::Choices,
        avoid: &[IpAddr],
        rng: &mut dyn FnMut() -> u64,
    ) -> std::result::Result<Vec<masque_race::Plan>, String> {
        let policy = self.policy(choices);
        let h2_pinned: Vec<SocketAddr> = self.h2_peer.into_iter().collect();
        if let Some(assigned) = self.assigned {
            let alone = [assigned];
            let first = masque_race::plan_for(
                policy,
                masque_race::Narrow {
                    pinned: &alone,
                    only: true,
                    avoid,
                    h2_pinned: &h2_pinned,
                },
                rng,
            )?;
            let pool = masque_race::plan_for(
                policy,
                masque_race::Narrow {
                    pinned: &[],
                    only: false,
                    avoid,
                    h2_pinned: &h2_pinned,
                },
                rng,
            )?;
            return Ok(vec![first, pool]);
        }
        let one = masque_race::plan_for(
            policy,
            masque_race::Narrow {
                pinned: &self.pinned,
                only: self.only,
                avoid,
                h2_pinned: &h2_pinned,
            },
            rng,
        )?;
        Ok(vec![one])
    }

    /// What the shape narrows, in one line for the log.
    pub(crate) fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(assigned) = self.assigned {
            parts.push(format!(
                "the organization's endpoint {assigned} races alone first, the pool behind it"
            ));
        } else if self.only {
            if let Some(pin) = self.pinned.first() {
                parts.push(format!("the pinned gateway {pin} is the whole race, both lanes"));
            }
        } else if let Some(pin) = self.pinned.first() {
            parts.push(format!(
                "the pinned gateway {pin} races first, the pool behind it"
            ));
        }
        if let Some(h2) = self.h2_peer {
            parts.push(format!("the h2 lane dials {h2} alone"));
        }
        if self.assisted {
            parts.push("the assisted handshake pins the h3 lane and IPv4 alone".to_string());
        }
        if self.http_upstream {
            parts.push("the HTTP upstream carries TCP alone: the h2 lane alone".to_string());
        }
        if self.gool_inner.is_some() {
            parts.push("the winning hop carries the WireGuard tunnel".to_string());
        }
        if parts.is_empty() {
            "the plain direct connect: the whole pool, both lanes, both families".to_string()
        } else {
            parts.join("; ")
        }
    }
}

/// The h2 lane's own dial override (AETHER_MASQUE_H2_PEER): the one endpoint
/// the h2 lane dials instead of the raced one. `None` when unset or unreadable.
fn h2_dial_override() -> Option<SocketAddr> {
    match crate::settings::var("AETHER_MASQUE_H2_PEER") {
        Ok(raw) if !raw.trim().is_empty() => match raw.trim().parse::<SocketAddr>() {
            Ok(peer) => Some(peer),
            Err(_) => {
                log::warn!(
                    "[-] AETHER_MASQUE_H2_PEER {raw:?} is not a socket address; the h2 lane keeps the raced endpoint"
                );
                None
            }
        },
        _ => None,
    }
}

/// The shape of a MASQUE connect, read once from the settings.
fn masque_shape(gool_inner: Option<String>) -> Result<MasqueShape> {
    let forced = match pinned_peer() {
        Some(raw) => Some(
            raw.trim()
                .parse::<SocketAddr>()
                .map_err(|_| AetherError::from(TunnelError::BadPeer(raw)))?,
        ),
        None => None,
    };
    let assigned = if forced.is_none() {
        team_endpoint().filter(crate::handoff::takes)
    } else {
        None
    };
    let h2_peer = h2_dial_override();
    Ok(MasqueShape {
        pinned: forced.into_iter().collect(),
        only: forced.is_some(),
        assigned,
        h2_peer,
        assisted: crate::handoff::via().is_some(),
        http_upstream: upstream_carries_tcp_alone(),
        gool_inner,
    })
}

/// An HTTP upstream carries TCP alone, so no h3 candidate can be built under it.
fn upstream_carries_tcp_alone() -> bool {
    crate::upstream::configured()
        .is_some_and(|proxy| proxy.kind == crate::upstream::Kind::Http)
}

/// The shape of a hop the caller drives itself — the two hops of MASQUE over
/// MASQUE. A pinned edge is that hop's whole race; the outer hop reads its
/// assisted handshake and its upstream the same way the direct connect does,
/// and the inner hop is carried by the outer tunnel, so neither applies to it.
pub(crate) fn hop_shape(pinned: Option<SocketAddr>, inner: bool) -> MasqueShape {
    MasqueShape {
        pinned: pinned.into_iter().collect(),
        only: pinned.is_some(),
        assisted: !inner && crate::handoff::via().is_some(),
        http_upstream: !inner && upstream_carries_tcp_alone(),
        ..MasqueShape::default()
    }
}

/// Runs the MASQUE tunnel the way the settings shape it. Every shape races:
/// the direct connect, a manual gateway, the organization's endpoint, the
/// outer hop of a chain or a custom exit, the assisted handshake (foreign IP),
/// and the outer hop of WireGuard over MASQUE. None of them keeps a
/// single-candidate path.
pub(crate) async fn run_masque(
    identity: account::Identity,
    listeners: Listeners,
    lastconn_path: String,
    gool_inner: Option<String>,
) -> Result<()> {
    let _handoff = crate::handoff::session();
    // A new session: the first handshake of THIS connect prints its own shape
    // instead of inheriting the line the previous connect left in the log.
    tls::forget_logged_shape();
    let shape = masque_shape(gool_inner)?;
    log::info!("[+] MASQUE shape: {}", shape.summary());
    run_masque_race(identity, listeners, lastconn_path, shape).await
}

pub(crate) fn reconsider_opener(ended: &Result<()>, lasted: std::time::Duration) {
    if masque_h2::enabled() {
        return;
    }
    if never_came_up(ended) {
        if let Some(opener) = crate::opener::turn() {
            log::info!("[*] the next try goes behind the {opener} opener");
        }
    } else if count_tunnel_end(0, lasted) > 0 {
        crate::opener::forget();
    }
}

fn never_came_up(ended: &Result<()>) -> bool {
    matches!(
        ended,
        Err(AetherError::Tunnel(
            TunnelError::ExitedBeforeValidation { .. }
                | TunnelError::FailedBeforeValidation { .. }
                | TunnelError::StartupTimeout { .. }
        ))
    )
}

const MASQUE_GATEWAY_STRIKES: u32 = 2;

const MASQUE_GATEWAY_REST: std::time::Duration = std::time::Duration::from_secs(300);

#[derive(Debug, Default)]
struct GatewayStrikes {
    current: Option<SocketAddr>,
    in_a_row: u32,
    resting: HashMap<IpAddr, Instant>,
}

impl GatewayStrikes {
    fn using(&mut self, peer: SocketAddr) {
        if self.current != Some(peer) {
            self.current = Some(peer);
            self.in_a_row = 0;
        }
    }

    fn ended(&mut self, lasted: std::time::Duration) {
        self.in_a_row = count_tunnel_end(self.in_a_row, lasted);
    }

    /// The tunnel died for its name, not for its gateway: the run is cleared so
    /// the gateway is neither rested nor dropped from the next scan.
    fn excuse(&mut self) {
        self.in_a_row = 0;
    }

    fn give_up(&mut self, now: Instant, rest: std::time::Duration) -> Option<SocketAddr> {
        if self.in_a_row < MASQUE_GATEWAY_STRIKES {
            return None;
        }
        self.in_a_row = 0;
        let peer = self.current.take()?;
        self.resting.insert(peer.ip(), now + rest);
        Some(peer)
    }

    fn forgive(&mut self) {
        self.resting.clear();
    }

    fn left_out(&mut self, now: Instant) -> HashSet<IpAddr> {
        self.resting.retain(|_, until| *until > now);
        self.resting.keys().copied().collect()
    }
}

pub(crate) struct MasqueHop {
    pub(crate) stack: netstack::StackHandle,
    pub(crate) exit: TunnelExit,
    _ctrl: tokio::sync::mpsc::Sender<quic::Control>,
    _guard: TaskGuard,
    /// The loopback forwarder a race candidate of the inner hop ran through:
    /// dropped (and with it the forwarder aborted) exactly when the hop is.
    forward: Option<TaskGuard>,
}

#[derive(Clone)]
pub(crate) struct Hop<'a> {
    pub(crate) peer: SocketAddr,
    pub(crate) ech: Option<Vec<u8>>,
    pub(crate) noize: noize::NoizeConfig,
    pub(crate) h2: bool,
    pub(crate) mtu: usize,
    pub(crate) datagram: usize,
    pub(crate) outer: bool,
    pub(crate) startup: std::time::Duration,
    pub(crate) label: &'a str,
    /// Zero unless the caller is a race candidate that must see a path of at
    /// least this many bytes before it is called ready.
    pub(crate) min_path_mtu: usize,
    /// True only for a race candidate: the HTTP/2 face is then won at the
    /// accepted CONNECT (no data probe), and the HTTP/3 face carries the
    /// minimum above. Every other dial keeps the behaviour it always had.
    pub(crate) candidate: bool,
    /// The opener this hop uses, when the caller pinned one for the round. A
    /// race candidate pins it: the h3 lane gets the round's one opener, the h2
    /// lane gets none. `None` reads the stored opener, as before.
    pub(crate) opener: Option<Opener>,
    /// The TLS fingerprint snapshot this hop uses. A race candidate carries the
    /// one snapshot of its round, so every candidate of that round — h3 and h2
    /// alike — sends the same ClientHello shape. `None` reads the options.
    pub(crate) fingerprint: Option<tls::Fingerprint>,
}

pub(crate) async fn establish_masque(
    identity: &account::Identity,
    hop: Hop<'_>,
) -> Result<MasqueHop> {
    let names = crate::sni::candidates()?;
    let mut last = AetherError::NoCleanEndpoint;
    for name in names {
        match establish_name(identity, hop.clone(), name.clone()).await {
            Ok(ready) => {
                log::info!("[+] [{}] MASQUE SNI {name} ready at {}", hop.label, hop.peer);
                crate::sni::in_use(&name);
                return Ok(ready);
            }
            Err(e) => {
                log::warn!("[-] [{}] MASQUE SNI {name} failed at {}: {e}", hop.label, hop.peer);
                last = e;
            }
        }
    }
    Err(last)
}

async fn establish_name(
    identity: &account::Identity,
    hop: Hop<'_>,
    sni: String,
) -> Result<MasqueHop> {
    let Hop {
        peer,
        ech,
        noize,
        h2,
        mtu,
        datagram,
        outer,
        startup,
        label,
        min_path_mtu,
        candidate,
        opener,
        fingerprint,
    } = hop;
    let (chans, internals) = quic::channels();
    let quic::Channels {
        outbound_tx,
        inbound_rx,
        ctrl_tx,
    } = chans;

    let stack = netstack::spawn(&identity.ipv4, &identity.ipv6, mtu, inbound_rx, outbound_tx)?;

    let mut guard = TaskGuard::new();

    let (addr_tx, mut addr_rx) = tokio::sync::mpsc::channel::<quic::AssignedAddr>(8);
    let bridge_stack = stack.clone();
    let bridge_task = tokio::spawn(async move {
        while let Some(a) = addr_rx.recv().await {
            let res = match a.ip {
                IpAddr::V4(v4) => bridge_stack.set_addrs(Some((v4, a.prefix)), None).await,
                IpAddr::V6(v6) => bridge_stack.set_addrs(None, Some((v6, a.prefix))).await,
            };
            if let Err(e) = res {
                log::warn!("[-] failed to sync edge address into netstack: {e}");
            }
        }
    });
    guard.push(bridge_task.abort_handle());

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();

    let tunnel_task = if h2 {
        let h2cfg = masque_h2::H2TunnelConfig {
            peer,
            sni,
            authority: quic::default_authority().to_string(),
            path: quic::default_path().to_string(),
            cert_pem: identity.cert_pem.clone(),
            key_pem: identity.key_pem.clone(),
            local_ipv4: parse_local_v4(&identity.ipv4),
            quiet: false,
            pin_endpoint: true,
            expected_pins: consts::MASQUE_PINS,
            ech_config_list: ech,
            // The live tunnel counts its own socket bytes, so its keepalive log
            // says what left and what came back instead of asserting it.
            wire: Some(std::sync::Arc::new(crate::fragment::WireStats::default())),
            // A race candidate is won at the accepted request; an ordinary
            // dial still proves the data plane first.
            accept_on_connect: candidate,
            fingerprint: fingerprint.clone(),
        };
        log::info!("[+] [{label}] MASQUE transport: HTTP/2 (TCP) to {peer} (inner mtu {mtu})");
        tokio::spawn(masque_h2::run(
            h2cfg,
            internals,
            Some(addr_tx),
            Some(ready_tx),
        ))
    } else {
        let cfg = quic::TunnelConfig {
            peer,
            sni,
            authority: quic::default_authority().to_string(),
            path: quic::default_path().to_string(),
            cert_pem: identity.cert_pem.clone(),
            key_pem: identity.key_pem.clone(),
            ech_config_list: ech,
            noize,
            local_ipv4: parse_local_v4(&identity.ipv4),
            quiet: false,
            max_datagram: datagram,
            min_path_mtu,
            // The opener is an h3 thing alone: this branch is the h3 lane, and
            // the h2 lane above has no opener field at all. A round that pinned
            // its opener hands every h3 candidate that one value.
            opener: if outer {
                match opener {
                    Some(pinned) => pinned,
                    None => crate::opener::current()?,
                }
            } else {
                Opener::NONE
            },
            fingerprint: fingerprint.clone(),
        };
        match crate::handoff::via().filter(|_| crate::handoff::enabled_for_hop(outer)) {
            Some(via) => {
                log::info!(
                    "[+] [{label}] MASQUE transport: HTTP/3 (QUIC) to {peer}, the handshake through {via} and then this line (inner mtu {mtu}, datagram {})",
                    cfg.datagram_budget()
                );
                tokio::spawn(crate::handoff::run(
                    cfg,
                    internals,
                    Some(addr_tx),
                    Some(ready_tx),
                ))
            }
            None => {
                log::info!(
                    "[+] [{label}] MASQUE transport: HTTP/3 (QUIC) to {peer} (inner mtu {mtu}, datagram {})",
                    cfg.datagram_budget()
                );
                tokio::spawn(quic::run(cfg, internals, Some(addr_tx), Some(ready_tx)))
            }
        }
    };
    guard.push(tunnel_task.abort_handle());

    let startup_timeout = if !h2 && crate::handoff::enabled_for_hop(outer) {
        crate::handoff::startup_budget(startup)
    } else {
        startup
    };
    match tokio::time::timeout(startup_timeout, ready_rx).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            let joined = tunnel_task.await;
            return Err(AetherError::from(match joined {
                Ok(Ok(())) => TunnelError::ExitedBeforeValidation {
                    label: label.to_string(),
                },
                Ok(Err(e)) => TunnelError::FailedBeforeValidation {
                    label: label.to_string(),
                    reason: e.to_string(),
                },
                Err(e) => TunnelError::LabelledJoin {
                    label: label.to_string(),
                    reason: e.to_string(),
                },
            }));
        }
        Err(_) => {
            tunnel_task.abort();
            let _ = tunnel_task.await;
            return Err(AetherError::from(TunnelError::StartupTimeout {
                label: label.to_string(),
                after: startup_timeout,
            }));
        }
    }

    Ok(MasqueHop {
        stack,
        exit: tunnel_task,
        _ctrl: ctrl_tx,
        _guard: guard,
        forward: None,
    })
}


/// The stored MASQUE choices, read as the mapping module expects them. The app
/// marks a stored choice with `_CHOSEN=1`; an untouched row keeps the app's own
/// default env value, which the mapping never mistakes for a choice.
fn race_choices(identity: &account::Identity) -> masque_settings::Choices {
    let var = |key: &str| crate::settings::var(key).unwrap_or_default();
    masque_settings::Choices::resolve(
        var("AETHER_MASQUE_HTTP2_CHOSEN").trim() == "1",
        &var("AETHER_MASQUE_HTTP2"),
        var("AETHER_IP_CHOSEN").trim() == "1",
        &var("AETHER_IP"),
        &identity.account_type,
        consts::QUIC_PORT,
    )
}

/// The winner of one race: a connection that passed its lane's ready rule.
pub(crate) struct RaceWin {
    pub(crate) hop: MasqueHop,
    pub(crate) lane: masque_race::Lane,
    pub(crate) endpoint: SocketAddr,
    pub(crate) sni: String,
}

#[derive(Debug)]
pub(crate) enum RaceEnd {
    PinMismatch,
    NetworkChanged,
    Exhausted,
    /// Every candidate of the round ran out of time. Kept apart from
    /// [RaceEnd::Exhausted] because the FOREIGN IP state alone earns one
    /// immediate second round for a timeout, and a round that failed for any
    /// other reason must not spend it.
    TimedOut,
    Setup(String),
}

/// Turn one failed candidate into the class the race tracks. The pin counter is
/// read around the attempt, so a handshake that only logs a pin rejection is
/// still counted as one.
fn race_failure(error: &AetherError, pin_before: u64) -> masque_race::Failure {
    if tls::pin_rejections() > pin_before {
        return masque_race::Failure::PinMismatch;
    }
    match error {
        AetherError::Masque(message)
            if message.contains("path capacity") || message.contains("datagrams") =>
        {
            masque_race::Failure::PathMtu
        }
        AetherError::Tunnel(TunnelError::StartupTimeout { .. }) => masque_race::Failure::Timeout,
        _ => masque_race::Failure::Other,
    }
}

/// The reference's acceptance rule for a finished race: the winner is taken
/// only while it is alive, on the network generation the race started on, and
/// with no terminal end recorded for the race itself. A dead winner is shut
/// down, not handed out.
fn winner_is_accepted(alive: bool, network_changed: bool, terminal: bool) -> bool {
    !terminal && alive && !network_changed
}

/// Whether a finished round earns the FOREIGN IP state its one second round.
///
/// The second chance belongs to the assisted handshake alone (`shape.assisted`,
/// i.e. `AETHER_HANDSHAKE_VIA` set), it is earned only by a round that ran out
/// of time, and it is spent once: the caller passes whether the second round
/// already ran. Every other shape, and an assisted round that failed for any
/// other reason, keeps the ordinary reconnect loop it always had.
fn second_round_earned(assisted: bool, already_ran: bool, end: &RaceEnd) -> bool {
    assisted && !already_ran && matches!(end, RaceEnd::TimedOut)
}

/// A loser that came back ready in the drain: shut it down for real instead of
/// leaving its socket and permit open behind a dropped handle.
async fn shutdown_late(hop: MasqueHop) {
    hop.exit.abort();
    let _ = hop.exit.await;
}

/// The opener is an h3 thing alone: the h2 lane is built with none, so no
/// stun request and no quic-v2 bait is sent for it and nothing in the log
/// claims one. The h3 lane uses the round's one opener.
fn lane_opener(lane: masque_race::Lane, opener: Opener) -> Opener {
    match lane {
        masque_race::Lane::H3 => opener,
        masque_race::Lane::H2 => Opener::NONE,
    }
}

/// The opener of one candidate: the round's opener on the h3 lane of a direct
/// race, and none on the h2 lane or inside an outer tunnel — an inner hop dials
/// a loopback forwarder, where a warm-up packet has nothing to warm up.
fn candidate_opener(route: &RaceRoute, lane: masque_race::Lane, opener: Opener) -> Opener {
    match route {
        RaceRoute::Direct => lane_opener(lane, opener),
        RaceRoute::Inner { .. } => Opener::NONE,
    }
}

/// One race: every candidate is one task in a JoinSet, so a dropped future (the
/// user pressed stop) aborts all of them at once and no winner is ever
/// announced afterwards.
type RaceTask = (
    u64,
    masque_race::Lane,
    SocketAddr,
    String,
    Option<(Result<MasqueHop>, u64)>,
);

/// Where a race's candidates are dialled from: straight to the edge (every
/// direct shape) or through an outer tunnel (the inner hop of MASQUE over
/// MASQUE, where every candidate needs its own loopback forwarder).
#[derive(Clone)]
pub(crate) enum RaceRoute {
    Direct,
    Inner {
        outer: netstack::StackHandle,
        outer_mtu: usize,
    },
}

/// One race's fixed dial: read once per round and shared by every candidate of
/// it — one opener, one fingerprint, one hello, one route.
#[derive(Clone)]
struct CandidateDial {
    opener: Opener,
    fingerprint: tls::Fingerprint,
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
    route: RaceRoute,
}

/// One candidate's own numbers: where it dials, how it is reached, and the
/// budget its edge leaves.
struct Parts {
    peer: SocketAddr,
    forwarder: Option<TaskGuard>,
    mtu: usize,
    datagram: usize,
    startup: std::time::Duration,
    outer: bool,
    ech: Option<Vec<u8>>,
    label: &'static str,
    minimum: usize,
}

/// One candidate: straight to its edge, or (for the inner hop of MASQUE over
/// MASQUE) through its own loopback forwarder on the outer tunnel. The
/// forwarder travels with the hop, so the loopback link lives exactly as long
/// as the hop does.
async fn dial_candidate(
    identity: &account::Identity,
    dial: &CandidateDial,
    lane: masque_race::Lane,
    endpoint: SocketAddr,
    sni: String,
) -> Result<MasqueHop> {
    let h2 = lane == masque_race::Lane::H2;
    let parts = match &dial.route {
        RaceRoute::Direct => Parts {
            peer: endpoint,
            forwarder: None,
            mtu: masque_tunnel_mtu(),
            datagram: quic::MAX_DATAGRAM_SIZE,
            startup: masque_startup_timeout(),
            outer: true,
            ech: dial.ech.clone(),
            label: "masque",
            minimum: if h2 { 0 } else { masque_race::H3_MIN_PATH_MTU },
        },
        RaceRoute::Inner { outer, outer_mtu } => {
            let (datagram, mtu) = super::mim::mim_inner_budget(*outer_mtu, endpoint, h2);
            let (peer, forwarder) = if h2 {
                crate::relay::spawn_tcp_forwarder(outer, endpoint).await?
            } else {
                crate::relay::spawn_udp_forwarder(outer, endpoint).await?
            };
            Parts {
                peer,
                forwarder: Some(forwarder),
                mtu,
                datagram,
                startup: super::mim::mim_inner_startup(),
                outer: false,
                ech: None,
                label: "inner",
                minimum: if h2 { 0 } else { datagram },
            }
        }
    };
    let hop = Hop {
        peer: parts.peer,
        ech: parts.ech,
        noize: dial.noize.clone(),
        h2,
        mtu: parts.mtu,
        datagram: parts.datagram,
        outer: parts.outer,
        startup: parts.startup,
        label: parts.label,
        min_path_mtu: parts.minimum,
        candidate: true,
        opener: Some(candidate_opener(&dial.route, lane, dial.opener)),
        fingerprint: Some(dial.fingerprint.clone()),
    };
    let mut ready = establish_name(identity, hop, sni).await?;
    ready.forward = parts.forwarder;
    Ok(ready)
}

async fn race_once(
    identity: &account::Identity,
    plan: masque_race::Plan,
    names: &[String],
    generation: u64,
    dial: &CandidateDial,
) -> std::result::Result<RaceWin, RaceEnd> {
    use futures::FutureExt;
    use std::panic::AssertUnwindSafe;
    use tokio::task::JoinSet;

    if names.is_empty() {
        return Err(RaceEnd::Setup("no server name is available".to_owned()));
    }
    let started = Instant::now();
    let mut race = masque_race::Race::new(plan, generation, 0);
    let mut tasks: JoinSet<RaceTask> = JoinSet::new();
    let mut next_name = 0usize;
    let mut admitted = 0usize;
    let mut pin_rejected = 0usize;
    let mut won: Option<RaceWin> = None;

    loop {
        let now = started.elapsed().as_millis() as u64;
        if masque_race::network_generation() != generation {
            race.terminate(masque_race::End::NetworkChanged);
        }
        race.tick(now);
        for admission in race.admit(now) {
            // Names rotate across admitted candidates in list order: one
            // attempt per candidate, never a queue of names behind one peer.
            let name = names[next_name % names.len()].clone();
            next_name = next_name.wrapping_add(1);
            admitted = admitted.wrapping_add(1);
            let id = admission.id;
            let lane = admission.lane;
            let endpoint = admission.target.endpoint;
            let delay = admission.target.delay_ms;
            let budget = std::time::Duration::from_millis(lane.deadline_ms());
            let label = lane.label();
            let identity = identity.clone();
            let name_for_task = name.clone();
            let dial = dial.clone();
            tasks.spawn(async move {
                let body = AssertUnwindSafe(async {
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                    let before = tls::pin_rejections();
                    let result = match tokio::time::timeout(
                        budget,
                        dial_candidate(&identity, &dial, lane, endpoint, name_for_task),
                    )
                    .await
                    {
                        Ok(result) => result,
                        Err(_) => Err(AetherError::from(TunnelError::StartupTimeout {
                            label: label.to_string(),
                            after: budget,
                        })),
                    };
                    (result, before)
                });
                let outcome = match body.catch_unwind().await {
                    Ok(outcome) => Some(outcome),
                    Err(_) => None,
                };
                (id, lane, endpoint, name, outcome)
            });
        }
        if race.is_finished() {
            break;
        }
        let wake = race.wake(now);
        if tasks.is_empty() {
            match wake {
                Some(at) => {
                    let delay = std::time::Duration::from_millis(at.saturating_sub(now));
                    tokio::time::sleep(delay).await;
                    continue;
                }
                None => {
                    race.terminate(masque_race::End::Exhausted);
                    break;
                }
            }
        }
        let joined = match wake {
            Some(at) => {
                let delay = std::time::Duration::from_millis(at.saturating_sub(now));
                tokio::select! {
                    biased;
                    joined = tasks.join_next() => Some(joined),
                    _ = tokio::time::sleep(delay) => None,
                }
            }
            None => Some(tasks.join_next().await),
        };
        let Some(Some(joined)) = joined else { continue };
        match joined {
            Ok((id, lane, endpoint, name, outcome)) => match outcome {
                Some((Ok(hop), _)) => {
                    race.complete(id, lane, None);
                    log::info!("[+] race candidate [{lane}] MASQUE SNI {name} ready at {endpoint}");
                    won = Some(RaceWin {
                        hop,
                        lane,
                        endpoint,
                        sni: name,
                    });
                    break;
                }
                Some((Err(error), before)) => {
                    let failure = race_failure(&error, before);
                    if failure == masque_race::Failure::PinMismatch {
                        pin_rejected = pin_rejected.wrapping_add(1);
                        log::warn!(
                            "[-] race candidate [{lane}] MASQUE SNI {name} rejected at {endpoint}: pin mismatch"
                        );
                    } else {
                        log::warn!(
                            "[-] race candidate [{lane}] MASQUE SNI {name} failed at {endpoint}: {error}"
                        );
                    }
                    race.complete(id, lane, Some(failure));
                }
                None => {
                    log::warn!(
                        "[-] race candidate [{lane}] MASQUE SNI {name} at {endpoint} ended without an answer"
                    );
                    race.complete(id, lane, Some(masque_race::Failure::Other));
                }
            },
            Err(error) => {
                log::warn!("[-] a race candidate task ended abnormally: {error}");
            }
        }
    }

    // Losers are cancelled and collected. A loser that came back ready after
    // the race was decided is shut down explicitly, not merely dropped.
    tasks.abort_all();
    while let Some(joined) = tasks.join_next().await {
        if let Ok((_, lane, endpoint, name, Some((Ok(hop), _)))) = joined {
            log::info!(
                "[*] race loser [{lane}] MASQUE SNI {name} came back ready at {endpoint} after the race was decided; shutting it down"
            );
            shutdown_late(hop).await;
        }
    }

    // The race is decided: the winner is accepted only while it is alive and
    // the network it was won on is still the generation this race started on.
    // A winner that died during the drain, or a race whose network changed, is
    // shut down here instead of being handed to the tunnel.
    if let Some(win) = won.take() {
        let alive = !win.hop.exit.is_finished();
        let changed = masque_race::network_generation() != generation;
        if winner_is_accepted(alive, changed, race.terminal.is_some()) {
            won = Some(win);
        } else {
            log::warn!(
                "[*] the race winner [{0}] MASQUE SNI {1} at {2} is shut down before it is accepted: {3}",
                win.lane.label(),
                win.sni,
                win.endpoint,
                if changed {
                    "the network changed before the race was decided"
                } else if !alive {
                    "the winner ended before the race was decided"
                } else {
                    "the race ended on its own generation"
                }
            );
            shutdown_late(win.hop).await;
            if changed {
                race.terminate(masque_race::End::NetworkChanged);
            }
        }
    }

    let ready_ms = started.elapsed().as_millis() as u64;
    match won {
        Some(win) => {
            log::info!(
                "[+] MASQUE race won: lane {} family {} server name {} edge {} ready {} ms; {} candidates admitted, {} rejected on pin mismatch",
                win.lane.label(),
                lastconn::family_label(&win.endpoint),
                win.sni,
                win.endpoint,
                ready_ms,
                admitted,
                pin_rejected
            );
            Ok(win)
        }
        None => {
            let end = match race.terminal {
                Some(masque_race::End::NetworkChanged) => RaceEnd::NetworkChanged,
                _ => match race.exhausted_failure() {
                    masque_race::Failure::PinMismatch => RaceEnd::PinMismatch,
                    masque_race::Failure::Timeout => RaceEnd::TimedOut,
                    _ => RaceEnd::Exhausted,
                },
            };
            log::warn!(
                "[-] MASQUE race ended with no winner after {} ms: {} candidates admitted, {} rejected on pin mismatch, end {:?}",
                ready_ms,
                admitted,
                pin_rejected,
                end
            );
            Err(end)
        }
    }
}

/// One race round: the stored choices, the plan, the names, the race. The
/// opener and the fingerprint come from the caller: one of each per connect,
/// not one per candidate.
async fn race_round(
    identity: &account::Identity,
    shape: &MasqueShape,
    avoid: &[IpAddr],
    dial: &CandidateDial,
) -> std::result::Result<RaceWin, RaceEnd> {
    let choices = race_choices(identity);
    log::info!("[+] {}", choices.summary());
    log::info!(
        "[*] the scanner setting does not narrow the MASQUE race: its candidate pools are the fixed anycast hosts"
    );
    if crate::settings::var("AETHER_SCAN").is_ok() {
        log::info!(
            "[*] AETHER_SCAN is set and is ignored by the MASQUE race: the race pool only replaces the ordinary MASQUE pool"
        );
    }
    let mut draw = || rand::random::<u64>();
    let plans = shape.plans(choices, avoid, &mut draw).map_err(RaceEnd::Setup)?;
    let names = crate::sni::candidates().map_err(|error| RaceEnd::Setup(error.to_string()))?;
    let generation = masque_race::network_generation();
    let total = plans.len();
    let mut last = RaceEnd::Exhausted;
    for (round, plan) in plans.into_iter().enumerate() {
        log::info!(
            "[*] MASQUE race plan {}/{}: {} h3 candidate(s), {} h2 candidate(s); server names rotate across admitted candidates in list order: {}",
            round + 1,
            total,
            plan.h3.len(),
            plan.h2.len(),
            names.join(", ")
        );
        match race_once(identity, plan, &names, generation, dial).await {
            Ok(win) => return Ok(win),
            Err(end) => {
                log::warn!(
                    "[-] MASQUE race plan {}/{} ended with no winner ({end:?})",
                    round + 1,
                    total
                );
                last = end;
            }
        }
    }
    Err(last)
}

/// The race, plus the one authenticated refresh and one full rerun that a final
/// pin failure asks for, bounded by the sixty second deadline.
async fn race_with_one_refresh(
    identity: &account::Identity,
    shape: &MasqueShape,
    avoid: &[IpAddr],
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
    route: RaceRoute,
) -> std::result::Result<RaceWin, RaceEnd> {
    // Read once per connect, before any candidate exists: the app draws a
    // random fingerprint once per connect, and this snapshot is that one draw
    // for every candidate — in the first round and in the rerun alike.
    let fingerprint = tls::Fingerprint::configured();
    let opener = crate::opener::current().map_err(|error| RaceEnd::Setup(error.to_string()))?;
    let dial = CandidateDial {
        opener,
        fingerprint,
        ech,
        noize,
        route,
    };
    match race_round(identity, shape, avoid, &dial).await {
        Err(RaceEnd::PinMismatch) => {
            log::warn!(
                "[-] the MASQUE race ended on pin mismatches; refreshing the identity and rerunning the race once ({} s deadline)",
                masque_race::PIN_REFRESH_MS / 1_000
            );
            let refreshed = account::refresh_profile(identity.clone()).await;
            let refreshed = match account::ensure_masque_enrolled(&refreshed).await {
                Ok(enrollment) => account::Identity {
                    cert_pem: enrollment.cert_pem,
                    key_pem: enrollment.key_pem,
                    cert_issued_at: enrollment.issued_at,
                    ..refreshed
                },
                Err(error) => {
                    log::warn!(
                        "[-] the authenticated refresh could not re-enroll the MASQUE key: {error}"
                    );
                    refreshed
                }
            };
            let deadline = std::time::Duration::from_millis(masque_race::PIN_REFRESH_MS);
            match tokio::time::timeout(deadline, race_round(&refreshed, shape, avoid, &dial)).await {
                Ok(result) => result,
                Err(_) => {
                    log::warn!(
                        "[-] the rerun after the refresh did not finish within {} s",
                        masque_race::PIN_REFRESH_MS / 1_000
                    );
                    Err(RaceEnd::Exhausted)
                }
            }
        }
        other => other,
    }
}

/// One race of the direct pool: the shape the caller built, the addresses it
/// must not dial, and the one-refresh rule. The direct connect, the outer hop
/// of a chain, the gool outer hop and the library's own tunnel all come here.
pub(crate) async fn race_direct(
    identity: &account::Identity,
    shape: &MasqueShape,
    avoid: &[IpAddr],
) -> std::result::Result<RaceWin, RaceEnd> {
    race_with_one_refresh(
        identity,
        shape,
        avoid,
        tls::session_ech(),
        noize_config(),
        RaceRoute::Direct,
    )
    .await
}

/// One race through an outer tunnel: the inner hop of MASQUE over MASQUE. The
/// candidates are the inner pool, every one of them reached through its own
/// loopback forwarder on the outer tunnel; the outer hop's own edge is avoided.
pub(crate) async fn race_through(
    identity: &account::Identity,
    outer: &netstack::StackHandle,
    outer_mtu: usize,
    shape: &MasqueShape,
    avoid: &[IpAddr],
) -> std::result::Result<RaceWin, RaceEnd> {
    race_with_one_refresh(
        identity,
        shape,
        avoid,
        None,
        noize_config(),
        RaceRoute::Inner {
            outer: outer.clone(),
            outer_mtu,
        },
    )
    .await
}

/// The MASQUE connect of one shape: every attempt races fresh, the winner
/// carries the tunnel (or the gool tunnel when MASQUE carries WireGuard), and
/// no winning address is remembered for the next connect. What the app already
/// saves (the server name, the opener, the last gateway for its own log) is
/// saved exactly as before — and not for a pinned gateway, which the next
/// connect pins itself.
async fn run_masque_race(
    identity: account::Identity,
    listeners: Listeners,
    lastconn_path: String,
    shape: MasqueShape,
) -> Result<()> {
    if let Some(cached) = lastconn::load(&lastconn_path) {
        crate::sni::adopt(&cached.sni);
        crate::opener::adopt_named(&cached.opener);
    }
    // Spent by the FOREIGN IP state's one immediate second round; a won
    // tunnel arms it again for the next cycle.
    let mut second_round = false;
    loop {
        match race_with_one_refresh(
            &identity,
            &shape,
            &[],
            tls::session_ech(),
            noize_config(),
            RaceRoute::Direct,
        )
        .await
        {
            Ok(win) => {
                second_round = false;
                log::info!(
                    "[+] using cloudflare edge {} ({}) — live family {}",
                    win.endpoint,
                    win.lane.label(),
                    lastconn::family_label(&win.endpoint)
                );
                crate::sni::in_use(&win.sni);
                if !shape.only {
                    let opener = crate::opener::current()
                        .map(|opener| opener.to_string())
                        .unwrap_or_default();
                    lastconn::save_masque(
                        &lastconn_path,
                        &win.endpoint.to_string(),
                        &noize_profile(),
                        if win.lane == masque_race::Lane::H2 {
                            lastconn::CARRIER_MASQUE_H2
                        } else {
                            lastconn::CARRIER_MASQUE_H3
                        },
                        &win.sni,
                        &opener,
                    );
                }
                let peer = win.endpoint;
                let started = Instant::now();
                let ended = match &shape.gool_inner {
                    Some(path) => {
                        crate::modes::gool::run_gool_on_hop(
                            &identity, peer, win.hop, &listeners, path,
                        )
                        .await
                    }
                    None => run_established_tunnel(win.hop, &listeners).await,
                };
                if ended.is_err() && !matches!(ended, Err(AetherError::ExitLocation(_))) {
                    crate::sni::defer_failed();
                }
                if shape.only {
                    reconsider_opener(&ended, started.elapsed());
                }
                if matches!(ended, Err(AetherError::ExitLocation(_))) {
                    crate::handoff::exit_refused().await;
                }
                match ended {
                    Ok(()) => log::warn!("[-] MASQUE tunnel closed; reconnecting"),
                    Err(error) => log::warn!("[-] MASQUE tunnel ended: {error}; reconnecting"),
                }
            }
            Err(RaceEnd::Setup(reason)) => {
                log::warn!("[-] the MASQUE race could not be built: {reason}; retrying shortly");
            }
            Err(end) => {
                // FOREIGN IP only: a round whose handshakes all ran out of
                // time gets one immediate second round with fresh candidates
                // (new fingerprint, new opener, new name rotation) and the
                // handoff backoff cleared, so the user does not have to press
                // connect again. The flag makes it one round, never a loop.
                if second_round_earned(shape.assisted, second_round, &end) {
                    second_round = true;
                    log::warn!(
                        "[*] FOREIGN IP: the first handshake round ran out of time; starting a second round with fresh candidates"
                    );
                    crate::handoff::begin_round();
                    continue;
                }
                log::warn!("[-] no MASQUE candidate won ({end:?}); retrying shortly");
            }
        }
        tokio::time::sleep(masque_reconnect_delay()).await;
    }
}

/// The library's own MASQUE tunnel: the endpoint the caller named is the whole
/// race — both lanes on that one endpoint, the same gates and the same
/// deadlines as every other MASQUE connect — and the hello it named (its ECH
/// key and its noize profile) is the one every candidate offers.
pub(crate) async fn run_masque_tunnel(
    identity: &account::Identity,
    peer: SocketAddr,
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
    listeners: &Listeners,
) -> Result<()> {
    let shape = MasqueShape {
        pinned: vec![peer],
        only: true,
        h2_peer: h2_dial_override(),
        ..MasqueShape::default()
    };
    log::info!("[+] MASQUE shape: {}", shape.summary());
    match race_with_one_refresh(
        identity,
        &shape,
        &[],
        ech,
        noize,
        RaceRoute::Direct,
    )
    .await
    {
        Ok(win) => run_established_tunnel(win.hop, listeners).await,
        Err(end) => {
            log::warn!("[-] the MASQUE tunnel race ended without a winner ({end:?})");
            Err(AetherError::NoCleanEndpoint)
        }
    }
}

/// The shared tail of every MASQUE tunnel, raced or scanned: settle the exit
/// policy, serve the stack, and report how the tunnel ended.
pub(crate) async fn run_established_tunnel(
    mut hop: MasqueHop,
    listeners: &Listeners,
) -> Result<()> {
    let policy = exitloc::Policy::from_env();
    exitloc::settle(&hop.stack, &policy, "masque").await?;

    let tunnel_result = tokio::select! {
        result = &mut hop.exit => result,
        reason = exit_policy_guard(&hop.stack, &policy) => return Err(reason),
        never = listeners.serve(&hop.stack) => match never {},
    };

    match tunnel_result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(AetherError::from(TunnelError::Exited(e.to_string()))),
        Err(e) => Err(AetherError::from(TunnelError::Join(e.to_string()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modes::{H2_TUNNEL_MTU, TUNNEL_MTU, TUNNEL_STAYED_UP};
    use crate::upstream;

    const SOON: std::time::Duration = std::time::Duration::from_secs(10);

    /// 3.5.56: the FOREIGN IP state alone earns one immediate second round,
    /// and only when the round it follows ran out of time.
    #[test]
    fn masque_race_foreign_second_round_runs_once_after_a_timeout() {
        assert!(second_round_earned(true, false, &RaceEnd::TimedOut));
        assert!(!second_round_earned(true, true, &RaceEnd::TimedOut));
        assert!(!second_round_earned(false, false, &RaceEnd::TimedOut));
        assert!(!second_round_earned(true, false, &RaceEnd::Exhausted));
    }

    /// The opener is an h3 thing alone: the h2 lane is built with none, and the
    /// h3 lane uses the round's one opener.
    #[test]
    fn the_opener_belongs_to_the_h3_lane_alone() {
        let opener = Opener {
            stun: true,
            quic_v2: true,
        };
        assert_eq!(lane_opener(masque_race::Lane::H3, opener), opener);
        assert_eq!(
            lane_opener(masque_race::Lane::H2, opener),
            Opener::NONE,
            "the h2 lane is built with no opener at all"
        );
        assert_eq!(
            lane_opener(masque_race::Lane::H2, Opener::NONE),
            Opener::NONE
        );
    }

    /// Every MASQUE shape races, and each one narrows the same race instead of
    /// leaving it: the plain connect, a manual gateway, the organization's
    /// endpoint, the pinned h2 dial, the assisted handshake, an HTTP upstream,
    /// the inner hop of MASQUE over MASQUE and WireGuard over MASQUE.
    #[test]
    fn the_race_reaches_every_masque_shape() {
        fn peer(text: &str) -> SocketAddr {
            text.parse().expect("an address")
        }
        let choices =
            masque_settings::Choices::resolve(false, "", false, "", "", consts::QUIC_PORT);
        let mut draw = || rand::random::<u64>();

        // The plain direct connect: the whole pool, both lanes, both families.
        let plain = MasqueShape::default();
        let plans = plain.plans(choices, &[], &mut draw).expect("a plan");
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].h3.len(), 8, "the whole h3 pool at zero");
        assert_eq!(plans[0].h2.len(), 1022, "the whole free h2 pool queued");
        assert!(plain.summary().contains("plain direct"));

        // A manual gateway: that one endpoint on both lanes, no pool behind it.
        let pinned = MasqueShape {
            pinned: vec![peer("203.0.113.7:443")],
            only: true,
            ..MasqueShape::default()
        };
        let plans = pinned.plans(choices, &[], &mut draw).expect("a plan");
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].h3.len(), 1);
        assert_eq!(plans[0].h2.len(), 1);
        assert_eq!(plans[0].h3[0].endpoint, peer("203.0.113.7:443"));
        assert!(pinned.summary().contains("whole race"));

        // The organization's endpoint: its own race first, the pool behind it.
        let assigned = MasqueShape {
            assigned: Some(peer("203.0.113.9:443")),
            ..MasqueShape::default()
        };
        let plans = assigned.plans(choices, &[], &mut draw).expect("plans");
        assert_eq!(plans.len(), 2, "the assigned endpoint, then the pool");
        assert_eq!(plans[0].h3.len(), 1);
        assert_eq!(plans[0].h3[0].endpoint, peer("203.0.113.9:443"));
        assert_eq!(plans[1].h3.len(), 8, "the pool is the same race");

        // The h2 dial override: the h2 lane alone dials it.
        let h2 = MasqueShape {
            h2_peer: Some(peer("203.0.113.20:443")),
            ..MasqueShape::default()
        };
        let plans = h2.plans(choices, &[], &mut draw).expect("a plan");
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].h2.len(), 1);
        assert_eq!(plans[0].h2[0].endpoint, peer("203.0.113.20:443"));
        assert_eq!(plans[0].h3.len(), 8, "the h3 lane still races the pool");

        // The assisted handshake: the h3 pin, IPv4 alone — the one pin kept.
        let assisted = MasqueShape {
            assisted: true,
            ..MasqueShape::default()
        };
        let plans = assisted.plans(choices, &[], &mut draw).expect("a plan");
        assert_eq!(plans.len(), 1);
        assert_eq!(
            plans[0].h3.len(),
            4,
            "two prefixes, two endings, IPv4 alone"
        );
        assert!(plans[0].h2.is_empty(), "not one h2 candidate is built");

        // An HTTP upstream carries TCP alone: the h2 lane alone.
        let http = MasqueShape {
            http_upstream: true,
            ..MasqueShape::default()
        };
        let plans = http.plans(choices, &[], &mut draw).expect("a plan");
        assert_eq!(plans.len(), 1);
        assert!(plans[0].h3.is_empty());
        assert_eq!(plans[0].h2.len(), 1022);

        // The inner hop of MASQUE over MASQUE avoids the outer hop's own edge.
        let avoid = [peer("162.159.199.2:443").ip()];
        let inner = MasqueShape::default();
        let plans = inner.plans(choices, &avoid, &mut draw).expect("a plan");
        assert_eq!(plans[0].h3.len(), 7);
        assert_eq!(plans[0].h2.len(), 1021);

        // WireGuard over MASQUE: the outer hop is the plain race, the winner
        // carries the WireGuard tunnel.
        let gool = MasqueShape {
            gool_inner: Some("path.wg".to_string()),
            ..MasqueShape::default()
        };
        let plans = gool.plans(choices, &[], &mut draw).expect("a plan");
        assert_eq!(plans[0].h3.len(), 8);
        assert!(gool.summary().contains("WireGuard"));
        assert!(!gool.only, "WireGuard over MASQUE is not a pinned hop");
    }

    /// The stored rows reach the mapping with their `_CHOSEN` flags: a stored
    /// HTTP/2 choice is the h2 lane alone and not one h3 candidate is built.
    #[tokio::test]
    async fn the_stored_rows_reach_the_mapping_with_their_chosen_flags() {
        // The TLS option hold clears AETHER_MASQUE_HTTP2 (the carrier), so this
        // test takes that hold too: upstream first, as the hold asks.
        let _setting = upstream::hold_setting().await;
        let _options = crate::tls::hold_options().await;
        crate::settings::set("AETHER_MASQUE_HTTP2_CHOSEN", "1");
        crate::settings::set("AETHER_MASQUE_HTTP2", "1");
        crate::settings::set("AETHER_IP_CHOSEN", "1");
        crate::settings::set("AETHER_IP", "v6");
        let identity = account::handshake_identity();
        let choices = race_choices(&identity);
        assert!(
            choices.lanes.h2_only(),
            "HTTP/2 chosen by the user: the h2 lane alone"
        );
        assert_eq!(choices.family, masque_settings::FamilyChoice::V6);
        assert_eq!(choices.policy().h3_count(), 0, "no h3 candidate is built");
        assert_eq!(choices.account, masque_settings::AccountKind::Unknown);
        assert_eq!(choices.pool(), masque_race::Pool::Free);
        assert!(choices.summary().contains("h2 lane only"));

        // No stored choice at all: both lanes, both families.
        crate::settings::remove("AETHER_MASQUE_HTTP2_CHOSEN");
        crate::settings::remove("AETHER_IP_CHOSEN");
        let open = race_choices(&identity);
        assert!(!open.lanes.h2_only());
        assert_eq!(open.family, masque_settings::FamilyChoice::Unset);
        assert!(open.policy().udp && open.policy().tcp);
        assert!(open.policy().ipv4 && open.policy().ipv6);
        assert!(!open.policy().prefer_v4);
        for variable in [
            "AETHER_MASQUE_HTTP2_CHOSEN",
            "AETHER_MASQUE_HTTP2",
            "AETHER_IP_CHOSEN",
            "AETHER_IP",
        ] {
            crate::settings::remove(variable);
        }
    }

    /// The reference's winner rule: after the race is decided, a dead winner,
    /// a changed network generation, or a terminal end shuts the winner down
    /// instead of handing it to the tunnel.
    #[test]
    fn a_dead_winner_or_a_changed_network_is_shut_down_not_handed_out() {
        assert!(winner_is_accepted(true, false, false));
        assert!(
            !winner_is_accepted(false, false, false),
            "a winner that ended during the drain is not accepted"
        );
        assert!(
            !winner_is_accepted(true, true, false),
            "a winner won on a network that changed is not accepted"
        );
        assert!(
            !winner_is_accepted(true, false, true),
            "a race that ended with a terminal error hands out no winner"
        );
        // The generation is read again at decision time, not only at the top
        // of the loop: a bump made while the race was draining still loses the
        // winner.
        let started = masque_race::network_generation();
        let _ = masque_race::note_network_change();
        assert!(
            !winner_is_accepted(true, masque_race::network_generation() != started, false),
            "the network generation is re-read after the race"
        );
    }

    #[test]
    fn a_masque_gateway_is_left_once_its_tunnel_ended_twice_in_a_row() {
        let gateway: SocketAddr = "162.159.198.1:443".parse().unwrap();
        let now = Instant::now();
        let rest = std::time::Duration::from_secs(300);
        let mut strikes = GatewayStrikes::default();

        strikes.using(gateway);
        strikes.ended(SOON);
        assert_eq!(strikes.give_up(now, rest), None);
        strikes.using(gateway);
        strikes.ended(SOON);
        assert_eq!(strikes.give_up(now, rest), Some(gateway));
        assert!(strikes.left_out(now).contains(&gateway.ip()));
        assert_eq!(strikes.give_up(now, rest), None);
        assert!(strikes.left_out(now + rest).is_empty());
    }

    #[test]
    fn another_masque_gateway_starts_with_no_strikes() {
        let first: SocketAddr = "162.159.198.1:443".parse().unwrap();
        let second: SocketAddr = "162.159.198.2:443".parse().unwrap();
        let now = Instant::now();
        let rest = std::time::Duration::from_secs(300);
        let mut strikes = GatewayStrikes::default();

        strikes.using(first);
        strikes.ended(SOON);
        strikes.using(second);
        strikes.ended(SOON);
        assert_eq!(strikes.give_up(now, rest), None);
        assert!(strikes.left_out(now).is_empty());
        strikes.using(second);
        assert_eq!(strikes.give_up(now, rest), None);
    }

    #[test]
    fn a_tunnel_that_stayed_up_clears_the_ends_before_it() {
        let gateway: SocketAddr = "162.159.198.1:443".parse().unwrap();
        let now = Instant::now();
        let rest = std::time::Duration::from_secs(300);
        let mut strikes = GatewayStrikes::default();

        strikes.using(gateway);
        strikes.ended(TUNNEL_STAYED_UP * 36);
        strikes.using(gateway);
        strikes.ended(TUNNEL_STAYED_UP * 24);
        assert_eq!(strikes.give_up(now, rest), None);
        strikes.using(gateway);
        strikes.ended(SOON);
        strikes.using(gateway);
        strikes.ended(TUNNEL_STAYED_UP);
        assert_eq!(strikes.give_up(now, rest), None);
        strikes.using(gateway);
        strikes.ended(SOON);
        assert_eq!(strikes.give_up(now, rest), None);
        strikes.using(gateway);
        strikes.ended(SOON);
        assert_eq!(strikes.give_up(now, rest), Some(gateway));
    }

    type Reached = tokio::task::JoinHandle<(Option<String>, String)>;

    async fn h2_masque_server() -> (SocketAddr, Reached) {
        let (address, listener, acceptor) = crate::https::test_server(b"\x02h2").await;
        let reached = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("a connection");
            let tls = tokio_boring::accept(&acceptor, tcp)
                .await
                .expect("a handshake");
            let name = tls
                .ssl()
                .servername(boring::ssl::NameType::HOST_NAME)
                .map(str::to_string);
            let mut connection = h2::server::handshake(tls).await.expect("h2");
            let (request, _answer) = connection
                .accept()
                .await
                .expect("a request")
                .expect("a whole request");
            let authority = request.uri().authority().expect("an authority").to_string();
            (name, authority)
        });
        (address, reached)
    }

    async fn h3_masque_server() -> (SocketAddr, Reached) {
        use quiche::h3::NameValue;

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("a port");
        let address = socket.local_addr().expect("its address");
        let reached = tokio::spawn(async move {
            let pair = account::generate_masque_keypair().expect("a key and a certificate");
            let mut tls =
                boring::ssl::SslContextBuilder::new(boring::ssl::SslMethod::tls()).expect("tls");
            tls.set_certificate(
                &boring::x509::X509::from_pem(&pair.cert_pem).expect("a certificate"),
            )
            .expect("the certificate");
            tls.set_private_key(
                &boring::pkey::PKey::private_key_from_pem(&pair.key_pem).expect("a key"),
            )
            .expect("the key");
            let mut config =
                quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls)
                    .expect("a configuration");
            config
                .set_application_protos(&[consts::ALPN_H3])
                .expect("h3");
            config.set_initial_max_data(1 << 20);
            config.set_initial_max_stream_data_bidi_remote(1 << 20);
            config.set_initial_max_stream_data_uni(1 << 20);
            config.set_initial_max_streams_bidi(8);
            config.set_initial_max_streams_uni(8);
            config.enable_dgram(true, 64, 64);
            let mut h3_config = quiche::h3::Config::new().expect("h3");
            h3_config.enable_extended_connect(true);

            let mut conn: Option<quiche::Connection> = None;
            let mut h3: Option<quiche::h3::Connection> = None;
            let mut packet = vec![0u8; 65535];
            let mut out = vec![0u8; 1500];
            loop {
                let (read, from) = socket.recv_from(&mut packet).await.expect("a packet");
                if conn.is_none() {
                    if read <= 5 || packet[0] & 0xf0 != 0xc0 || packet[1..5] != [0, 0, 0, 1] {
                        continue;
                    }
                    let scid = [7u8; 16];
                    let scid = quiche::ConnectionId::from_ref(&scid);
                    conn = Some(
                        quiche::accept(&scid, None, address, from, &mut config)
                            .expect("a connection"),
                    );
                }
                let conn = conn.as_mut().expect("the connection");
                let _ = conn.recv(&mut packet[..read], quiche::RecvInfo { from, to: address });
                if conn.is_established() && h3.is_none() {
                    h3 =
                        Some(quiche::h3::Connection::with_transport(conn, &h3_config).expect("h3"));
                }
                if let Some(h3) = h3.as_mut() {
                    while let Ok((_, event)) = h3.poll(conn) {
                        if let quiche::h3::Event::Headers { list, .. } = event {
                            let authority = list
                                .iter()
                                .find(|header| header.name() == b":authority")
                                .map(|header| String::from_utf8_lossy(header.value()).into_owned())
                                .expect("an authority");
                            return (conn.server_name().map(str::to_string), authority);
                        }
                    }
                }
                while let Ok((written, sent)) = conn.send(&mut out) {
                    socket
                        .send_to(&out[..written], sent.to)
                        .await
                        .expect("a packet sent");
                }
            }
        });
        (address, reached)
    }

    #[tokio::test]
    async fn the_masque_handshakes_send_the_masque_sni_and_keep_the_authority() {
        let _setting = upstream::hold_setting().await;
        let _options = tls::hold_options().await;
        let identity = account::handshake_identity();
        let startup = std::time::Duration::from_secs(10);

        for (option, sni) in [
            (None, "www.cloudflare.com"),
            (Some(consts::CONNECT_SNI), consts::CONNECT_SNI),
        ] {
            match option {
                Some(name) => crate::settings::set("AETHER_MASQUE_SNI", name),
                None => crate::settings::remove("AETHER_MASQUE_SNI"),
            }
            for h2 in [false, true] {
                if h2 {
                    crate::settings::set("AETHER_MASQUE_HTTP2", "1");
                } else {
                    crate::settings::remove("AETHER_MASQUE_HTTP2");
                }
                for tunnel in [false, true] {
                    let case = format!("--masque-sni {option:?}, h2 {h2}, tunnel {tunnel}");
                    let (address, reached) = if h2 {
                        h2_masque_server().await
                    } else {
                        h3_masque_server().await
                    };
                    let client = async {
                        if tunnel {
                            let mtu = if h2 { H2_TUNNEL_MTU } else { TUNNEL_MTU };
                            let datagram = quic::MAX_DATAGRAM_SIZE;
                            let hop = establish_masque(
                                &identity,
                                Hop {
                                    peer: address,
                                    ech: None,
                                    noize: noize_config(),
                                    h2,
                                    mtu,
                                    datagram,
                                    outer: false,
                                    startup,
                                    label: "test",
                                    min_path_mtu: 0,
                                    candidate: false,
                                    opener: None,
                                    fingerprint: None,
                                },
                            );
                            let _ = hop.await;
                        } else {
                            quick_verify_masque_peer(&identity, address, None, noize_config(), None)
                                .await;
                        }
                    };
                    let (name, authority) = tokio::select! {
                        biased;
                        reached = reached => reached.expect("the server"),
                        () = client => panic!("{case}: the request did not reach the server"),
                    };
                    assert_eq!(name.as_deref(), Some(sni), "{case}");
                    let host = if h2 {
                        "cloudflareaccess.com:443"
                    } else {
                        "cloudflareaccess.com"
                    };
                    assert_eq!(authority, host, "{case}");
                }
            }
        }
    }

    async fn h3_hello_server() -> (
        SocketAddr,
        tokio::task::JoinHandle<tls::client_hello::ClientHello>,
    ) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("a port");
        let address = socket.local_addr().expect("its address");
        let seen = std::sync::Arc::new(std::sync::Mutex::new(
            None::<tls::client_hello::ClientHello>,
        ));
        let caught = seen.clone();
        let hello = tokio::spawn(async move {
            let pair = account::generate_masque_keypair().expect("a key and a certificate");
            let mut tls =
                boring::ssl::SslContextBuilder::new(boring::ssl::SslMethod::tls()).expect("tls");
            tls.set_certificate(
                &boring::x509::X509::from_pem(&pair.cert_pem).expect("a certificate"),
            )
            .expect("the certificate");
            tls.set_private_key(
                &boring::pkey::PKey::private_key_from_pem(&pair.key_pem).expect("a key"),
            )
            .expect("the key");
            tls.set_select_certificate_callback(move |hello| {
                *caught.lock().expect("the ClientHello") =
                    Some(tls::client_hello::parse_body(hello.as_bytes()));
                Ok(())
            });
            let mut config =
                quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls)
                    .expect("a configuration");
            config
                .set_application_protos(&[consts::ALPN_H3])
                .expect("h3");

            let mut conn: Option<quiche::Connection> = None;
            let mut packet = vec![0u8; 65535];
            let mut out = vec![0u8; 1500];
            loop {
                let (read, from) = socket.recv_from(&mut packet).await.expect("a packet");
                if conn.is_none() {
                    if read <= 5 || packet[0] & 0xf0 != 0xc0 || packet[1..5] != [0, 0, 0, 1] {
                        continue;
                    }
                    let scid = [7u8; 16];
                    let scid = quiche::ConnectionId::from_ref(&scid);
                    conn = Some(
                        quiche::accept(&scid, None, address, from, &mut config)
                            .expect("a connection"),
                    );
                }
                let conn = conn.as_mut().expect("the connection");
                let _ = conn.recv(&mut packet[..read], quiche::RecvInfo { from, to: address });
                if let Some(seen) = seen.lock().expect("the ClientHello").take() {
                    return seen;
                }
                while let Ok((written, sent)) = conn.send(&mut out) {
                    socket
                        .send_to(&out[..written], sent.to)
                        .await
                        .expect("a packet sent");
                }
            }
        });
        (address, hello)
    }

    async fn masque_client(
        identity: &account::Identity,
        address: SocketAddr,
        h2: bool,
        tunnel: bool,
    ) {
        if tunnel {
            let mtu = if h2 { H2_TUNNEL_MTU } else { TUNNEL_MTU };
            let datagram = quic::MAX_DATAGRAM_SIZE;
            let startup = std::time::Duration::from_secs(10);
            let hop = establish_masque(
                identity,
                Hop {
                    peer: address,
                    ech: None,
                    noize: noize_config(),
                    h2,
                    mtu,
                    datagram,
                    outer: false,
                    startup,
                    label: "test",
                    min_path_mtu: 0,
                    candidate: false,
                    opener: None,
                    fingerprint: None,
                },
            );
            let _ = hop.await;
        } else {
            quick_verify_masque_peer(identity, address, None, noize_config(), None).await;
        }
    }

    #[tokio::test]
    async fn the_masque_handshakes_take_the_tls13_order_and_the_key_shares_of_the_options() {
        let _setting = upstream::hold_setting().await;
        let _options = tls::hold_options().await;
        crate::settings::set(
            "AETHER_TLS13_CIPHERS",
            "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384",
        );
        crate::settings::set(
            "AETHER_TLS_GROUPS",
            "X25519MLKEM768:X25519:P-256:P-384:P-521",
        );
        crate::settings::set("AETHER_TLS_KEY_SHARES", "X25519MLKEM768:X25519:P-256");
        let identity = account::handshake_identity();
        for h2 in [false, true] {
            for tunnel in [false, true] {
                let case = format!("h2 {h2}, tunnel {tunnel}");
                let hello = masque_hello(&identity, h2, tunnel, &case).await;
                assert_eq!(hello.key_shares(), [0x11ec, 0x001d, 0x0017], "{case}");
                assert_eq!(hello.tls13_suites(), [0x1301, 0x1303, 0x1302], "{case}");
            }
        }
    }

    async fn masque_hello(
        identity: &account::Identity,
        h2: bool,
        tunnel: bool,
        case: &str,
    ) -> tls::client_hello::ClientHello {
        if h2 {
            crate::settings::set("AETHER_MASQUE_HTTP2", "1");
        } else {
            crate::settings::remove("AETHER_MASQUE_HTTP2");
        }
        let (address, hello) = if h2 {
            tls::client_hello::catch().await
        } else {
            h3_hello_server().await
        };
        tokio::select! {
            biased;
            hello = hello => hello.expect("the ClientHello"),
            () = masque_client(identity, address, h2, tunnel) => {
                panic!("{case}: no ClientHello reached the server")
            }
        }
    }

    #[tokio::test]
    async fn the_masque_handshakes_carry_the_extensions_of_the_options() {
        let _setting = upstream::hold_setting().await;
        let _options = tls::hold_options().await;
        crate::settings::set("AETHER_ENABLE_GREASE_SIGALGS", "1");
        crate::settings::set(
            "AETHER_TLS_SIGALGS",
            "mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256",
        );
        crate::settings::set("AETHER_TLS_CERT_COMPRESSION", "brotli");
        crate::settings::set("AETHER_TLS_ALPS", "new");
        crate::settings::set("AETHER_TLS_TRUST_ANCHORS", "11129.9.1");
        crate::settings::set("AETHER_TLS_SERVER_PADDING", "6000");
        crate::settings::set("AETHER_ENABLE_ECH_GREASE", "1");
        let identity = account::handshake_identity();
        for h2 in [false, true] {
            for tunnel in [false, true] {
                let case = format!("h2 {h2}, tunnel {tunnel}");
                let hello = masque_hello(&identity, h2, tunnel, &case).await;
                assert!(hello.has_grease_signature_algorithm(), "{case}");
                assert_eq!(
                    hello.signature_algorithms()[1..],
                    [0x0904, 0x0905, 0x0906, 0x0403, 0x0804],
                    "{case}"
                );
                assert_eq!(hello.cert_compression(), [2], "{case}");
                let protocol = if h2 { b"h2".to_vec() } else { b"h3".to_vec() };
                assert_eq!(hello.alps(0x44cd), Some(vec![protocol]), "{case}");
                assert!(hello.offers_ech(), "{case}");
                assert_eq!(
                    hello.extension(0xca34),
                    Some(&[0, 5, 4, 0xd6, 0x79, 0x09, 0x01][..]),
                    "{case}"
                );
                assert_eq!(hello.server_padding(), Some(6000), "{case}");
            }
        }

        for variable in [
            "AETHER_ENABLE_GREASE_SIGALGS",
            "AETHER_TLS_SIGALGS",
            "AETHER_TLS_CERT_COMPRESSION",
            "AETHER_TLS_ALPS",
            "AETHER_TLS_TRUST_ANCHORS",
            "AETHER_TLS_SERVER_PADDING",
            "AETHER_ENABLE_ECH_GREASE",
        ] {
            crate::settings::remove(variable);
        }
        crate::settings::set("AETHER_DISABLE_OCSP_STAPLING", "1");
        crate::settings::set("AETHER_DISABLE_SCT", "1");
        for h2 in [false, true] {
            let case = format!("h2 {h2}");
            let hello = masque_hello(&identity, h2, false, &case).await;
            assert!(
                !hello.has_extension(5) && !hello.has_extension(18),
                "{case}"
            );
            assert!(!hello.offers_ech(), "{case}");
            assert_eq!(hello.alps(0x44cd), None, "{case}");
        }
    }
}
