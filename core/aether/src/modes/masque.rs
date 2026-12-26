use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use super::{
    count_tunnel_end, exit_policy_guard, masque_tunnel_mtu, noize_config, noize_profile,
    parse_local_v4, scan_settings_from_env, team_endpoint, Listeners, TunnelError, TunnelExit,
};
use crate::error::{AetherError, Result};
use crate::modes::gool::run_gool_tunnel;
use crate::opener::Opener;
use crate::prompt::{select_ip_version, select_scan_mode_str, want_quick_reconnect};
use crate::relay::TaskGuard;
use crate::{
    account, consts, dns, exitloc, lastconn, masque_h2, masque_race, masque_settings, netstack,
    noize, prober, quic, tls,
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

pub(crate) async fn hunt_masque_peer(
    identity: &account::Identity,
    mode_str: &str,
    ip: prober::IpScan,
    avoid: &HashSet<IpAddr>,
) -> Result<SocketAddr> {
    log::info!(
        "[*] hunting for a working MASQUE gateway (deep connect-ip + data-plane verification)"
    );
    let mode = prober::ScanMode::parse(mode_str);
    let probe = prober::MasqueProbe {
        guises: std::sync::Arc::from(prober::guises()?),
        authority: quic::default_authority().to_string(),
        path: quic::default_path().to_string(),
        cert_pem: std::sync::Arc::from(identity.cert_pem.clone()),
        key_pem: std::sync::Arc::from(identity.key_pem.clone()),
        ech_config_list: tls::session_ech().map(std::sync::Arc::from),
        noize: noize_config(),
        ports: prober::MASQUE_PORTS.to_vec(),
        ip,
        local_ipv4: parse_local_v4(&identity.ipv4),
    };

    let best = prober::hunt_best_gateway_avoiding(&probe, mode, avoid).await?;
    let guise = &probe.guises[best.guise];
    if let Some(what) = guise.apart_from(&probe.guises[0]) {
        log::warn!("[-] the scan reached gateways only with {what}; switching to it");
    }
    guise.adopt();
    log::info!(
        "[+] selected MASQUE gateway {}:{} (rtt {:?})",
        best.ip,
        best.port,
        best.rtt
    );
    Ok(SocketAddr::new(best.ip, best.port))
}

fn masque_carrier() -> &'static str {
    if masque_h2::enabled() {
        lastconn::CARRIER_MASQUE_H2
    } else {
        lastconn::CARRIER_MASQUE_H3
    }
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
    let forced = pinned_peer();

    // ==== the family this run was told to use, read once, before anything is
    // remembered or reused ====
    //
    // The row writes AETHER_IP and the engine has to honour it in all three
    // places the choice can leak away: the scan, the SAVED gateway, and the live
    // dial. Reading it here (rather than only inside the scan branch below) is
    // what makes the saved-gateway check able to see it — a v4 gateway from the
    // previous run must not satisfy a v6 run just because it still answers.
    let requested_ip = scan_settings_from_env().1;

    // The plain direct connect races: fixed anycast pools, both carriers, both
    // families. Everything else keeps its own path below, and says why.
    let assigned = if forced.is_none() {
        team_endpoint().filter(crate::handoff::takes)
    } else {
        None
    };
    let h2_peer_pinned = crate::settings::var("AETHER_MASQUE_H2_PEER")
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false);
    match race_exclusion(
        forced.is_some(),
        assigned.is_some(),
        gool_inner.is_some(),
        h2_peer_pinned,
        crate::handoff::via().is_some(),
        crate::upstream::configured().is_some(),
    ) {
        Some(reason) => log::info!("[-] MASQUE race not used: {reason}"),
        None => return run_masque_race(identity, listeners, lastconn_path).await,
    }

    let mut quick_peer: Option<SocketAddr> = None;

    if forced.is_none() {
        if let Some(cached) = lastconn::load(&lastconn_path) {
            crate::sni::adopt(&cached.sni);
            crate::opener::adopt_named(&cached.opener);
        }
        if let Some(assigned) = team_endpoint().filter(crate::handoff::takes) {
            log::info!("[*] verifying the endpoint the organization assigned: {assigned}");
            if quick_verify_masque_peer(&identity, assigned, tls::session_ech(), noize_config(), None)
                .await
            {
                log::info!("[+] the assigned endpoint {assigned} works; skipping the scan");
                quick_peer = Some(assigned);
            } else {
                log::warn!(
                    "[-] the assigned endpoint {assigned} did not answer; falling back to scanning"
                );
            }
        }
    }

    if forced.is_none() && quick_peer.is_none() {
        if let Some(cached) = lastconn::load(&lastconn_path) {
            let mut ring = lastconn::usable_peers(&cached, masque_carrier(), requested_ip.label());
            ring.retain(crate::handoff::takes);
            if !ring.is_empty() && want_quick_reconnect(&cached).await {
                for peer in ring {
                    log::info!(
                        "[*] verifying cached gateway {peer} ({}; this run asks for {}) before reuse",
                        lastconn::family_label(&peer),
                        requested_ip.label()
                    );
                    if quick_verify_masque_peer(&identity, peer, tls::session_ech(), noize_config(), None)
                        .await
                    {
                        log::info!("[+] cached gateway {peer} still works; skipping scan");
                        quick_peer = Some(peer);
                        break;
                    }
                    log::warn!("[-] cached gateway {peer} no longer answers; trying the next one");
                }
                if quick_peer.is_none() {
                    log::warn!("[-] no remembered gateway answers; scanning fresh");
                }
            }
        }
    }

    let (mode_str, ip) = if forced.is_some() || quick_peer.is_some() {
        scan_settings_from_env()
    } else {
        let mode_str = select_scan_mode_str("").await;
        let ip = select_ip_version().await;
        (mode_str, ip)
    };

    let mut last_good_peer: Option<SocketAddr> = None;
    let mut strikes = GatewayStrikes::default();

    loop {
        if forced.is_none() {
            if let Some(peer) = strikes.give_up(Instant::now(), MASQUE_GATEWAY_REST) {
                log::warn!(
                    "[-] gateway {peer} failed {MASQUE_GATEWAY_STRIKES} times in a row; leaving it out of the scans for {:?}",
                    MASQUE_GATEWAY_REST
                );
                last_good_peer = None;
                crate::sni::forget();
                crate::opener::forget();
            }
        }

        let peer = if let Some(p) = quick_peer.take() {
            p
        } else {
            let retried = match last_good_peer {
                Some(p) => {
                    log::info!("[*] retrying last known-good gateway {p} before rescanning");
                    if quick_verify_masque_peer(&identity, p, tls::session_ech(), noize_config(), None)
                        .await
                    {
                        Some(p)
                    } else {
                        log::warn!(
                            "[-] last known-good gateway {p} no longer responds; rescanning"
                        );
                        None
                    }
                }
                None => None,
            };

            match retried {
                Some(p) => p,
                None => match &forced {
                    Some(p) => match p.parse::<SocketAddr>() {
                        Ok(peer) => {
                            log::info!("[+] using forced peer {peer} (probe skipped)");
                            peer
                        }
                        Err(_) => {
                            return Err(AetherError::from(TunnelError::BadPeer(p.to_string())))
                        }
                    },
                    None => match hunt_masque_peer(
                        &identity,
                        &mode_str,
                        ip,
                        &strikes.left_out(Instant::now()),
                    )
                    .await
                    {
                        Ok(peer) => peer,
                        Err(e) => {
                            // HTTP/3's scan probes over UDP. On a carrier that
                            // drops or throttles QUIC every one of them times
                            // out and this returns NoCleanEndpoint, which used
                            // to mean "sleep and scan the same dead path
                            // again" — the app stays on Verifying forever
                            // while HTTP/2 would have answered on the first
                            // try. The peer set is the same for both carriers,
                            // so one retry of the same candidates over TCP is
                            // cheap, and it is the whole reason the H3
                            // option's help text promises the fallback. Only
                            // when the user has NOT already asked for h2:
                            // their run sets AETHER_MASQUE_HTTP2, and
                            // re-probing as h2 then is a no-op that would
                            // loop.
                            // ...and never when a handshake-via is set: that path
                            // needs the HTTP/3 face on purpose (it hands the
                            // connection over after the assisted handshake) and
                            // refuses h2 at startup, so switching carriers here
                            // would only move the failure one step later.
                            if !masque_h2::enabled() && crate::handoff::via().is_none() {
                                log::warn!(
                                    "[-] no usable MASQUE gateway over HTTP/3: {e}; \
                                     retrying the same candidates over HTTP/2"
                                );
                                strikes.forgive();
                                crate::settings::set("AETHER_MASQUE_HTTP2", "1");
                                // The candidates are re-tried unfiltered: a strike
                                // recorded against an edge under h3 says nothing
                                // about its h2 face, and the h3 failure above
                                // already stopped the caller from scanning again.
                                match hunt_masque_peer(&identity, &mode_str, ip, &HashSet::new())
                                    .await
                                {
                                    Ok(peer) => {
                                        log::info!(
                                            "[+] HTTP/2 carried the tunnel where HTTP/3 could not; \
                                             staying on h2 for this session"
                                        );
                                        peer
                                    }
                                    Err(e2) => {
                                        log::warn!(
                                            "[-] no usable MASQUE gateway found on either carrier \
                                             (h3: {e}; h2: {e2}); rescanning shortly"
                                        );
                                        crate::settings::remove("AETHER_MASQUE_HTTP2");
                                        strikes.forgive();
                                        tokio::time::sleep(masque_reconnect_delay()).await;
                                        continue;
                                    }
                                }
                            } else {
                                log::warn!(
                                    "[-] no usable MASQUE gateway found: {e}; rescanning shortly"
                                );
                                strikes.forgive();
                                tokio::time::sleep(masque_reconnect_delay()).await;
                                continue;
                            }
                        }
                    },
                },
            }
        };

        // The live dial's own family, read off the address that is about to be
        // dialled — not off the setting. A second line right before the tunnel
        // says which family the traffic really leaves on, so the log answers
        // "was this v6?" from the connection itself rather than from the menu.
        log::info!(
            "[+] using cloudflare edge {peer} — live family {} (run asked for {})",
            lastconn::family_label(&peer),
            requested_ip.label()
        );
        if requested_ip.want_v6() && !peer.is_ipv6() {
            log::warn!(
                "[-] the run asked for {} but the peer being dialled is {}; a network without that family fell back",
                requested_ip.label(),
                lastconn::family_label(&peer)
            );
        }

        if forced.is_none() {
            let profile = noize_profile();
            lastconn::save_masque(
                &lastconn_path,
                &peer.to_string(),
                &profile,
                masque_carrier(),
                &crate::sni::current()?,
                &crate::opener::current()?.to_string(),
            );
        }

        last_good_peer = Some(peer);
        strikes.using(peer);

        let started = Instant::now();
        let ended = match &gool_inner {
            Some(path) => {
                run_gool_tunnel(&identity, peer, tls::session_ech(), &listeners, path).await
            }
            None => {
                run_masque_tunnel(
                    &identity,
                    peer,
                    tls::session_ech(),
                    noize_config(),
                    &listeners,
                )
                .await
            }
        };
        let stalled = crate::sni::take_stalled();
        if stalled {
            // The name never answered a keepalive; the gateway it ran on is
            // healthy, so it keeps its record and the next attempt takes the
            // next name on the same gateway.
            strikes.excuse();
        } else {
            strikes.ended(started.elapsed());
        }
        if ended.is_err() && !matches!(ended, Err(AetherError::ExitLocation(_))) {
            crate::sni::defer_failed();
        }
        if stalled {
            // Said out loud, with the name that comes next: the tunnel is not
            // being given up on, the name is. The list is the one this run's
            // proof accepted on this gateway, so the next name is a proved one —
            // and while the list still holds a name the connection keeps going.
            match crate::sni::current() {
                Ok(next) => log::warn!(
                    "[-] the name that was running went silent on {peer}; the next accepted name {next} goes up on the same gateway"
                ),
                Err(_) => log::warn!(
                    "[-] every accepted name has now failed on {peer}; nothing is left to try on this gateway"
                ),
            }
        }
        if forced.is_some() {
            reconsider_opener(&ended, started.elapsed());
        }
        if matches!(ended, Err(AetherError::ExitLocation(_))) {
            crate::handoff::exit_refused().await;
        }
        match ended {
            Ok(()) => log::warn!("[-] MASQUE tunnel closed; reconnecting"),
            Err(e) => log::warn!("[-] MASQUE tunnel ended: {e}; reconnecting"),
        }

        tokio::time::sleep(masque_reconnect_delay()).await;
    }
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
    })
}


/// Why this connect must not race: every reason here is a combination the race
/// does not model yet, so its behaviour stays exactly what it was before.
fn race_exclusion(
    forced: bool,
    assigned: bool,
    gool_inner: bool,
    h2_peer: bool,
    assisted: bool,
    upstream: bool,
) -> Option<&'static str> {
    if forced {
        return Some("a manual gateway is pinned");
    }
    if assigned {
        return Some("the organization assigned an endpoint");
    }
    if gool_inner {
        return Some("MASQUE is only the inner hop of a Gool/WarpInWarp run");
    }
    if h2_peer {
        return Some("the HTTP/2 peer is pinned to one endpoint");
    }
    if assisted {
        return Some("the handshake is assisted (foreign IP or a chained hop)");
    }
    if upstream {
        return Some("an upstream proxy carries this run (a chained or custom exit)");
    }
    None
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
struct RaceWin {
    hop: MasqueHop,
    lane: masque_race::Lane,
    endpoint: SocketAddr,
    sni: String,
}

#[derive(Debug)]
enum RaceEnd {
    PinMismatch,
    NetworkChanged,
    Exhausted,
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

/// A loser that came back ready in the drain: shut it down for real instead of
/// leaving its socket and permit open behind a dropped handle.
async fn shutdown_late(mut hop: MasqueHop) {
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

async fn race_once(
    identity: &account::Identity,
    plan: masque_race::Plan,
    names: &[String],
    generation: u64,
    opener: Opener,
    fingerprint: &tls::Fingerprint,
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
            let hop = Hop {
                peer: endpoint,
                ech: tls::session_ech(),
                noize: noize_config(),
                h2: lane == masque_race::Lane::H2,
                mtu: masque_tunnel_mtu(),
                datagram: quic::MAX_DATAGRAM_SIZE,
                outer: true,
                startup: masque_startup_timeout(),
                label,
                min_path_mtu: if lane == masque_race::Lane::H3 {
                    masque_race::H3_MIN_PATH_MTU
                } else {
                    0
                },
                candidate: true,
                opener: Some(lane_opener(lane, opener)),
                fingerprint: Some((*fingerprint).clone()),
            };
            let identity = identity.clone();
            let name_for_task = name.clone();
            tasks.spawn(async move {
                let body = AssertUnwindSafe(async {
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                    let before = tls::pin_rejections();
                    let result = match tokio::time::timeout(
                        budget,
                        establish_name(&identity, hop, name_for_task),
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
    opener: Opener,
    fingerprint: &tls::Fingerprint,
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
    let plan = masque_race::plan(choices.policy(), &mut draw).map_err(RaceEnd::Setup)?;
    let names = crate::sni::candidates().map_err(|error| RaceEnd::Setup(error.to_string()))?;
    log::info!(
        "[*] MASQUE race plan: {} h3 candidate(s), {} h2 candidate(s); server names rotate across admitted candidates in list order: {}",
        plan.h3.len(),
        plan.h2.len(),
        names.join(", ")
    );
    log::info!(
        "[*] one TLS fingerprint and one opener for this whole connect: every candidate of this race uses the same fingerprint, the h3 candidates use the {opener} opener, the h2 candidates have none"
    );
    race_once(
        identity,
        plan,
        &names,
        masque_race::network_generation(),
        opener,
        fingerprint,
    )
    .await
}

/// The race, plus the one authenticated refresh and one full rerun that a final
/// pin failure asks for, bounded by the sixty second deadline.
async fn race_with_one_refresh(identity: &account::Identity) -> std::result::Result<RaceWin, RaceEnd> {
    // Read once per connect, before any candidate exists: the app draws a
    // random fingerprint once per connect, and this snapshot is that one draw
    // for every candidate — in the first round and in the rerun alike.
    let fingerprint = tls::Fingerprint::configured();
    let opener =
        crate::opener::current().map_err(|error| RaceEnd::Setup(error.to_string()))?;
    match race_round(identity, opener, &fingerprint).await {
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
            match tokio::time::timeout(deadline, race_round(&refreshed, opener, &fingerprint)).await {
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

/// The plain direct MASQUE connect: every attempt races fresh, the winner
/// carries the tunnel, and no winning address is remembered for the next
/// connect. What the app already saves (the server name, the opener, the last
/// gateway for its own log) is saved exactly as before.
async fn run_masque_race(
    identity: account::Identity,
    listeners: Listeners,
    lastconn_path: String,
) -> Result<()> {
    if let Some(cached) = lastconn::load(&lastconn_path) {
        crate::sni::adopt(&cached.sni);
        crate::opener::adopt_named(&cached.opener);
    }
    loop {
        match race_with_one_refresh(&identity).await {
            Ok(win) => {
                log::info!(
                    "[+] using cloudflare edge {} ({}) — live family {}",
                    win.endpoint,
                    win.lane.label(),
                    lastconn::family_label(&win.endpoint)
                );
                crate::sni::in_use(&win.sni);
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
                let ended = run_established_tunnel(win.hop, &listeners).await;
                if ended.is_err() && !matches!(ended, Err(AetherError::ExitLocation(_))) {
                    crate::sni::defer_failed();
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
                log::warn!("[-] no MASQUE candidate won ({end:?}); retrying shortly");
            }
        }
        tokio::time::sleep(masque_reconnect_delay()).await;
    }
}


pub(crate) async fn run_masque_tunnel(
    identity: &account::Identity,
    peer: SocketAddr,
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
    listeners: &Listeners,
) -> Result<()> {
    let h2 = masque_h2::enabled();
    let dial = if h2 { masque_h2::h2_peer(peer) } else { peer };

    let mut hop = establish_masque(
        identity,
        Hop {
            peer: dial,
            ech,
            noize,
            h2,
            mtu: masque_tunnel_mtu(),
            datagram: quic::MAX_DATAGRAM_SIZE,
            outer: true,
            startup: masque_startup_timeout(),
            label: "masque",
            min_path_mtu: 0,
            candidate: false,
            opener: None,
            fingerprint: None,
        },
    )
    .await?;

    run_established_tunnel(hop, listeners).await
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

    /// Only the plain direct connect races: a pinned gateway, an assigned
    /// endpoint, an inner hop, a pinned h2 peer, an assisted handshake or an
    /// upstream proxy each keep the path they had, with a reason in the log.
    #[test]
    fn only_the_plain_direct_connect_races() {
        assert_eq!(
            race_exclusion(false, false, false, false, false, false),
            None,
            "a plain direct connect races"
        );
        let pinned = race_exclusion(true, false, false, false, false, false);
        let assigned = race_exclusion(false, true, false, false, false, false);
        let inner = race_exclusion(false, false, true, false, false, false);
        let h2_peer = race_exclusion(false, false, false, true, false, false);
        let assisted = race_exclusion(false, false, false, false, true, false);
        let upstream = race_exclusion(false, false, false, false, false, true);
        for reason in [pinned, assigned, inner, h2_peer, assisted, upstream] {
            let reason = reason.expect("a reason to keep the old path");
            assert!(!reason.is_empty());
        }
        assert_ne!(pinned, assigned);
        assert_ne!(assisted, upstream);
        assert_ne!(inner, h2_peer);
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
