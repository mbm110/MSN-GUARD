use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use super::{count_tunnel_end, exit_policy_guard, masque_tunnel_mtu, Listeners};
use crate::error::{AetherError, Result};
use crate::modes::endpoints::mim_endpoints_from_env;
use crate::modes::masque::{
    hop_shape, masque_reconnect_delay, masque_startup_timeout, race_direct, race_through,
    reconsider_opener,
};
use crate::relay::join_outcome;
use crate::{account, exitloc, quic, tls};

const MASQUE_DATAGRAM_OVERHEAD: usize = quic::MAX_DATAGRAM_SIZE - super::TUNNEL_MTU;

/// The datagram budget and the inner MTU one inner candidate leaves: the outer
/// link's own budget minus the header of the family its inner edge belongs to.
pub(crate) fn mim_inner_budget(outer_mtu: usize, inner_peer: SocketAddr, h2: bool) -> (usize, usize) {
    if h2 {
        let mtu = outer_mtu.saturating_sub(100).clamp(576, 1500);
        return (quic::MAX_DATAGRAM_SIZE, mtu);
    }

    let headers = if inner_peer.is_ipv4() { 28 } else { 48 };
    let datagram = outer_mtu
        .saturating_sub(headers)
        .clamp(quic::MIN_DATAGRAM_SIZE, quic::MAX_DATAGRAM_SIZE);
    let mtu = datagram
        .saturating_sub(MASQUE_DATAGRAM_OVERHEAD)
        .clamp(576, 1500);
    (datagram, mtu)
}

pub(crate) fn mim_inner_startup() -> std::time::Duration {
    masque_startup_timeout().min(std::time::Duration::from_secs(12))
}

/// The MASQUE over MASQUE connect: the outer hop races the anycast pool, the
/// inner hop races the same pool through that outer tunnel. Each race is the
/// same race as every other MASQUE connect — the same candidate counts, the
/// same lane gates, the same deadlines — and each hop avoids the other's edge
/// so the two never share one. A pinned edge is that hop's whole race.
pub(crate) async fn run_mim(
    primary: account::Identity,
    secondary: account::Identity,
    listeners: Listeners,
) -> Result<()> {
    let _handoff = crate::handoff::session();
    tls::forget_logged_shape();
    let pinned = mim_endpoints_from_env()?;

    match (pinned.outer, pinned.inner) {
        (Some(outer), Some(inner)) => log::info!(
            "[+] masque-in-masque endpoints given by hand: {outer} (outer) and {inner} (inner); each hop races its pinned edge alone"
        ),
        (Some(outer), None) => log::info!(
            "[+] outer masque-in-masque endpoint given by hand: {outer}; the inner hop races the pool"
        ),
        (None, Some(inner)) => log::info!(
            "[+] inner masque-in-masque endpoint given by hand: {inner}; the outer hop races the pool"
        ),
        (None, None) => {}
    }

    let mut consecutive_fails: u32 = 0;
    const MAX_CONSECUTIVE_FAILS: u32 = 2;

    loop {
        // The outer hop: the fixed pool, both lanes, both families, the stored
        // rows narrowing it the same way they narrow the direct connect. The
        // inner hop's hand-pinned edge is left out of it.
        let outer_shape = hop_shape(pinned.outer, false);
        let avoid_inner: Vec<IpAddr> = pinned.inner.map(|peer| peer.ip()).into_iter().collect();
        log::info!("[+] outer MASQUE shape: {}", outer_shape.summary());
        let outer = match race_direct(&primary, &outer_shape, &avoid_inner).await {
            Ok(win) => win,
            Err(end) => {
                log::warn!("[-] no outer MASQUE candidate won ({end:?}); retrying shortly");
                tokio::time::sleep(masque_reconnect_delay()).await;
                continue;
            }
        };
        log::info!(
            "[+] outer masque-in-masque hop won: {} ({})",
            outer.endpoint,
            outer.lane.label()
        );

        // The inner hop: the same race, every candidate reached through its own
        // loopback forwarder on the outer tunnel, the outer hop's edge left out.
        let outer_mtu = masque_tunnel_mtu();
        let inner_shape = hop_shape(pinned.inner, true);
        let avoid_outer = [outer.endpoint.ip()];
        log::info!("[+] inner MASQUE shape: {}", inner_shape.summary());
        let inner = match race_through(
            &secondary,
            &outer.hop.stack,
            outer_mtu,
            &inner_shape,
            &avoid_outer,
        )
        .await
        {
            Ok(win) => win,
            Err(end) => {
                log::warn!("[-] no inner MASQUE candidate won ({end:?}); retrying shortly");
                tokio::time::sleep(masque_reconnect_delay()).await;
                continue;
            }
        };

        let policy = exitloc::Policy::from_env();
        exitloc::settle(&inner.hop.stack, &policy, "masque-in-masque").await?;

        log::info!(
            "[+] masque-in-masque ready: {} (outer, {}) and {} (inner, {})",
            outer.endpoint,
            outer.lane.label(),
            inner.endpoint,
            inner.lane.label()
        );

        #[derive(PartialEq)]
        enum Winner {
            Outer,
            Inner,
            Policy,
        }

        let mut outer_hop = outer.hop;
        let mut inner_hop = inner.hop;
        let started = Instant::now();
        let (outcome, winner) = tokio::select! {
            result = &mut outer_hop.exit => (join_outcome("outer masque tunnel", result), Winner::Outer),
            result = &mut inner_hop.exit => (join_outcome("inner masque tunnel", result), Winner::Inner),
            never = listeners.serve(&inner_hop.stack) => match never {},
            reason = exit_policy_guard(&inner_hop.stack, &policy) => (Err(reason), Winner::Policy),
        };

        if winner != Winner::Outer {
            outer_hop.exit.abort();
            let _ = (&mut outer_hop.exit).await;
        }
        if winner != Winner::Inner {
            inner_hop.exit.abort();
            let _ = (&mut inner_hop.exit).await;
        }

        let ended = outcome;
        if pinned.outer.is_some() {
            reconsider_opener(&ended, started.elapsed());
        }
        if matches!(ended, Err(AetherError::ExitLocation(_))) {
            crate::handoff::exit_refused().await;
        }
        match &ended {
            Ok(()) => log::warn!("[-] masque-in-masque tunnel closed; reconnecting"),
            Err(e) => log::warn!("[-] masque-in-masque tunnel ended: {e}; reconnecting"),
        }
        consecutive_fails = count_tunnel_end(consecutive_fails, started.elapsed());
        if consecutive_fails >= MAX_CONSECUTIVE_FAILS {
            log::warn!(
                "[-] masque-in-masque failed {consecutive_fails} times in a row; the next race starts fresh"
            );
            crate::sni::forget();
            crate::opener::forget();
            consecutive_fails = 0;
        }

        tokio::time::sleep(masque_reconnect_delay()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modes::{H2_TUNNEL_MTU, TUNNEL_MTU};

    #[test]
    fn an_inner_quic_datagram_fits_inside_the_outer_link() {
        let inner: SocketAddr = "162.159.192.1:443".parse().unwrap();
        let (datagram, mtu) = mim_inner_budget(TUNNEL_MTU, inner, false);

        assert!(
            datagram + 28 <= TUNNEL_MTU,
            "a {datagram} byte datagram plus headers must fit {TUNNEL_MTU}"
        );
        assert!(
            datagram >= quic::MIN_DATAGRAM_SIZE,
            "quic needs at least 1200"
        );
        assert!(
            mtu < datagram,
            "the inner link has to leave room for quic itself"
        );
    }

    #[test]
    fn an_ipv6_inner_hop_leaves_room_for_the_bigger_header() {
        let v4: SocketAddr = "162.159.192.1:443".parse().unwrap();
        let v6: SocketAddr = "[2606:4700:d0::a29f:c001]:443".parse().unwrap();

        let (over_v4, _) = mim_inner_budget(TUNNEL_MTU, v4, false);
        let (over_v6, _) = mim_inner_budget(TUNNEL_MTU, v6, false);
        assert!(
            over_v6 < over_v4,
            "{over_v6} should leave more room than {over_v4}"
        );
        assert!(over_v6 + 48 <= TUNNEL_MTU);
    }

    #[test]
    fn an_http2_pair_keeps_the_full_datagram_budget() {
        let inner: SocketAddr = "162.159.192.1:443".parse().unwrap();
        let (datagram, mtu) = mim_inner_budget(H2_TUNNEL_MTU, inner, true);

        assert_eq!(datagram, quic::MAX_DATAGRAM_SIZE);
        assert!(
            mtu < H2_TUNNEL_MTU,
            "the inner link stays under the outer one"
        );
    }
}
