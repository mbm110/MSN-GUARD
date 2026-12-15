use std::collections::HashSet;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

pub const RECENT_CAP: usize = 8;

pub const CARRIER_MASQUE_H3: &str = "masque-h3";
pub const CARRIER_MASQUE_H2: &str = "masque-h2";
pub const CARRIER_WIREGUARD: &str = "wireguard";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LastConnection {
    pub peer: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub carrier: String,
    #[serde(default)]
    pub recent: Vec<String>,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub opener: String,
    /// The address family the gateway above was PROVED on: "ipv4" or "ipv6".
    ///
    /// Written together with the peer, so a gateway that was found and proved on
    /// one family can never answer a scan that asked for the other one. An older
    /// file has no such line; its ring is then taken at face value, exactly as it
    /// was before this field existed.
    #[serde(default)]
    pub ip: String,
}

/// The family label of `addr`, in the same words `IpScan::label` uses, so the
/// saved family and the requested family are compared without a translation
/// table: "ipv4" or "ipv6".
pub fn family_label(addr: &SocketAddr) -> &'static str {
    if addr.is_ipv6() {
        "ipv6"
    } else {
        "ipv4"
    }
}

pub fn load(path: &str) -> Option<LastConnection> {
    let text = std::fs::read_to_string(path).ok()?;
    toml::from_str(&text).ok()
}

pub fn save(path: &str, peer: &str, profile: &str, carrier: &str) {
    let previous = load(path).unwrap_or_default();
    save_masque(
        path,
        peer,
        profile,
        carrier,
        &previous.sni,
        &previous.opener,
    );
}

pub fn save_masque(path: &str, peer: &str, profile: &str, carrier: &str, sni: &str, opener: &str) {
    let previous = load(path);
    let carried_over = previous
        .as_ref()
        .filter(|c| c.carrier.is_empty() || c.carrier == carrier)
        .map(|c| c.recent.clone())
        .unwrap_or_default();

    let mut recent: Vec<String> = vec![peer.to_string()];
    for entry in carried_over {
        if entry != peer && recent.len() < RECENT_CAP {
            recent.push(entry);
        }
    }

    let conn = LastConnection {
        peer: peer.to_string(),
        profile: profile.to_string(),
        carrier: carrier.to_string(),
        recent,
        sni: sni.to_string(),
        opener: opener.to_string(),
        // The family is read off the address itself, never from a setting: this
        // is the family the gateway was actually proved on, and the only thing a
        // later run may trust.
        ip: peer
            .parse::<SocketAddr>()
            .map(|addr| family_label(&addr).to_string())
            .unwrap_or_default(),
    };

    match toml::to_string_pretty(&conn) {
        Ok(text) => {
            if let Err(e) = std::fs::write(path, text) {
                log::debug!("[lastconn] failed to save {path}: {e}");
            }
        }
        Err(e) => log::debug!("[lastconn] failed to encode: {e}"),
    }
}

/// The gateways of `cached` a run that asks for `want` may try, newest first.
///
/// `want` is the family label the engine was told to scan with — the words of
/// `IpScan::label` ("ipv4", "ipv6", "dual-stack"). A gateway proved on the other
/// family is not a candidate: the saved gateway has to follow the same choice the
/// scan and the live connection follow, or picking IPv6 would still connect to
/// the IPv4 edge the previous run remembered.
pub fn usable_peers(cached: &LastConnection, carrier: &str, want: &str) -> Vec<SocketAddr> {
    if !cached.carrier.is_empty() && cached.carrier != carrier {
        log::debug!(
            "[lastconn] ignoring gateways saved for {} while running {carrier}",
            cached.carrier
        );
        return Vec::new();
    }

    let wanted: Option<bool> = match want {
        "ipv4" => Some(false),
        "ipv6" => Some(true),
        _ => None,
    };

    // The saved gateway's own family, checked before the ring is walked: one
    // line in the log that says why the remembered edge is being left alone.
    if let (Some(v6), false) = (wanted, cached.ip.is_empty()) {
        let saved_is_v6 = cached.ip.eq_ignore_ascii_case("ipv6");
        if saved_is_v6 != v6 {
            log::info!(
                "[lastconn] the saved gateway {} was proved on {} while this run asks for {}; not reusing it",
                cached.peer,
                cached.ip,
                want
            );
            return Vec::new();
        }
    }

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in std::iter::once(&cached.peer).chain(cached.recent.iter()) {
        if let Ok(addr) = raw.parse::<SocketAddr>() {
            // A ring carried over from an older build can hold both families:
            // the per-peer check keeps the choice true even then.
            if wanted.is_some_and(|v6| addr.is_ipv6() != v6) {
                continue;
            }
            if seen.insert(addr) {
                out.push(addr);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> String {
        let mut path = std::env::temp_dir();
        path.push(format!("aether-lastconn-{tag}-{}.toml", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path.to_string_lossy().to_string()
    }

    #[test]
    fn the_newest_gateway_leads_the_ring() {
        let path = scratch("ring");
        save(&path, "1.1.1.1:443", "gfw", CARRIER_MASQUE_H3);
        save(&path, "1.0.0.1:443", "gfw", CARRIER_MASQUE_H3);
        save(&path, "1.1.1.1:443", "gfw", CARRIER_MASQUE_H3);
        let loaded = load(&path).expect("it was just written");
        assert_eq!(loaded.peer, "1.1.1.1:443");
        assert_eq!(loaded.recent, vec!["1.1.1.1:443", "1.0.0.1:443"]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_ring_never_grows_past_its_cap() {
        let path = scratch("cap");
        for n in 0..20u8 {
            save(
                &path,
                &format!("10.0.0.{n}:443"),
                "balanced",
                CARRIER_WIREGUARD,
            );
        }
        let loaded = load(&path).expect("it was just written");
        assert_eq!(loaded.recent.len(), RECENT_CAP);
        assert_eq!(loaded.recent[0], "10.0.0.19:443");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_file_written_by_an_older_build_still_loads() {
        let path = scratch("legacy");
        std::fs::write(&path, "peer = \"1.1.1.1:443\"\nprofile = \"gfw\"\n").expect("write");
        let loaded = load(&path).expect("it was just written");
        assert_eq!(loaded.peer, "1.1.1.1:443");
        assert!(loaded.recent.is_empty());
        assert!(loaded.carrier.is_empty());
        // An older file has no family line: its ring is taken at face value, so
        // a build that upgrades over it does not lose its remembered gateway.
        assert!(loaded.ip.is_empty());
        assert_eq!(
            usable_peers(&loaded, CARRIER_MASQUE_H2, "dual-stack"),
            vec!["1.1.1.1:443".parse::<SocketAddr>().expect("an address")]
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_gateway_is_saved_with_the_family_it_was_proved_on() {
        let path = scratch("family");
        save_masque(
            &path,
            "1.1.1.1:443",
            "gfw",
            CARRIER_MASQUE_H2,
            "chatgpt.com",
            "auto",
        );
        assert_eq!(load(&path).expect("written").ip, "ipv4");
        save_masque(
            &path,
            "[2606:4700:103::1]:443",
            "gfw",
            CARRIER_MASQUE_H2,
            "chatgpt.com",
            "auto",
        );
        assert_eq!(load(&path).expect("written").ip, "ipv6");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_v6_run_never_reuses_a_gateway_proved_on_v4() {
        let path = scratch("cross-family");
        save_masque(
            &path,
            "1.1.1.1:443",
            "gfw",
            CARRIER_MASQUE_H2,
            "chatgpt.com",
            "auto",
        );
        let cached = load(&path).expect("written");
        assert!(
            usable_peers(&cached, CARRIER_MASQUE_H2, "ipv6").is_empty(),
            "an IPv4 gateway may never answer an IPv6 run"
        );
        assert_eq!(usable_peers(&cached, CARRIER_MASQUE_H2, "ipv4").len(), 1);
        // Both keeps the ring: the winner's own family is recorded when it is
        // saved, so the next run can fall back on it honestly.
        assert_eq!(usable_peers(&cached, CARRIER_MASQUE_H2, "dual-stack").len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gateways_proved_on_one_carrier_are_not_reused_on_another() {
        let cached = LastConnection {
            peer: "1.1.1.1:1701".to_string(),
            profile: String::new(),
            carrier: CARRIER_MASQUE_H3.to_string(),
            recent: vec!["1.1.1.1:1701".to_string()],
            sni: String::new(),
            opener: String::new(),
            ip: "ipv4".to_string(),
        };
        assert!(usable_peers(&cached, CARRIER_MASQUE_H2, "dual-stack").is_empty());
        assert_eq!(usable_peers(&cached, CARRIER_MASQUE_H3, "dual-stack").len(), 1);
    }

    #[test]
    fn unparsable_and_repeated_entries_are_dropped() {
        let cached = LastConnection {
            peer: "not-an-address".to_string(),
            profile: String::new(),
            carrier: String::new(),
            recent: vec!["1.1.1.1:443".to_string(), "1.1.1.1:443".to_string()],
            sni: String::new(),
            opener: String::new(),
            ip: String::new(),
        };
        assert_eq!(
            usable_peers(&cached, CARRIER_MASQUE_H3, "dual-stack"),
            vec!["1.1.1.1:443".parse::<SocketAddr>().expect("an address")]
        );
    }

    #[test]
    fn an_older_ring_carrying_both_families_is_filtered_per_peer() {
        let cached = LastConnection {
            peer: "1.1.1.1:443".to_string(),
            profile: String::new(),
            carrier: CARRIER_MASQUE_H2.to_string(),
            recent: vec![
                "[2606:4700:103::1]:443".to_string(),
                "1.0.0.1:443".to_string(),
            ],
            sni: String::new(),
            opener: String::new(),
            // No saved family: the ring was written before the field existed.
            ip: String::new(),
        };
        let v6 = usable_peers(&cached, CARRIER_MASQUE_H2, "ipv6");
        assert_eq!(v6.len(), 1);
        assert!(v6[0].is_ipv6());
        let v4 = usable_peers(&cached, CARRIER_MASQUE_H2, "ipv4");
        assert_eq!(v4.len(), 2);
        assert!(v4.iter().all(|addr| addr.is_ipv4()));
    }
}
