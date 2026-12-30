//! The Proton inner session arm: a caller-written identity file and a caller
//! supplied peer endpoint. No provisioning, no WARP identity, no endpoint pool.

use std::net::{Ipv4Addr, SocketAddr};

use crate::account::Identity;
use crate::config::{self, ConfigError};
use crate::modes::wireguard::establish_wg;
use crate::modes::Listeners;
use crate::AetherError;

/// The setting that names the caller-written identity file.
pub(crate) const IDENTITY_SETTING: &str = "AETHER_PROTON_IDENTITY";

/// The setting that names the peer endpoint this session dials.
pub(crate) const PEER_SETTING: &str = "AETHER_PROTON_PEER";

/// An inner session: the caller's identity and the one peer it dials.
pub(crate) struct ProtonSession {
    pub(crate) identity: Identity,
    pub(crate) peer: SocketAddr,
}

fn damaged(reason: &str, path: &str) -> AetherError {
    AetherError::from(ConfigError::Damaged {
        reason: reason.to_string(),
        path: path.to_string(),
        moved: None,
    })
}

fn setting(key: &str) -> Option<String> {
    crate::settings::var(key)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Reads the two settings, then loads and checks the identity they name.
pub(crate) fn load_session() -> crate::Result<ProtonSession> {
    load_session_from(setting(IDENTITY_SETTING), setting(PEER_SETTING))
}

/// The whole of the arm's configuration handling, with the settings passed in
/// so it can be exercised without a process environment.
///
/// There is no provisioning here and no WARP identity: everything comes from
/// the caller's file and the caller's peer. A missing or invalid value is an
/// error, never a fallback.
pub(crate) fn load_session_from(
    identity_path: Option<String>,
    peer: Option<String>,
) -> crate::Result<ProtonSession> {
    let path = identity_path.ok_or_else(|| damaged("proton_identity_missing", ""))?;

    let peer_text = peer.ok_or_else(|| damaged("proton_peer_missing", &path))?;
    let peer: SocketAddr = peer_text
        .parse()
        .map_err(|_| damaged("proton_peer_invalid", &path))?;

    if !std::path::Path::new(&path).exists() {
        return Err(damaged("proton_identity_missing", &path));
    }

    // The caller's file, through the same loader every other identity uses.
    let identity =
        config::load_strict(&path)?.ok_or_else(|| damaged("proton_identity_missing", &path))?;

    if identity.client_id != [0u8; 3] {
        // A non-zero client id makes the engine rewrite bytes 1..4 of every
        // handshake packet, which only the WARP peers expect.
        return Err(damaged("proton_client_id_not_zero", &path));
    }

    if identity.ipv4.parse::<Ipv4Addr>().is_err() {
        return Err(damaged("proton_local_ipv4_invalid", &path));
    }

    Ok(ProtonSession { identity, peer })
}

/// Establishes the inner session to the configured peer and serves on it.
pub(crate) async fn run_proton(
    session: ProtonSession,
    listeners: Listeners,
) -> crate::Result<()> {
    log::info!(
        "[+] proton: inner session to {} over the local address {}",
        session.peer,
        session.identity.ipv4
    );
    let (stack, exit) = establish_wg(
        &session.identity,
        session.peer,
        crate::modes::wg_tunnel_mtu(),
        false,
        crate::modes::wireguard::wg_keepalive_secs(),
        "proton",
    )
    .await?;

    let result = tokio::select! {
        joined = exit => match joined {
            Ok(result) => result,
            Err(e) => Err(AetherError::from(crate::modes::TunnelError::Labelled {
                label: "proton".to_string(),
                reason: e.to_string(),
            })),
        },
        never = listeners.serve(&stack) => match never {},
    };
    drop(stack);
    result
}

#[cfg(test)]
mod tests {
    use base64::Engine;

    use crate::prompt::Protocol;

    const STANDARD: base64::engine::general_purpose::GeneralPurpose =
        base64::engine::general_purpose::STANDARD;

    fn key(value: u8) -> String {
        STANDARD.encode([value; 32])
    }

    #[test]
    fn a_damaged_client_id_is_explicit() {
        use base64::Engine;
        let key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let path = identity_file("bad-cid", &key, &key, "!!not-base64!!");
        let refused = match super::load_session_from(Some(path), Some("162.159.192.1:2408".into())) {
            Ok(_) => panic!("a damaged client_id must be refused"),
            Err(e) => e.to_string(),
        };
        assert!(refused.contains("proton_client_id_invalid"), "{refused}");
    }

    fn identity_file(name: &str, private: &str, peer_key: &str, client_id: &str) -> String {
        let path = std::env::temp_dir().join(format!("proton-{}-{name}.toml", std::process::id()));
        let body = format!(
            "device_id = \"proton\"\n\
             access_token = \"\"\n\
             ipv4 = \"10.2.0.2\"\n\
             ipv6 = \"\"\n\
             wg_private_key = \"{private}\"\n\
             wg_peer_public_key = \"{peer_key}\"\n\
             client_id = \"{client_id}\"\n"
        );
        std::fs::write(&path, body).expect("write the identity file");
        path.to_string_lossy().to_string()
    }

    fn reason(result: crate::Result<super::ProtonSession>) -> String {
        match result {
            Ok(_) => panic!("expected an explicit failure, got a session"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn the_proton_variant_parses() {
        assert_eq!(Protocol::parse("proton"), Protocol::Proton);
        assert_eq!(Protocol::parse("  PROTON  "), Protocol::Proton);
    }

    #[test]
    fn an_unknown_variant_is_still_not_proton() {
        // Existing parsing is unchanged: an unknown word still falls to MASQUE.
        assert_eq!(Protocol::parse("protonx"), Protocol::Masque);
        assert_eq!(Protocol::parse("proto"), Protocol::Masque);
        assert_eq!(Protocol::parse(""), Protocol::Masque);
    }

    #[test]
    fn the_exact_identity_shape_loads() {
        let path = identity_file("exact", &key(7), &key(9), "");
        let session = super::load_session_from(Some(path), Some("9.9.9.9:51820".to_string()))
            .expect("the exact shape must load");
        assert_eq!(session.identity.wg_private_key, [7u8; 32]);
        assert_eq!(session.identity.wg_peer_public_key, [9u8; 32]);
        assert_eq!(session.identity.ipv4, "10.2.0.2");
        assert_eq!(session.identity.client_id, [0u8; 3]);
        assert_eq!(session.peer.port(), 51820);
    }

    #[test]
    fn a_missing_identity_file_is_explicit() {
        let missing = std::env::temp_dir().join("proton-absent-identity.toml");
        let text = reason(super::load_session_from(
            Some(missing.to_string_lossy().to_string()),
            Some("9.9.9.9:51820".to_string()),
        ));
        assert!(text.contains("proton_identity_missing"), "{text}");
    }

    #[test]
    fn an_absent_identity_setting_is_explicit() {
        let text = reason(super::load_session_from(None, Some("9.9.9.9:51820".to_string())));
        assert!(text.contains("proton_identity_missing"), "{text}");
    }

    #[test]
    fn an_invalid_key_is_explicit() {
        let path = identity_file("badkey", "not-base64!!", &key(9), "");
        let text = reason(super::load_session_from(Some(path), Some("9.9.9.9:51820".to_string())));
        assert!(text.contains("wg_private_key"), "{text}");
    }

    #[test]
    fn a_short_key_is_explicit() {
        let path = identity_file("shortkey", &STANDARD.encode([1u8; 16]), &key(9), "");
        let text = reason(super::load_session_from(Some(path), Some("9.9.9.9:51820".to_string())));
        assert!(text.contains("wg_private_key"), "{text}");
    }

    #[test]
    fn a_nonzero_client_id_is_rejected() {
        let path = identity_file("clientid", &key(7), &key(9), &STANDARD.encode([1u8, 2, 3]));
        let text = reason(super::load_session_from(Some(path), Some("9.9.9.9:51820".to_string())));
        assert!(text.contains("proton_client_id_not_zero"), "{text}");
    }

    #[test]
    fn zero_client_id_is_the_default_and_keeps_the_packet_untouched() {
        // The loader leaves client_id at [0;3], and the engine's client-id step
        // copies those three bytes over bytes 1..4 of a handshake packet, which
        // is the identity transform for a packet those bytes are already zero in.
        let path = identity_file("zeroid", &key(7), &key(9), "");
        let session = super::load_session_from(Some(path), Some("9.9.9.9:51820".to_string()))
            .expect("loads");
        assert_eq!(session.identity.client_id, [0u8; 3]);
        let mut packet = vec![1u8, 0, 0, 0, 0xAA];
        let before = packet.clone();
        packet[1..4].copy_from_slice(&session.identity.client_id);
        assert_eq!(packet, before);
    }

    #[test]
    fn a_missing_peer_is_explicit() {
        let path = identity_file("nopeer", &key(7), &key(9), "");
        let text = reason(super::load_session_from(Some(path), None));
        assert!(text.contains("proton_peer_missing"), "{text}");
    }

    #[test]
    fn an_invalid_peer_is_explicit() {
        let path = identity_file("badpeer", &key(7), &key(9), "");
        let text = reason(super::load_session_from(
            Some(path),
            Some("not-an-endpoint".to_string()),
        ));
        assert!(text.contains("proton_peer_invalid"), "{text}");
    }
}
