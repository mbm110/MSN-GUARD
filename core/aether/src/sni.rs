use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

use crate::consts;
use crate::error::{AetherError, Result};

pub const POOL: &[&str] = &[
    consts::DEFAULT_MASQUE_SNI,
    "cdnjs.cloudflare.com",
    "imagedelivery.net",
    "static.cloudflareinsights.com",
    "developers.cloudflare.com",
    "blog.cloudflare.com",
    "speed.cloudflare.com",
    "dash.cloudflare.com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setting {
    Auto,
    Names(Vec<String>),
}

pub fn parse(value: &str) -> Result<Setting> {
    let value = value.trim();
    if value.is_empty() || value.eq_ignore_ascii_case("auto") {
        return Ok(Setting::Auto);
    }
    let mut names: Vec<String> = Vec::new();
    for piece in value.split(',') {
        let piece = piece.trim();
        if piece.is_empty() {
            return Err(AetherError::Tls(format!(
                "--masque-sni: {value} lists an empty name"
            )));
        }
        if piece.eq_ignore_ascii_case("auto") {
            return Err(AetherError::Tls(format!(
                "--masque-sni: {value} lists auto among names; auto stands alone"
            )));
        }
        let name = crate::quic::masque_sni_of(piece)?;
        if !names.contains(&name) {
            names.push(name);
        }
    }
    Ok(Setting::Names(names))
}

pub fn setting() -> Result<Setting> {
    parse(&crate::settings::var("AETHER_MASQUE_SNI").unwrap_or_default())
}

pub fn order(setting: &Setting, adopted: Option<&str>, offset: usize) -> Vec<String> {
    let mut names: Vec<String> = match setting {
        Setting::Auto => {
            let mut others: Vec<&str> = POOL[1..].to_vec();
            if !others.is_empty() {
                let turn = offset % others.len();
                others.rotate_left(turn);
            }
            std::iter::once(POOL[0])
                .chain(others)
                .map(str::to_string)
                .collect()
        }
        Setting::Names(names) if names.len() > 1 => crate::sni_order::scan_order(names, POOL),
        Setting::Names(names) => names.clone(),
    };
    if let Some(at) = adopted.and_then(|name| names.iter().position(|known| known == name)) {
        let name = names.remove(at);
        names.insert(0, name);
    }
    names
}

#[derive(Clone)]
struct Adopted {
    profile: Option<PathBuf>,
    name: String,
    /// The handshake this name proved on (see [`shape`]).
    shape: String,
    proven: bool,
}

/// The settings that shape a handshake, in one short value: the family the
/// tunnel dials, what goes ahead of an HTTP/3 handshake, and every ClientHello
/// field a fingerprint mode writes. A name is only as good as the handshake it
/// proved on, so the profile a name is saved in records this value beside it —
/// change the fingerprint, the family or the opener and the saved name becomes a
/// name to test again, not a name to trust.
const SHAPED_BY: &[&str] = &[
    "AETHER_IP",
    "AETHER_OPENER",
    "AETHER_TLS_GROUPS",
    "AETHER_TLS_KEY_SHARES",
    "AETHER_DISABLE_GREASE",
    "AETHER_DISABLE_EXTENSION_PERMUTATION",
    "AETHER_DISABLE_SESSION_TICKET",
    "AETHER_TLS_ALPS",
    "AETHER_TLS_CERT_COMPRESSION",
];

/// FNV-1a over each setting's name and value: the same settings give the same
/// value in every process and every build (a `<DefaultHasher>` does not promise
/// that), and unset and empty are the same handshake.
fn shape() -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for key in SHAPED_BY {
        let value = crate::settings::var(key).unwrap_or_default();
        let bytes = key
            .as_bytes()
            .iter()
            .chain(b"=".iter())
            .chain(value.as_bytes())
            .chain(b"\n".iter());
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
    }
    format!("{hash:016x}")
}

/// What a profile file holds: the name on the first line, the handshake it was
/// proved on the second. An older build wrote the name alone; its second line is
/// empty, which no [`shape`] ever is, so that name is re-tested rather than
/// trusted.
struct Saved {
    name: String,
    shape: String,
}

fn read_saved(path: &Path) -> Option<Saved> {
    let text = fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let name = lines.next()?.trim().to_owned();
    if name.is_empty() {
        return None;
    }
    Some(Saved {
        name,
        shape: lines.next().unwrap_or_default().trim().to_owned(),
    })
}

static ADOPTED: Mutex<Option<Adopted>> = Mutex::new(None);

fn offset() -> usize {
    static OFFSET: OnceLock<usize> = OnceLock::new();
    *OFFSET.get_or_init(|| rand::random::<u32>() as usize)
}

fn cache_path(setting: &Setting) -> Option<PathBuf> {
    if !matches!(setting, Setting::Names(names) if names.len() > 1) {
        return None;
    }
    crate::settings::var("AETHER_SNI_CACHE")
        .ok()
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

static RETRIES: Mutex<Option<crate::sni_retry::RetryOrder>> = Mutex::new(None);

static PROOF: Mutex<Option<crate::sni_proof::NameProof>> = Mutex::new(None);

/// Set when the tunnel ends with a name that never answered a keepalive, so the
/// loop above knows the gateway is not to blame.
static STALLED: AtomicBool = AtomicBool::new(false);

/// The names the scan's own proof accepted on the gateway it found, in priority
/// order.
///
/// In memory, for one session and one gateway: it is the list the live tunnel
/// falls back through when the name it is running goes silent, so the next name
/// it tries was proved on this same gateway minutes ago instead of being a guess
/// or a reason to rescan.
static RING: Mutex<Option<Vec<String>>> = Mutex::new(None);

/// Records the accepted names of this run's proof: every name that answered, in
/// the order the scan owes them, the winner first.
pub(crate) fn proven_ring(names: &[String]) {
    if names.is_empty() {
        return;
    }
    *RING.lock().unwrap_or_else(PoisonError::into_inner) = Some(names.to_vec());
}

fn ring() -> Option<Vec<String>> {
    RING.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .filter(|names| !names.is_empty())
}

fn with_proof<R>(check: impl FnOnce(&mut crate::sni_proof::NameProof) -> R) -> R {
    let mut guard = PROOF.lock().unwrap_or_else(PoisonError::into_inner);
    check(guard.get_or_insert_with(Default::default))
}

pub(crate) fn reset_retries() {
    *RETRIES.lock().unwrap_or_else(PoisonError::into_inner) = None;
    *PROOF.lock().unwrap_or_else(PoisonError::into_inner) = None;
    *RING.lock().unwrap_or_else(PoisonError::into_inner) = None;
    STALLED.store(false, Ordering::Relaxed);
}

pub(crate) fn defer_failed() {
    let Some(path) = setting().ok().as_ref().and_then(cache_path) else { return };
    let adopted = ADOPTED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(active) = adopted.as_ref().filter(|a| a.profile.as_ref() == Some(&path)) {
        RETRIES.lock().unwrap_or_else(PoisonError::into_inner)
            .get_or_insert_with(Default::default).defer(&path, active.name.clone());
        log::info!("[*] MASQUE SNI {} deferred after tunnel failure", active.name);
    }
}

pub fn candidates() -> Result<Vec<String>> {
    let setting = setting()?;
    let profile = cache_path(&setting);
    let now = shape();
    let preferred = ADOPTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .filter(|known| known.profile == profile && known.shape == now)
        .map(|known| known.name.clone())
        .or_else(|| {
            profile
                .as_ref()
                .and_then(|path| read_saved(path))
                .filter(|saved| saved.shape == now)
                .map(|saved| saved.name)
        });
    let mut names = order(&setting, preferred.as_deref().map(str::trim), offset());
    // The names this run's proof accepted lead the list, in the order it accepted
    // them: the highest-priority name that answered is the one the tunnel starts
    // on, and each name behind it is a fallback that already proved itself on the
    // gateway the tunnel is dialling. A name the list does not hold keeps its
    // place after them.
    if let Some(ring) = ring() {
        let mut front: Vec<String> = Vec::new();
        for name in &ring {
            if let Some(at) = names.iter().position(|known| known == name) {
                front.push(names.remove(at));
            }
        }
        front.extend(names);
        names = front;
    }
    if let Some(path) = profile.as_ref() {
        if let Some(retries) = RETRIES.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            retries.prioritize(path, &mut names);
        }
    }
    Ok(names)
}

/// The name this profile saved, while the handshake it proved on is still the
/// handshake this run sends.
///
/// The profile records the name alone only when nothing shaped a handshake; once
/// a fingerprint mode, an IP family or an opener is in play, the value beside the
/// name is what decides. A saved name whose handshake no longer matches is still
/// in [`candidates`] — it is a name to test, not a name to trust.
pub(crate) fn trusted_cached() -> Option<String> {
    let setting = setting().ok()?;
    let path = cache_path(&setting)?;
    let now = shape();
    if let Some(known) = ADOPTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .filter(|known| known.profile.as_ref() == Some(&path) && known.shape == now)
    {
        return Some(known.name.clone());
    }
    read_saved(&path)
        .filter(|saved| saved.shape == now)
        .map(|saved| saved.name)
}

pub fn current() -> Result<String> {
    let mut names = candidates()?;
    Ok(names.swap_remove(0))
}

// Legacy gateway metadata is not a validation and must not override the profile.
pub fn adopt(name: &str) {
    if !name.is_empty() && setting().ok().as_ref().and_then(cache_path).is_none() {
        *ADOPTED.lock().unwrap_or_else(PoisonError::into_inner) = Some(Adopted {
            profile: None,
            name: name.to_owned(),
            shape: shape(),
            proven: true,
        });
    }
}

fn persist(path: &Path, name: &str, shape: &str) -> io::Result<()> {
    let tmp = path.with_file_name(format!(".sni-{:x}.tmp", rand::random::<u64>()));
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let body = format!("{name}\n{shape}\n");
    let result = file.write_all(body.as_bytes()).and_then(|_| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

/// The name is carrying the tunnel now.
///
/// Nothing is written to the profile here: an accepted handshake says the edge
/// took the name, not that it will keep answering on it. The save waits for
/// [`keepalive_answered`] with traffic already back through the tunnel.
pub(crate) fn in_use(name: &str) {
    let Ok(setting) = setting() else { return };
    if let Setting::Names(names) = &setting {
        if !names.iter().any(|known| known == name) {
            return;
        }
    }
    let profile = cache_path(&setting);
    with_proof(|proof| proof.begin());
    *ADOPTED.lock().unwrap_or_else(PoisonError::into_inner) = Some(Adopted {
        profile,
        name: name.to_owned(),
        shape: shape(),
        proven: false,
    });
}

/// Bytes came back from the far side through the name in use.
pub(crate) fn returned() {
    with_proof(|proof| proof.returned());
}

/// The edge answered a keepalive. This is where a name is saved, and only when
/// traffic had already come back through it.
pub(crate) fn keepalive_answered() {
    if with_proof(|proof| proof.answered()) {
        save_proven();
    }
}

/// The keepalive went unanswered: the name is put behind the others for this
/// session, and the gateway it ran on is not blamed for it.
pub(crate) fn keepalive_lost() {
    if !with_proof(|proof| proof.stalled()) {
        return;
    }
    STALLED.store(true, Ordering::Relaxed);
    let Ok(setting) = setting() else { return };
    let Some(path) = cache_path(&setting) else { return };
    let adopted = ADOPTED.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(active) = adopted
        .as_ref()
        .filter(|active| active.profile.as_ref() == Some(&path))
    else {
        return;
    };
    RETRIES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert_with(Default::default)
        .defer(&path, active.name.clone());
    log::warn!(
        "[*] MASQUE SNI {} never answered a keepalive; trying the next name on this gateway",
        active.name
    );
}

/// Whether the tunnel that just ended died with a name still on trial.
pub(crate) fn take_stalled() -> bool {
    STALLED.swap(false, Ordering::Relaxed)
}

/// A name the engine's own full check on a gateway proved: handshake, traffic
/// back, and a keepalive that was answered with traffic still coming back. That is
/// the same evidence the live tunnel's own keepalive would produce, so the name is
/// saved now instead of waiting for the tunnel to repeat it.
pub(crate) fn proven_choice(name: &str) {
    in_use(name);
    returned();
    keepalive_answered();
}

fn save_proven() {
    let Ok(setting) = setting() else { return };
    let now = shape();
    let mut adopted = ADOPTED.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(active) = adopted
        .as_mut()
        .filter(|active| !active.proven && active.shape == now)
    else {
        return;
    };
    active.proven = true;
    let name = active.name.clone();
    log::info!("[+] MASQUE SNI {name} answered a keepalive with traffic back; saving it");
    let Some(path) = active.profile.clone() else { return };
    let already = read_saved(&path).is_some_and(|saved| saved.name == name && saved.shape == now);
    if !already {
        if let Err(e) = persist(&path, &name, &now) {
            log::warn!("[-] cannot cache MASQUE SNI {name}: {e}");
        }
    }
}

pub(crate) fn forget() {
    *ADOPTED.lock().unwrap_or_else(PoisonError::into_inner) = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_name_is_saved_only_after_a_keepalive_with_traffic_back() {
        let _options = crate::tls::hold_options().await;
        let path = std::env::temp_dir().join(format!("sni-{:x}", rand::random::<u64>()));
        crate::settings::set("AETHER_SNI_CACHE", path.to_str().unwrap());
        crate::settings::set("AETHER_MASQUE_SNI", "a.test,b.test,c.test");
        fs::write(&path, "stale.test").unwrap();
        reset_retries();
        adopt("b.test");
        assert_eq!(current().unwrap(), "a.test");

        in_use("c.test");
        assert_eq!(fs::read_to_string(&path).unwrap(), "stale.test");
        keepalive_answered();
        assert_eq!(fs::read_to_string(&path).unwrap(), "stale.test");

        returned();
        keepalive_answered();
        // The name on the first line, the handshake it proved on the second.
        assert_eq!(
            fs::read_to_string(&path).unwrap().lines().next(),
            Some("c.test")
        );
        assert_eq!(trusted_cached().as_deref(), Some("c.test"));
        forget();
        assert_eq!(candidates().unwrap(), ["c.test", "a.test", "b.test"]);

        fs::remove_file(path).unwrap();
        crate::settings::remove("AETHER_SNI_CACHE");
        forget();
        reset_retries();
    }

    #[tokio::test]
    async fn a_name_saved_for_one_handshake_is_not_trusted_for_another() {
        let _options = crate::tls::hold_options().await;
        let path = std::env::temp_dir().join(format!("sni-{:x}", rand::random::<u64>()));
        crate::settings::set("AETHER_SNI_CACHE", path.to_str().unwrap());
        crate::settings::set("AETHER_MASQUE_SNI", "a.test,b.test");
        crate::settings::remove("AETHER_TLS_GROUPS");
        reset_retries();

        in_use("b.test");
        returned();
        keepalive_answered();
        assert_eq!(trusted_cached().as_deref(), Some("b.test"));

        // The same name, a handshake it never proved: it has to be tested again.
        crate::settings::set("AETHER_TLS_GROUPS", "X25519:P-256");
        forget();
        assert_eq!(trusted_cached(), None);
        assert_eq!(candidates().unwrap().len(), 2);

        crate::settings::set("AETHER_TLS_GROUPS", "X25519:P-256");
        forget();
        in_use("a.test");
        returned();
        keepalive_answered();
        assert_eq!(trusted_cached().as_deref(), Some("a.test"));

        crate::settings::remove("AETHER_TLS_GROUPS");
        crate::settings::remove("AETHER_SNI_CACHE");
        fs::remove_file(path).ok();
        forget();
        reset_retries();
    }

    #[tokio::test]
    async fn a_name_that_never_answered_moves_behind_the_others() {
        let _options = crate::tls::hold_options().await;
        let path = std::env::temp_dir().join(format!("sni-{:x}", rand::random::<u64>()));
        crate::settings::set("AETHER_SNI_CACHE", path.to_str().unwrap());
        crate::settings::set("AETHER_MASQUE_SNI", "a.test,b.test");
        fs::write(&path, "").unwrap();
        reset_retries();

        in_use("a.test");
        keepalive_lost();
        assert!(take_stalled());
        assert!(!take_stalled());
        forget();
        assert_eq!(candidates().unwrap(), ["b.test", "a.test"]);
        assert_eq!(fs::read_to_string(&path).unwrap(), "");

        fs::remove_file(path).unwrap();
        crate::settings::remove("AETHER_SNI_CACHE");
        forget();
        reset_retries();
    }

    #[tokio::test]
    async fn a_single_name_has_no_profile_to_write() {
        let _options = crate::tls::hold_options().await;
        crate::settings::set("AETHER_MASQUE_SNI", "grok.com");
        reset_retries();
        in_use("grok.com");
        returned();
        keepalive_answered();
        assert_eq!(current().unwrap(), "grok.com");
        forget();
        reset_retries();
    }
}
