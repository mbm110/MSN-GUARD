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
    proven: bool,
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

fn with_proof<R>(check: impl FnOnce(&mut crate::sni_proof::NameProof) -> R) -> R {
    let mut guard = PROOF.lock().unwrap_or_else(PoisonError::into_inner);
    check(guard.get_or_insert_with(Default::default))
}

pub(crate) fn reset_retries() {
    *RETRIES.lock().unwrap_or_else(PoisonError::into_inner) = None;
    *PROOF.lock().unwrap_or_else(PoisonError::into_inner) = None;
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
    let preferred = ADOPTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .filter(|known| known.profile == profile)
        .map(|known| known.name.clone())
        .or_else(|| profile.as_ref().and_then(|path| fs::read_to_string(path).ok()));
    let mut names = order(&setting, preferred.as_deref().map(str::trim), offset());
    if let Some(path) = profile.as_ref() {
        if let Some(retries) = RETRIES.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            retries.prioritize(path, &mut names);
        }
    }
    Ok(names)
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
            proven: true,
        });
    }
}

fn persist(path: &Path, name: &str) -> io::Result<()> {
    let tmp = path.with_file_name(format!(".sni-{:x}.tmp", rand::random::<u64>()));
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let result = file.write_all(name.as_bytes()).and_then(|_| fs::rename(&tmp, path));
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

fn save_proven() {
    let Ok(setting) = setting() else { return };
    let mut adopted = ADOPTED.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(active) = adopted.as_mut().filter(|active| !active.proven) else {
        return;
    };
    active.proven = true;
    let name = active.name.clone();
    log::info!("[+] MASQUE SNI {name} answered a keepalive with traffic back; saving it");
    let Some(path) = active.profile.clone() else { return };
    if fs::read_to_string(&path).ok().as_deref() != Some(name.as_str()) {
        if let Err(e) = persist(&path, &name) {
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
        assert_eq!(fs::read_to_string(&path).unwrap(), "c.test");
        forget();
        assert_eq!(candidates().unwrap(), ["c.test", "a.test", "b.test"]);

        fs::remove_file(path).unwrap();
        crate::settings::remove("AETHER_SNI_CACHE");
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
