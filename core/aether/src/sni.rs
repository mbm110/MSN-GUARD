use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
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

pub(crate) fn reset_retries() {
    *RETRIES.lock().unwrap_or_else(PoisonError::into_inner) = None;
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

pub(crate) fn validated(name: &str) {
    let Ok(setting) = setting() else { return };
    let mut adopted = ADOPTED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Setting::Names(names) = &setting {
        if !names.iter().any(|known| known == name) {
            return;
        }
    }
    let profile = cache_path(&setting);
    *adopted = Some(Adopted {
        profile: profile.clone(),
        name: name.to_owned(),
    });
    if let Some(path) = profile {
        if fs::read_to_string(&path).ok().as_deref() != Some(name) {
            if let Err(e) = persist(&path, name) {
                log::warn!("[-] cannot cache MASQUE SNI {name}: {e}");
            }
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
    async fn profile_cache_only_promotes_validated_list_members() {
        let _options = crate::tls::hold_options().await;
        let path = std::env::temp_dir().join(format!("sni-{:x}", rand::random::<u64>()));
        crate::settings::set("AETHER_SNI_CACHE", path.to_str().unwrap());
        crate::settings::set("AETHER_MASQUE_SNI", "a.test,b.test,c.test");
        fs::write(&path, "stale.test").unwrap();
        adopt("b.test");
        assert_eq!(current().unwrap(), "a.test");
        validated("c.test");
        forget();
        assert_eq!(candidates().unwrap(), ["c.test", "a.test", "b.test"]);
        validated("b.test");
        crate::settings::set("AETHER_MASQUE_SNI", "a.test");
        validated("a.test");
        assert_eq!(fs::read_to_string(&path).unwrap(), "b.test");
        fs::remove_file(path).unwrap();
        crate::settings::remove("AETHER_SNI_CACHE");
        forget();
    }
}
