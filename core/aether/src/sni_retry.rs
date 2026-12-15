use std::path::{Path, PathBuf};

#[derive(Default)]
pub(crate) struct RetryOrder {
    profile: PathBuf,
    failed: Vec<String>,
}

impl RetryOrder {
    pub(crate) fn defer(&mut self, path: &Path, name: String) {
        if self.profile != path {
            self.profile = path.to_owned();
            self.failed.clear();
        }
        self.failed.retain(|old| old != &name);
        self.failed.push(name);
    }

    pub(crate) fn prioritize(&self, path: &Path, names: &mut [String]) {
        if self.profile == path && !self.failed.is_empty() {
            names.sort_by_key(|name| self.failed.iter().position(|old| old == name));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ordered(state: &RetryOrder, profile: &str) -> Vec<String> {
        let mut names = vec!["saved".to_owned(), "b".to_owned(), "c".to_owned()];
        state.prioritize(Path::new(profile), &mut names);
        names
    }
    #[test]
    fn cached_retry() {
        let mut state = RetryOrder::default();
        assert_eq!(ordered(&state, "p"), ["saved", "b", "c"]);
        state.defer(Path::new("p"), "saved".into());
        assert_eq!(ordered(&state, "p"), ["b", "c", "saved"]);
        assert_eq!(ordered(&state, "q"), ["saved", "b", "c"]);
    }
    #[test]
    fn cycle_without_starvation() {
        let mut state = RetryOrder::default();
        for name in ["saved", "b", "c", "saved"] {
            state.defer(Path::new("p"), name.into());
        }
        assert_eq!(ordered(&state, "p"), ["b", "c", "saved"]);
    }
}
