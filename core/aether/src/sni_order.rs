//! The order an automatic scan walks its names in.
//!
//! Kept as a plain function over slices so it can be compiled on its own and
//! tested without the rest of the engine: the automatic order is the part that
//! decides how long a first connect takes, so it has to be provable.

/// Names that have carried a tunnel on today's carriers go before the rest of
/// a longer list, in this order. `www.chess.com` closes it: a field report from a
/// Tehran carrier had it carry the tunnel where the names above it did not, so it
/// is tried after them and before the list's own order.
pub(crate) const KNOWN_GOOD: &[&str] = &["grok.com", "chatgpt.com", "www.chess.com"];

/// `names` reordered for scanning: the engine's own pool first, then
/// [`KNOWN_GOOD`], then everything else in the order it was given.
///
/// No name is dropped and none is added; a name already placed by an earlier
/// step is not repeated.
pub(crate) fn scan_order(names: &[String], official: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(names.len());
    for lead in official.iter().copied().chain(KNOWN_GOOD.iter().copied()) {
        for name in names {
            if !name.eq_ignore_ascii_case(lead) {
                continue;
            }
            if out.iter().any(|seen| seen == name) {
                continue;
            }
            out.push(name.clone());
        }
    }
    for name in names {
        if !out.iter().any(|seen| seen == name) {
            out.push(name.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_string()).collect()
    }

    const OFFICIAL: &[&str] = &["www.cloudflare.com", "cdnjs.cloudflare.com"];

    #[test]
    fn the_pool_leads_whatever_position_it_held() {
        let names = list(&["site.test", "grok.com", "cdnjs.cloudflare.com", "www.cloudflare.com"]);
        assert_eq!(
            scan_order(&names, OFFICIAL),
            list(&["www.cloudflare.com", "cdnjs.cloudflare.com", "grok.com", "site.test"])
        );
    }

    #[test]
    fn the_known_good_names_keep_their_own_order() {
        let names = list(&["www.chess.com", "chatgpt.com", "site.test", "grok.com"]);
        assert_eq!(
            scan_order(&names, OFFICIAL),
            list(&["grok.com", "chatgpt.com", "www.chess.com", "site.test"])
        );
    }

    #[test]
    fn nothing_is_lost_added_or_repeated() {
        let names = list(&["a.test", "grok.com", "b.test", "chatgpt.com", "www.cloudflare.com"]);
        let ordered = scan_order(&names, OFFICIAL);
        assert_eq!(ordered.len(), names.len());
        let mut sorted = ordered.clone();
        sorted.sort();
        let mut given = names.clone();
        given.sort();
        assert_eq!(sorted, given);
    }

    #[test]
    fn an_untouched_list_keeps_its_order() {
        let names = list(&["site.test", "other.test"]);
        assert_eq!(scan_order(&names, OFFICIAL), names);
        assert!(scan_order(&[], OFFICIAL).is_empty());
    }

    #[test]
    fn a_single_name_is_never_moved() {
        let names = list(&["grok.com"]);
        assert_eq!(scan_order(&names, OFFICIAL), names);
    }

    #[test]
    fn a_name_given_twice_is_placed_once() {
        let names = list(&["grok.com", "site.test", "grok.com"]);
        assert_eq!(
            scan_order(&names, &["grok.com"]),
            list(&["grok.com", "site.test"])
        );
    }

    #[test]
    fn the_list_keeps_its_own_spelling() {
        let names = list(&["GROK.COM", "site.test"]);
        assert_eq!(scan_order(&names, OFFICIAL), list(&["GROK.COM", "site.test"]));
    }
}
