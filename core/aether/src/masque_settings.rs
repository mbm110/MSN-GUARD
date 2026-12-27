//! The app's stored MASQUE choices, mapped onto the race policy.
//!
//! Pure: the caller hands in the raw settings text; nothing here reads the
//! environment or opens a socket, so every rule below is unit-testable and the
//! contract suite can invert one rule at a time and watch a test go red.
//!
//! The mapping, rule for rule:
//!
//! * transport: no stored choice means the automatic race, both lanes; HTTP/3
//!   alone means the h3 lane only (cap 8) and not one h2 candidate; HTTP/2
//!   alone means the h2 lane only (cap 10) and not one h3 candidate.
//! * family: no stored choice means both families with IPv6 preferred; `v4`
//!   only IPv4; `v6` only IPv6; `both` both families, IPv6 preferred and the
//!   second family 250 ms behind.
//! * pool size: the account type recorded in the identity, and nothing else.
//!   `unlimited`/`plus`/`premium` are the plus pool; an empty or unknown type
//!   counts as free and says so out loud.

use crate::masque_race::{Family, Pool, Policy};

/// What the transport row asks the race for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LaneChoice {
    /// Both lanes: h3 from zero, h2 from +250 ms (the automatic race).
    Both,
    /// HTTP/3 was picked: the h3 lane alone, no h2 candidate.
    H3Only,
    /// HTTP/2 was picked: the h2 lane alone, no h3 candidate.
    H2Only,
}

impl LaneChoice {
    /// `chosen` is false when the user never touched the transport row. The
    /// app's own default then means "no choice", which is the full race; a
    /// stored choice narrows it to the lane that was picked, h3 or h2.
    pub(crate) fn parse(chosen: bool, h2_env: &str) -> LaneChoice {
        if !chosen {
            return LaneChoice::Both;
        }
        if h2_env.trim() == "1" {
            LaneChoice::H2Only
        } else {
            LaneChoice::H3Only
        }
    }

    pub(crate) fn h2_only(self) -> bool {
        matches!(self, LaneChoice::H2Only)
    }

    pub(crate) fn h3_only(self) -> bool {
        matches!(self, LaneChoice::H3Only)
    }
}

/// What the IP-version row asks the race for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FamilyChoice {
    Unset,
    V4,
    V6,
    Both,
}

impl FamilyChoice {
    pub(crate) fn parse(chosen: bool, value: &str) -> FamilyChoice {
        if !chosen {
            return FamilyChoice::Unset;
        }
        match value.trim().to_ascii_lowercase().as_str() {
            "v4" | "ipv4" | "4" => FamilyChoice::V4,
            "v6" | "ipv6" | "6" => FamilyChoice::V6,
            "both" | "dual" | "auto" | "all" => FamilyChoice::Both,
            _ => FamilyChoice::Unset,
        }
    }

    /// No choice and `both` are the same race: both families, IPv6 preferred,
    /// the second family 250 ms behind. Only a stored `v4` or `v6` narrows it.
    pub(crate) fn family(self) -> Family {
        match self {
            FamilyChoice::V4 => Family::V4Only,
            FamilyChoice::V6 => Family::V6Only,
            FamilyChoice::Unset | FamilyChoice::Both => Family::Auto,
        }
    }
}

/// The account type recorded in the identity: the only thing the pool size is
/// allowed to come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccountKind {
    Free,
    Plus,
    Unknown,
}

pub(crate) fn account_kind(account_type: &str) -> AccountKind {
    let kind = account_type.trim().to_ascii_lowercase();
    if kind.is_empty() {
        return AccountKind::Unknown;
    }
    if matches!(kind.as_str(), "unlimited" | "plus" | "premium") {
        AccountKind::Plus
    } else {
        AccountKind::Free
    }
}

/// Unknown counts as free: the pool never grows on a guess.
pub(crate) fn pool_for(kind: AccountKind) -> Pool {
    match kind {
        AccountKind::Plus => Pool::Plus,
        AccountKind::Free | AccountKind::Unknown => Pool::Free,
    }
}

/// Everything the race needs, resolved from the stored settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Choices {
    pub lanes: LaneChoice,
    pub family: FamilyChoice,
    pub account: AccountKind,
    pub port: u16,
}

impl Choices {
    pub(crate) fn resolve(
        transport_chosen: bool,
        h2_env: &str,
        family_chosen: bool,
        ip_env: &str,
        account_type: &str,
        port: u16,
    ) -> Choices {
        Choices {
            lanes: LaneChoice::parse(transport_chosen, h2_env),
            family: FamilyChoice::parse(family_chosen, ip_env),
            account: account_kind(account_type),
            port,
        }
    }

    pub(crate) fn policy(&self) -> Policy {
        let policy = Policy::new(
            pool_for(self.account),
            self.port,
            self.family.family(),
            self.lanes.h2_only(),
        );
        match self.lanes {
            LaneChoice::H3Only => policy.h3_only(),
            _ => policy,
        }
    }

    pub(crate) fn pool(&self) -> Pool {
        pool_for(self.account)
    }

    /// One readable line for the log: what the race is about to do, and why.
    pub(crate) fn summary(&self) -> String {
        let lanes = match self.lanes {
            LaneChoice::H3Only => {
                "h3 lane only (cap 8, no h2 candidate is built): HTTP/3 was chosen"
            }
            LaneChoice::H2Only => {
                "h2 lane only (cap 10, no h3 candidate is built): HTTP/2 was chosen"
            }
            LaneChoice::Both => {
                "both lanes (h3 from 0 ms, h2 from +250 ms): no stored transport choice (automatic)"
            }
        };
        let family = match self.family {
            FamilyChoice::Unset => "both families, IPv6 preferred (no stored IP-version choice)",
            FamilyChoice::Both => "both families, IPv6 preferred (Both chosen)",
            FamilyChoice::V4 => "IPv4 only (v4 chosen)",
            FamilyChoice::V6 => "IPv6 only (v6 chosen)",
        };
        let account = match self.account {
            AccountKind::Plus => "plus pool (account type in the identity)",
            AccountKind::Free => "free pool (account type in the identity)",
            AccountKind::Unknown => {
                "free pool: the account type is not recorded in the identity, so the count is the free one"
            }
        };
        format!(
            "MASQUE race: lanes {lanes}; family {family}; pool {account}; port {}",
            self.port
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::masque_race::TOTAL_LIMIT;

    const PORT: u16 = 443;

    fn resolve(transport_chosen: bool, h2: &str, family_chosen: bool, ip: &str, acct: &str) -> Choices {
        Choices::resolve(transport_chosen, h2, family_chosen, ip, acct, PORT)
    }

    #[test]
    fn no_stored_transport_choice_runs_the_full_race_even_though_the_default_is_h2() {
        let choices = resolve(false, "1", false, "v4", "free");
        assert_eq!(choices.lanes, LaneChoice::Both);
        assert!(!choices.lanes.h2_only());
        let policy = choices.policy();
        assert!(policy.udp && policy.tcp);
        assert_eq!(policy.h3_count(), 8);
        assert_eq!(policy.h2_count(), 1022);
    }

    #[test]
    fn a_chosen_http3_option_builds_no_h2_candidate_at_all() {
        let choices = resolve(true, "0", false, "v4", "free");
        assert_eq!(choices.lanes, LaneChoice::H3Only);
        assert!(choices.lanes.h3_only());
        let policy = choices.policy();
        assert!(policy.udp, "the h3 lane is what the option means first");
        assert!(!policy.tcp, "no h2 candidate is built for a chosen HTTP/3");
        assert_eq!(policy.h3_count(), 8);
        assert_eq!(policy.h2_count(), 0, "not one h2 candidate is built");
        let line = choices.summary();
        assert!(line.contains("h3 lane only"), "{line}");
        assert!(line.contains("HTTP/3 was chosen"), "{line}");
        assert!(!line.contains("HTTP/2 was chosen"), "{line}");
    }

    #[test]
    fn a_chosen_http2_option_builds_no_h3_candidate_at_all() {
        let choices = resolve(true, "1", false, "v4", "free");
        assert_eq!(choices.lanes, LaneChoice::H2Only);
        let policy = choices.policy();
        assert!(!policy.udp);
        assert_eq!(policy.h3_count(), 0, "no h3 candidate is built");
        assert_eq!(policy.h2_count(), 1022);
        // The h2 lane's own cap is ten and the total cap fourteen governs it.
        assert!(crate::masque_race::H2_LIMIT == 10 && TOTAL_LIMIT == 14);
        assert!(choices.summary().contains("h2 lane only"));
        assert!(choices.summary().contains("HTTP/2 was chosen"));
    }

    #[test]
    fn no_stored_family_choice_enters_both_families_with_ipv6_preferred() {
        let choices = resolve(false, "1", false, "v4", "free");
        assert_eq!(choices.family, FamilyChoice::Unset);
        let policy = choices.policy();
        assert!(policy.ipv4 && policy.ipv6, "the app's v4 default is not a choice");
        assert!(!policy.prefer_v4, "auto prefers IPv6");
        assert_eq!(policy.h3_count(), 8, "both families in the fixed h3 set");
    }

    #[test]
    fn the_four_stored_family_values_map_one_to_one() {
        let v4 = resolve(false, "1", true, "v4", "free").policy();
        assert!(v4.ipv4 && !v4.ipv6 && v4.prefer_v4);
        let v6 = resolve(false, "1", true, "v6", "free").policy();
        assert!(!v6.ipv4 && v6.ipv6 && !v6.prefer_v4);
        let both = resolve(false, "1", true, "both", "free").policy();
        assert!(both.ipv4 && both.ipv6 && !both.prefer_v4, "Both keeps IPv6 preferred");
        assert_eq!(resolve(false, "1", true, "both", "free").family, FamilyChoice::Both);
        assert_eq!(resolve(false, "1", true, "v4", "free").family, FamilyChoice::V4);
        assert_eq!(resolve(false, "1", true, "v6", "free").family, FamilyChoice::V6);
    }

    #[test]
    fn the_stored_v4_value_narrows_to_ipv4_alone_and_v6_to_ipv6_alone() {
        let v4 = resolve(false, "1", true, "v4", "free");
        let policy = v4.policy();
        assert_eq!(policy.h3_count(), 4, "two prefixes, two endings, IPv4 only");
        assert_eq!(policy.h2_v4_candidates().len(), 510);
        assert!(policy.v6_prefixes().is_empty());
        assert!(v4.summary().contains("IPv4 only"));

        let v6 = resolve(false, "1", true, "v6", "free");
        let policy = v6.policy();
        assert_eq!(policy.h3_count(), 4, "two prefixes, two endings, IPv6 only");
        assert!(policy.h2_v4_candidates().is_empty());
        assert_eq!(policy.v6_prefixes().len(), 2);
        assert_eq!(policy.h2_count(), 2 * crate::masque_race::H2_V6_PER_PREFIX);
        assert!(v6.summary().contains("IPv6 only"));
    }

    #[test]
    fn the_account_type_is_the_only_source_of_the_pool_size() {
        assert_eq!(account_kind("plus"), AccountKind::Plus);
        assert_eq!(account_kind(" Unlimited "), AccountKind::Plus);
        assert_eq!(account_kind("premium"), AccountKind::Plus);
        assert_eq!(account_kind("free"), AccountKind::Free);
        assert_eq!(account_kind("limited"), AccountKind::Free);
        assert_eq!(account_kind(""), AccountKind::Unknown);
        assert_eq!(account_kind("   "), AccountKind::Unknown);
        assert_eq!(pool_for(AccountKind::Unknown), Pool::Free);
    }

    #[test]
    fn an_unknown_account_type_counts_free_and_says_so() {
        let choices = resolve(false, "1", false, "v4", "");
        assert_eq!(choices.account, AccountKind::Unknown);
        assert_eq!(choices.pool(), Pool::Free);
        assert_eq!(choices.policy().h2_count(), 1022);
        let line = choices.summary();
        assert!(line.contains("not recorded in the identity"), "{line}");
        assert!(line.contains("free"), "{line}");
        let plus = resolve(false, "1", false, "v4", "plus");
        assert_eq!(plus.policy().h2_count(), 511);
        assert_eq!(plus.policy().h3_count(), 4);
        assert!(plus.summary().contains("plus pool"));
    }

    #[test]
    fn the_plus_pool_is_511_and_the_free_pool_is_1022() {
        let free = resolve(false, "1", false, "v4", "free").policy();
        assert_eq!(free.h2_count(), 1022);
        assert_eq!(free.h2_v4_candidates().len(), 510);
        let plus = resolve(false, "1", false, "v4", "plus").policy();
        assert_eq!(plus.h2_count(), 511);
        assert_eq!(plus.h2_v4_candidates().len(), 255);
        assert_eq!(plus.v6_prefixes().len() * crate::masque_race::H2_V6_PER_PREFIX, 256);
    }

    #[test]
    fn the_port_is_the_one_handed_in() {
        let choices = Choices::resolve(false, "1", false, "v4", "free", 4443);
        assert_eq!(choices.port, 4443);
        let policy = choices.policy();
        assert_eq!(policy.port, 4443);
        assert!(policy.h3_candidates().iter().all(|endpoint| endpoint.port() == 4443));
        assert!(choices.summary().contains("port 4443"));
    }
}
