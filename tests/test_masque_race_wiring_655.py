"""The MASQUE race wiring, rule for rule.

Every rule of the correction is checked against the code that keeps it, and
every check is then run against a mutant with that one rule removed or turned
around: a rule whose mutant still passes is a rule this file does not really
hold. MSN_CONTRACT_ROOT points the same checks at a mutant tree.
"""
import os
import re
import unittest
from pathlib import Path

ROOT = Path(os.environ.get("MSN_CONTRACT_ROOT") or Path(__file__).resolve().parents[1])
CORE = ROOT / "core/aether/src"
APP = ROOT / "app/src/main/java/com/msnguard/vpn"

CORE_NAMES = {
    "masque": "modes/masque.rs",
    "settings": "masque_settings.rs",
    "race": "masque_race.rs",
    "tls": "tls.rs",
    "quic": "quic.rs",
    "h2": "masque_h2.rs",
    "sni": "sni.rs",
    "lastconn": "lastconn.rs",
    "account": "account.rs",
}
APP_NAMES = {
    "print": "TlsFingerprint.kt",
    "service": "MsnGuardVpnService.kt",
    "warp": "WarpParams.kt",
    "main": "MainActivity.kt",
}


def load():
    files = {}
    for key, name in CORE_NAMES.items():
        files[key] = (CORE / name).read_text()
    for key, name in APP_NAMES.items():
        files[key] = (APP / name).read_text()
    return files


def squeeze(text):
    return re.sub(r"\s+", " ", text)


def between(text, start, end):
    at = text.find(start)
    if at < 0:
        raise AssertionError(f"missing marker: {start!r}")
    stop = text.find(end, at + len(start))
    if stop < 0:
        raise AssertionError(f"missing end marker: {end!r}")
    return text[at:stop]


def need(text, fragment, what):
    if squeeze(fragment) not in squeeze(text):
        raise AssertionError(f"{what}: missing {fragment!r}")


def refuse(text, fragment, what):
    if squeeze(fragment) in squeeze(text):
        raise AssertionError(f"{what}: found {fragment!r}")


def check_scope(files):
    """Only the plain direct connect races; every other shape keeps its path."""
    masque = files["masque"]
    exclusion = between(masque, "fn race_exclusion(", "/// The stored MASQUE choices")
    need(exclusion, """fn race_exclusion(
        forced: bool,
        assigned: bool,
        gool_inner: bool,
        h2_peer: bool,
        assisted: bool,
        upstream: bool,
    ) -> Option<&'static str>""", "the six excluded shapes")
    if exclusion.count("return Some(") != 6:
        raise AssertionError("each excluded shape needs its own reason")
    need(exclusion, "None\n}", "the plain connect falls through to the race")
    call = between(masque, "match race_exclusion(", "let mut quick_peer")
    for argument in ("forced.is_some(),", "assigned.is_some(),", "gool_inner.is_some(),",
                     "h2_peer_pinned,", "crate::handoff::via().is_some(),",
                     "crate::upstream::configured().is_some(),"):
        need(call, argument, "the call site reads the shape")
    need(masque, "None => return run_masque_race(identity, listeners, lastconn_path).await,",
         "the plain connect returns into the race")
    need(masque, 'Some(reason) => log::info!("[-] MASQUE race not used: {reason}"),',
         "an excluded shape says why in the log")
    need(exclusion, "the handshake is assisted (foreign IP or a chained hop)",
         "foreign exit is excluded as an assisted handshake")
    need(exclusion, "an upstream proxy carries this run (a chained or custom exit)",
         "a custom exit is excluded as an upstream")
    need(exclusion, "MASQUE is only the inner hop of a Gool/WarpInWarp run",
         "MASQUE over MASQUE is excluded")


def check_lanes(files):
    """No stored choice and HTTP/3 both race fully; HTTP/2 alone is h2 only."""
    settings = files["settings"]
    need(settings, """if chosen && h2_env.trim() == "1" {
            LaneChoice::H2Only
        } else {
            LaneChoice::Both
        }""", "only a stored HTTP/2 choice narrows the race")
    need(settings, "h2 lane only (cap 10, no h3 candidate is built): HTTP/2 was chosen by the user",
         "the h2-only choice is explicit in the log")
    need(settings, "both lanes (h3 from 0 ms, h2 from +250 ms): no stored transport choice or HTTP/3 chosen",
         "the full race is explicit in the log")
    need(settings, """pub(crate) fn policy(&self) -> Policy {
        Policy::new(
            pool_for(self.account),
            self.port,
            self.family.family(),
            self.lanes.h2_only(),
        )""", "the lane choice reaches the policy")
    need(files["race"], "udp: !h2_only,", "h2-only builds no h3 lane at all")
    need(files["masque"], "masque_settings::Choices::resolve(", "the driver uses the mapping")
    need(files["masque"], 'var("AETHER_MASQUE_HTTP2_CHOSEN").trim() == "1"',
         "the driver reads the stored-choice flag, not the default value")


def check_family(files):
    """Unset and Both: both families, IPv6 preferred; v4/v6 narrow; +250 ms."""
    settings = files["settings"]
    need(settings, """if !chosen {
            return FamilyChoice::Unset;
        }""", "an untouched row is not a choice")
    need(settings, """FamilyChoice::V4 => Family::V4Only,
            FamilyChoice::V6 => Family::V6Only,
            FamilyChoice::Unset | FamilyChoice::Both => Family::Auto,""",
         "the four stored values map one to one")
    need(files["race"], "pub(crate) const FAMILY_DELAY_MS: u64 = 250;", "the second family waits 250 ms")
    need(files["race"], "pub(crate) const LANE_GATE_MS: u64 = 250;", "the h2 lane opens at 250 ms")
    need(settings, "both families, IPv6 preferred (no stored IP-version choice)",
         "unset says both families with IPv6 preferred")
    need(settings, "both families, IPv6 preferred (Both chosen)", "Both says both families, IPv6 preferred")
    need(settings, "IPv4 only (v4 chosen)", "v4 narrows to IPv4")
    need(settings, "IPv6 only (v6 chosen)", "v6 narrows to IPv6")
    need(files["masque"], 'var("AETHER_IP_CHOSEN").trim() == "1"',
         "the driver reads the stored IP-version flag")


def check_opener(files):
    """The opener is an h3 thing alone; the h2 lane is built with none."""
    masque = files["masque"]
    need(masque, """fn lane_opener(lane: masque_race::Lane, opener: Opener) -> Opener {
    match lane {
        masque_race::Lane::H3 => opener,
        masque_race::Lane::H2 => Opener::NONE,
    }
}""", "the lane decides the opener")
    need(masque, "opener: Some(lane_opener(lane, opener)),", "a candidate carries the lane's opener")
    need(masque, """opener: if outer {
                match opener {
                    Some(pinned) => pinned,
                    None => crate::opener::current()?,
                }
            } else {
                Opener::NONE
            },""", "the h3 branch uses the round's pinned opener")
    h2_branch = between(masque, "let h2cfg = masque_h2::H2TunnelConfig {",
                        'log::info!("[+] [{label}] MASQUE transport: HTTP/2')
    refuse(h2_branch, "opener", "the h2 lane builds no opener")
    refuse(files["h2"], "opener: ", "the h2 tunnel config has no opener field")
    need(masque, "let opener =\n        crate::opener::current().map_err(|error| RaceEnd::Setup(error.to_string()))?;",
         "one opener for the whole connect")


def check_fingerprint(files):
    """One fingerprint snapshot per connect, the same for every candidate."""
    masque = files["masque"]
    if masque.count("Fingerprint::configured()") != 1:
        raise AssertionError("the race reads the fingerprint once per connect, not per candidate")
    need(masque, "fingerprint: Some((*fingerprint).clone()),", "every candidate carries that snapshot")
    need(masque, "match race_round(identity, opener, &fingerprint).await {", "the round gets the snapshot")
    need(masque, "race_round(&refreshed, opener, &fingerprint)", "the rerun gets the same snapshot")
    need(files["tls"], """pub(crate) fn fingerprint(&self) -> Fingerprint {
        match &self.fingerprint {
            Some(snapshot) => snapshot.clone(),
            None => Fingerprint::configured(),
        }
    }""", "a pinned snapshot beats reading the options")
    need(files["tls"], "params.fingerprint().apply(&mut builder, &alpn)?;", "build_config uses the snapshot")
    need(files["tls"], "pub fn prepare_quic_with(conn: &mut quiche::Connection, fingerprint: &Fingerprint) -> Result<()>",
         "the per-connection part uses the snapshot too")
    need(files["quic"], "unwrap_or_else(tls::Fingerprint::configured)", "a tunnel reads the options once")
    need(files["quic"], "tls::prepare_quic_with(&mut conn, fingerprint)?;", "the quic connection uses that one")
    need(files["h2"], "unwrap_or_else(tls::Fingerprint::configured)", "the h2 tunnel uses the snapshot")
    need(files["print"], "val pick = drawn ?: RANDOM_CHOICES.random().also { drawn = it }",
         "the app draws a random mode once per round")
    need(files["print"], "fun beginRound() {\n        drawn = null", "a new round drops the old draw")
    if files["service"].count("TlsFingerprint.beginRound()") != 1:
        raise AssertionError("the app starts a round exactly once per connect")


def check_names(files):
    """Names rotate in list order; a saved name is trusted only for its shape."""
    masque = files["masque"]
    need(masque, "let name = names[next_name % names.len()].clone();",
         "the next name in list order for the next candidate")
    need(masque, "next_name = next_name.wrapping_add(1);",
         "one name per candidate, never a queue of names behind one peer")
    need(masque, "server names rotate across admitted candidates in list order: {}",
         "the rotation is in the log")
    need(masque, 'names.join(", ")', "the names are printed plainly")
    sni = files["sni"]
    need(sni, 'Setting::Names(names) => names.clone(),',
         "a manual or custom name is the one name every candidate uses")
    need(sni, '"AETHER_IP",\n    "AETHER_OPENER",',
         "the saved name records the family and the opener")
    for key in ("AETHER_TLS_GROUPS", "AETHER_TLS_KEY_SHARES", "AETHER_DISABLE_GREASE",
                "AETHER_DISABLE_EXTENSION_PERMUTATION", "AETHER_DISABLE_SESSION_TICKET",
                "AETHER_TLS_ALPS", "AETHER_TLS_CERT_COMPRESSION"):
        need(sni, f'"{key}",', "the saved name records every fingerprint field")
    need(sni, ".filter(|saved| saved.shape == now)",
         "a saved name is used only for the same shape")
    need(sni, ".filter(|known| known.profile == profile && known.shape == now)",
         "an adopted name is used only for the same shape")
    need(sni, "fn persist(path: &Path, name: &str, shape: &str) -> io::Result<()>",
         "the winner name is saved with its shape")
    need(sni, "let already = read_saved(&path).is_some_and(|saved| saved.name == name && saved.shape == now);",
         "the same rule decides whether it is already saved")


def check_scanner(files):
    """The scanner never narrows the race; the pools are the race's own."""
    masque = files["masque"]
    need(masque, "the scanner setting does not narrow the MASQUE race",
         "the log says the scanner setting does not narrow the race")
    need(masque, "AETHER_SCAN is set and is ignored by the MASQUE race",
         "a set scanner is named in the log")
    exclusion = between(masque, "fn race_exclusion(", "/// The stored MASQUE choices")
    refuse(exclusion, "AETHER_SCAN", "the exclusion list does not consult the scanner")
    round_text = between(masque, "async fn race_round(", "async fn race_with_one_refresh(")
    refuse(round_text, "scan_settings_from_env", "the round takes no scanner pool")
    need(files["race"], "Pool::Free => vec![198, 199],", "the race pool is the fixed anycast hosts")


def check_account(files):
    """The pool size comes only from the account type recorded in the identity."""
    masque = files["masque"]
    need(masque, "&identity.account_type,", "the mapping is handed the identity's account type")
    need(files["account"], "let account_type = reg.account.account_type.trim().to_string();",
         "the registration's account type is stored on the identity")
    need(files["account"], "account_type: reg.account.account_type.trim().to_string(),",
         "provisioning stores it too")
    need(files["masque"], 'var("AETHER_MASQUE_HTTP2_CHOSEN")', "the driver reads stored rows only")
    settings = files["settings"]
    need(settings, 'if kind.is_empty() {\n        return AccountKind::Unknown;\n    }',
         "an empty type is unknown, not free by luck")
    need(settings, "AccountKind::Free | AccountKind::Unknown => Pool::Free",
         "unknown counts as free")
    need(settings, "the account type is not recorded in the identity, so the count is the free one",
         "unknown says so in the log")
    refuse(settings, "ip.ends_with", "the type is never guessed from an address")
    refuse(masque, "account_type = \"plus\"", "the type is never set from a connect result")


def check_pool(files):
    """Free: 510 v4 + 2x256 v6 = 1022. Plus: 255 + 256 = 511. Known host first."""
    race = files["race"]
    need(race, "pub(crate) const H2_V6_PER_PREFIX: usize = 256;",
         "256 IPv6 hosts per prefix")
    need(race, "Pool::Free => vec![198, 199],", "free has two prefixes")
    need(race, "Pool::Plus => vec![199],", "plus has one prefix")
    need(race, "for last in 0u16..=255 {", "the v4 pool walks a whole /24")
    need(race, "if !h3 && o[3] == 1 {\n                    return false;\n                }",
         "host .1 is excluded from the h2 pool")
    need(race, "candidates.extend(known.into_iter().rev());",
         "the known host of each family stays first in its own queue")
    need(race, "shuffle(&mut ipv4, rng);\n    shuffle(&mut ipv6, rng);",
         "the rest of both families is shuffled")
    need(race, "addresses.insert(Ipv6Addr::from(u128::from(prefix) | 2));",
         "the known ending-2 host of each prefix is in the pool")


def check_stop(files):
    """A stop cancels every candidate and announces no winner."""
    masque = files["masque"]
    once = between(masque, "async fn race_once(", "async fn race_round(")
    need(once, "let mut tasks: JoinSet<RaceTask> = JoinSet::new();",
         "every candidate lives in one JoinSet")
    if once.count("tokio::spawn(") != 0:
        raise AssertionError("a candidate spawned outside the JoinSet survives a stop")
    need(once, "tasks.abort_all();", "the stop cancels every candidate")
    need(once, "while let Some(joined) = tasks.join_next().await {",
         "the losers are collected, not left running")
    need(once, "shutdown_late(hop).await;", "a loser that came back ready is shut down")
    need(masque, "async fn shutdown_late(mut hop: MasqueHop) {\n    hop.exit.abort();\n    let _ = hop.exit.await;\n}",
         "shutting a late winner down closes its tunnel task")
    need(masque, "aborts all of them at once and no winner is ever",
         "the rule is written where the JoinSet is")


def check_end_log(files):
    """The race end names lane, family, name, ready time, admitted, pin-rejected."""
    once = between(files["masque"], "async fn race_once(", "async fn race_round(")
    need(once, "[+] MASQUE race won: lane {} family {} server name {} edge {} ready {} ms; {} candidates admitted, {} rejected on pin mismatch",
         "the end line carries all six facts")
    need(once, "[-] MASQUE race ended with no winner after {} ms: {} candidates admitted, {} rejected on pin mismatch, end {:?}",
         "a race with no winner says the same facts")
    need(once, "pin_rejected = pin_rejected.wrapping_add(1);",
         "a pin mismatch is counted when it happens")


def check_foreign_h3_pin(files):
    """The h3 pin exception for foreign IP stays: the app still lifts to h3."""
    need(files["warp"], 'if (foreign && want != "h3") return Rule("h3", true, "Foreign IP runs H3 only")',
         "foreign IP is still h3 only in the app")
    need(files["main"], "Foreign IP runs H3 only", "the lift is still logged")
    need(files["masque"], "the handshake is assisted (foreign IP or a chained hop)",
         "foreign IP stays out of the race")


CHECKS = {
    "scope": check_scope,
    "lanes": check_lanes,
    "family": check_family,
    "opener": check_opener,
    "fingerprint": check_fingerprint,
    "names": check_names,
    "scanner": check_scanner,
    "account": check_account,
    "pool": check_pool,
    "stop": check_stop,
    "end_log": check_end_log,
    "foreign_h3_pin": check_foreign_h3_pin,
}

# One rule, turned around: (file key, old, new). A mutant must fail its own check.
MUTANTS = {
    "scope": ("masque", "gool_inner.is_some(),", "false,"),
    "lanes": ("settings", 'if chosen && h2_env.trim() == "1" {', 'if chosen && h2_env.trim() == "0" {'),
    "family": ("settings", "FamilyChoice::V4 => Family::V4Only,", "FamilyChoice::V4 => Family::Auto,"),
    "opener": ("masque", "masque_race::Lane::H2 => Opener::NONE,", "masque_race::Lane::H2 => opener,"),
    "fingerprint": ("masque", "    let fingerprint = tls::Fingerprint::configured();\n", ""),
    "names": ("masque", "names[next_name % names.len()].clone()", "names[0].clone()"),
    "scanner": ("masque", '"[*] AETHER_SCAN is set and is ignored by the MASQUE race: the race pool only replaces the ordinary MASQUE pool"', '""'),
    "account": ("settings", "AccountKind::Free | AccountKind::Unknown => Pool::Free", "AccountKind::Free | AccountKind::Unknown => Pool::Plus"),
    "pool": ("race", "pub(crate) const H2_V6_PER_PREFIX: usize = 256;", "pub(crate) const H2_V6_PER_PREFIX: usize = 255;"),
    "stop": ("masque", "    tasks.abort_all();\n", ""),
    "end_log": ("masque", "lane {} family {} server name {} edge {}", "lane {} server name {} edge {}"),
    "foreign_h3_pin": ("warp", 'if (foreign && want != "h3") return Rule("h3", true, "Foreign IP runs H3 only")', "if false"),
}


def mutated(key):
    files = load()
    which, old, new = MUTANTS[key]
    if old not in files[which]:
        raise AssertionError(f"mutant for {key} does not apply: {old!r}")
    files[which] = files[which].replace(old, new, 1)
    return files


class RaceRules(unittest.TestCase):
    def test_every_rule_holds_on_the_real_code(self):
        files = load()
        for name, check in CHECKS.items():
            with self.subTest(rule=name):
                check(files)


class MutationsAreCaught(unittest.TestCase):
    def test_every_rule_goes_red_when_it_is_removed_or_inverted(self):
        for name, check in CHECKS.items():
            with self.subTest(rule=name):
                with self.assertRaises(AssertionError):
                    check(mutated(name))


if __name__ == "__main__":
    unittest.main()
