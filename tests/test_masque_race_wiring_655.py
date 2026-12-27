#!/usr/bin/env python3
"""Contract test for the MASQUE endpoint race: every MASQUE shape races.

The race used to cover the plain direct connect alone, with a log line naming
the reason each other path stayed out. That exclusion table is gone. One race
driver, one pool, one set of lane gates and one set of deadlines; each shape
only narrows the race through the race's own plan builder.

Every rule is proven twice: the current source passes it, and a mutated source
that breaks the rule fails it.
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "core" / "aether" / "src"
APP = ROOT / "app" / "src" / "main" / "java" / "com" / "msnguard" / "vpn"

FILES = {
    "masque": SRC / "modes" / "masque.rs",
    "mim": SRC / "modes" / "mim.rs",
    "gool": SRC / "modes" / "gool.rs",
    "race": SRC / "masque_race.rs",
    "settings": SRC / "masque_settings.rs",
    "handoff": SRC / "handoff.rs",
    "lib": SRC / "lib.rs",
    "api": SRC / "api.rs",
    "prompt": SRC / "prompt.rs",
    "cli": SRC / "cli.rs",
    "core_config": APP / "CoreConfig.kt",
    "warp": APP / "WarpParams.kt",
    "main": APP / "MainActivity.kt",
    "strings": APP / "Strings.kt",
    "russian": APP / "RussianStrings.kt",
}


def need(text, fragment, why):
    if fragment not in text:
        raise AssertionError(f"{why}\n  missing: {fragment!r}")


def refuse(text, fragment, why):
    if fragment in text:
        raise AssertionError(f"{why}\n  forbidden: {fragment!r}")


def count(text, fragment):
    return text.count(fragment)


def between(text, start, end):
    i = text.index(start)
    j = text.index(end, i + len(start))
    return text[i:j]


# --- the shapes -----------------------------------------------------------


def check_scope(f):
    masque = f["masque"]
    refuse(masque, "race_exclusion", "no path may be excluded from the race")
    need(masque, "let shape = masque_shape(gool_inner)?;",
         "the connect reads its shape from the settings")
    need(masque, "run_masque_race(identity, listeners, lastconn_path, shape).await",
         "the connect hands its shape to the race, never to a single-candidate scan")
    for field in [
        "pinned: Vec<SocketAddr>,",
        "only: bool,",
        "assigned: Option<SocketAddr>,",
        "h2_peer: Option<SocketAddr>,",
        "assisted: bool,",
        "http_upstream: bool,",
        "gool_inner: Option<String>,",
    ]:
        need(masque, field, "the shape carries every narrowing a path needs")
    need(masque, "let plans = shape.plans(choices, avoid, &mut draw).map_err(RaceEnd::Setup)?;",
         "every round's plans come from the shape through the race's builder")


def check_pins_are_policy(f):
    masque = f["masque"]
    race = f["race"]
    need(masque, "policy = policy.h3_only().ipv4_only();",
         "the assisted handshake narrows the race to the h3 lane and IPv4 alone")
    need(masque, "policy = policy.h2_only();",
         "an HTTP upstream narrows the race to the h2 lane alone")
    need(race, "pub(crate) fn h3_only(self) -> Policy {",
         "the h3 pin is a policy combinator, not a path")
    need(race, "pub(crate) fn h2_only(self) -> Policy {",
         "the h2 pin is a policy combinator, not a path")
    need(race, "pub(crate) fn ipv4_only(self) -> Policy {",
         "the family pin is a policy combinator, not a path")


def check_assigned_rounds(f):
    masque = f["masque"]
    need(masque, "if let Some(assigned) = self.assigned {",
         "the organization's endpoint is its own round")
    need(masque, "let first = masque_race::plan_for(",
         "the assigned endpoint races through the race's own builder")
    need(masque, "return Ok(vec![first, pool]);",
         "the assigned endpoint races first, the pool behind it")


def check_h2_dial_override(f):
    race = f["race"]
    need(race, "pub h2_pinned: &'a [SocketAddr],",
         "the h2 lane's dial override reaches the plan builder")
    need(race, "if !narrow.h2_pinned.is_empty() {",
         "the h2 pin is the whole h2 lane inside the plan builder")
    need(race, "!narrow.avoid.contains(&endpoint.ip())",
         "an avoided address is filtered inside the race's own builder")


def check_mim(f):
    mim = f["mim"]
    need(mim, "let outer_shape = hop_shape(pinned.outer, false);",
         "the outer hop races the pool")
    need(mim, "race_direct(&primary, &outer_shape, &avoid_inner).await",
         "the outer hop is the same race driver as the direct connect")
    need(mim, "let inner_shape = hop_shape(pinned.inner, true);",
         "the inner hop races the pool")
    need(mim, "race_through(",
         "the inner hop is the same race driver, dialled through the outer tunnel")
    need(mim, "let avoid_outer = [outer.endpoint.ip()];",
         "the inner race avoids the outer hop's own edge")
    refuse(mim, "establish_masque", "no hop of the chain keeps the old single dial")
    refuse(mim, "inner_masque_candidates", "no hop derives its own candidate list")


def check_gool_hop(f):
    masque = f["masque"]
    gool = f["gool"]
    need(masque, "crate::modes::gool::run_gool_on_hop(",
         "the race's winner carries the WireGuard tunnel")
    need(gool, "pub(crate) async fn run_gool_on_hop(",
         "the WireGuard tunnel runs on the winner hop")
    need(gool, 'let mut outer = nat64_stage(strict, "outer", std::future::ready(Ok(outer))).await?;',
         "the NAT64 stages run on the race's winner, unchanged")
    refuse(gool, "establish_masque", "the outer hop is the race's winner, not a scan")


def check_library_tunnel(f):
    masque = f["masque"]
    need(masque, "let shape = MasqueShape {\n        pinned: vec![peer],\n        only: true,",
         "the library's named endpoint is that shape's whole race")
    need(masque, "pub(crate) async fn run_masque_tunnel(",
         "the library's tunnel goes through the same race")


def check_rows(f):
    masque = f["masque"]
    core_config = f["core_config"]
    need(masque, 'var("AETHER_MASQUE_HTTP2_CHOSEN").trim() == "1"',
         "the transport row is a choice only when the app marks it one")
    need(masque, 'var("AETHER_IP_CHOSEN").trim() == "1"',
         "the family row is a choice only when the app marks it one")
    need(core_config, 'out["AETHER_MASQUE_HTTP2_CHOSEN"] = "1"',
         "the app marks the transport pick")
    # 3.5.55: the family row is gone. The app never marks a family, so the
    # MASQUE race is always free to use both families.
    refuse(core_config, 'out["AETHER_IP_CHOSEN"] = "1"',
           "the app never marks a family pick")
    need(core_config, '"AETHER_MASQUE_HTTP2_CHOSEN", "AETHER_IP_CHOSEN",',
         "both marks are cleared when a mode does not write them")


def check_foreign_pin(f):
    need(f["warp"], 'if (foreign && want != "h3") return Rule("h3", true, "Foreign IP runs H3 only")',
         "a foreign IP keeps the h3 pin on the row")
    need(f["main"], "Foreign IP runs H3 only",
         "the row says out loud that a foreign IP runs h3 only")


def check_one_opener(f):
    masque = f["masque"]
    need(masque,
         "let opener = crate::opener::current().map_err(|error| RaceEnd::Setup(error.to_string()))?;",
         "one opener per connect, read before any candidate exists")
    need(masque, "opener: Some(candidate_opener(&dial.route, lane, dial.opener)),",
         "every candidate's hop carries the round's opener")
    need(masque, "masque_race::Lane::H2 => Opener::NONE,",
         "the h2 lane sends no opener")
    need(masque, "RaceRoute::Inner { .. } => Opener::NONE,",
         "an inner hop sends no opener: it dials a loopback forwarder")
    round_text = between(masque, "async fn race_round(", "async fn run_masque_race(")
    if count(round_text, "crate::opener::current()") != 1:
        raise AssertionError("the opener is read once for the whole round")


def check_one_fingerprint(f):
    masque = f["masque"]
    if count(masque, "tls::Fingerprint::configured()") != 1:
        raise AssertionError("the fingerprint is drawn once for the whole round")
    need(masque, "let fingerprint = tls::Fingerprint::configured();",
         "the snapshot is drawn before any candidate exists")
    need(masque, "fingerprint: Some(dial.fingerprint.clone()),",
         "every candidate's hop carries the round's snapshot")
    need(masque, "match race_round(identity, shape, avoid, &dial).await {",
         "the round takes the shared dial")
    need(masque, "race_round(&refreshed, shape, avoid, &dial)",
         "the rerun after a refresh shares the same dial")


def check_no_scanner_pool(f):
    masque = f["masque"]
    round_text = between(masque, "async fn race_round(", "async fn race_with_one_refresh(")
    refuse(round_text, "scan_settings_from_env",
           "a scan setting must not narrow the race's fixed pool")
    need(masque, "the scanner setting does not narrow the MASQUE race",
         "the log says out loud that the scan setting is ignored")


def check_refresh(f):
    masque = f["masque"]
    need(masque, "Err(RaceEnd::PinMismatch) => {",
         "a drained race on pin mismatches asks for the one refresh")
    need(masque, "let refreshed = account::refresh_profile(identity.clone()).await;",
         "the refresh is the authenticated one")
    need(masque, "masque_race::PIN_REFRESH_MS / 1_000",
         "the rerun is bounded by the refresh deadline")


# Every place the core enters a MASQUE tunnel, and the race call it must make.
# The verification probe (quick_verify_masque_peer), the handoff bootstrap and
# the tunnel ping are not tunnels and are not in this list.
ENTRY_POINTS = [
    ("lib", "Protocol::Masque", "run_masque(identity, listeners, lastconn_path, None).await"),
    ("lib", "WireGuard over MASQUE", "run_masque(identity, listeners, lastconn_path, Some(inner_path)).await"),
    ("lib", "MASQUE over MASQUE", "run_mim(primary, secondary, listeners).await"),
    ("api", "the library tunnel", "crate::modes::masque::run_masque_tunnel("),
    ("masque", "the direct connect", "run_masque_race(identity, listeners, lastconn_path, shape).await"),
    ("masque", "the direct race entry",
     "race_with_one_refresh(\n        identity,\n        shape,\n        avoid,\n        tls::session_ech(),\n        noize_config(),\n        RaceRoute::Direct,\n    )"),
    ("masque", "the winner carrying WireGuard", "crate::modes::gool::run_gool_on_hop("),
    ("mim", "the outer hop", "race_direct(&primary, &outer_shape, &avoid_inner).await"),
    ("mim", "the inner hop", "match race_through("),
    ("masque", "the library tunnel body",
     "match race_with_one_refresh(\n        identity,\n        &shape,\n        &[],\n        ech,\n        noize,\n        RaceRoute::Direct,\n    )"),
]


def check_entry_points(f):
    for key, what, call in ENTRY_POINTS:
        need(f[key], call, f"{what} ({key}) must make its race call")
    # The prompt's own h2 answer is a choice too: without the flag the race
    # would read the row as untouched and run both lanes.
    need(f["prompt"], 'crate::settings::set("AETHER_MASQUE_HTTP2_CHOSEN", "1");',
         "a carrier picked at the prompt is a choice the race honours")


def check_lane_choice(f):
    settings = f["settings"]
    need(settings, "    H3Only,", "the transport row has its own h3-only state")
    need(settings, 'if h2_env.trim() == "1" {',
         "a stored choice is h2 when the carrier says h2 and h3 otherwise")
    need(settings, "LaneChoice::H3Only => policy.h3_only(),",
         "an explicit HTTP/3 choice narrows the race to the h3 lane alone")
    need(settings, "h3 lane only (cap 8, no h2 candidate is built): HTTP/3 was chosen",
         "the log says out loud that HTTP/3 was chosen and no h2 candidate is built")
    need(f["main"], 'H3("HTTP/3", "h3", "QUIC only; pick HTTP/2 where UDP is blocked")',
         "the h3 label describes the lane the option really builds")
    refuse(f["main"], "QUIC first; falls back to HTTP/2",
           "the old h3 label promised an h2 fallback the option does not build")
    need(f["strings"], '"QUIC only; pick HTTP/2 where UDP is blocked" to Triple(',
         "the h3 label's translations follow the same text")
    need(f["russian"], '"QUIC only; pick HTTP/2 where UDP is blocked" to "',
         "the russian h3 label follows the same text")


def check_winner_alive(f):
    masque = f["masque"]
    need(masque, "fn winner_is_accepted(alive: bool, network_changed: bool, terminal: bool) -> bool {",
         "the reference's acceptance rule for a finished race is its own function")
    need(masque, "let alive = !win.hop.exit.is_finished();",
         "the winner's tunnel task is checked before the winner is accepted")
    need(masque, "let changed = masque_race::network_generation() != generation;",
         "the network generation is checked again after the race is decided")
    need(masque, "if winner_is_accepted(alive, changed, race.terminal.is_some()) {",
         "the winner is accepted only while it is alive and the network is the same")
    need(masque, "shutdown_late(win.hop).await;",
         "a dead winner or a changed network shuts the ready winner down")
    need(masque, "race.terminate(masque_race::End::NetworkChanged);",
         "a winner lost to a network change ends the race on that error")


def check_carrier_chain_choice(f):
    lib = f["lib"]
    marked = (
        'crate::settings::set("AETHER_MASQUE_HTTP2", "1");\n'
        '            crate::settings::set("AETHER_MASQUE_HTTP2_CHOSEN", "1");'
    )
    if count(lib, marked) != 2:
        raise AssertionError(
            "both reverse carriers (tor and psiphon) mark their http/2 carrier as a choice"
        )


def check_cli_choice(f):
    cli = f["cli"]
    if count(cli, 'set("AETHER_IP_CHOSEN", "1")') != 4:
        raise AssertionError("every family flag (-4, -6, --dual, --ip) marks the choice")
    if count(cli, 'set("AETHER_MASQUE_HTTP2_CHOSEN", "1")') != 2:
        raise AssertionError("both transport flags (--h2 and --h3) mark the choice")
    need(cli, 'set("AETHER_MASQUE_HTTP2_CHOSEN", "1")',
         "a transport flag on the command line is a choice the race honours")
    need(cli, 'set("AETHER_IP_CHOSEN", "1")',
         "a family flag on the command line is a choice the race honours")


CHECKS = {
    "entry_points": check_entry_points,
    "scope": check_scope,
    "pins_are_policy": check_pins_are_policy,
    "assigned_rounds": check_assigned_rounds,
    "h2_dial_override": check_h2_dial_override,
    "mim": check_mim,
    "gool_hop": check_gool_hop,
    "library_tunnel": check_library_tunnel,
    "rows": check_rows,
    "foreign_pin": check_foreign_pin,
    "one_opener": check_one_opener,
    "one_fingerprint": check_one_fingerprint,
    "no_scanner_pool": check_no_scanner_pool,
    "refresh": check_refresh,
    "lane_choice": check_lane_choice,
    "winner_alive": check_winner_alive,
    "carrier_chain_choice": check_carrier_chain_choice,
    "cli_choice": check_cli_choice,
}

# One mutation per rule: the check named first must fail on the mutated source.
MUTANTS = [
    ("scope", "masque",
     "run_masque_race(identity, listeners, lastconn_path, shape).await",
     "run_masque_race(identity, listeners, lastconn_path, shape);"),
    ("scope", "masque",
     "let shape = masque_shape(gool_inner)?;",
     "let shape = MasqueShape::default();"),
    ("pins_are_policy", "masque",
     "policy = policy.h3_only().ipv4_only();",
     "policy = policy.ipv4_only();"),
    ("pins_are_policy", "masque",
     "policy = policy.h2_only();",
     "policy = policy;"),
    ("assigned_rounds", "masque",
     "return Ok(vec![first, pool]);",
     "return Ok(vec![first]);"),
    ("h2_dial_override", "race",
     "if !narrow.h2_pinned.is_empty() {",
     "if false {"),
    ("mim", "mim",
     "let inner_shape = hop_shape(pinned.inner, true);",
     "let inner_shape = hop_shape(pinned.inner, false);"),
    ("mim", "mim",
     "let avoid_outer = [outer.endpoint.ip()];",
     "let avoid_outer: [IpAddr; 0] = [];"),
    ("gool_hop", "gool",
     "pub(crate) async fn run_gool_on_hop(",
     "pub(crate) async fn run_gool_on_hop_old("),
    ("library_tunnel", "masque",
     "        pinned: vec![peer],\n        only: true,",
     "        pinned: vec![peer],\n        only: false,"),
    ("rows", "core_config",
     'out["AETHER_MASQUE_HTTP2_CHOSEN"] = "1"',
     'out["AETHER_MASQUE_HTTP2_CHOSEN"] = "0"'),
    ("foreign_pin", "warp",
     'if (foreign && want != "h3") return Rule("h3", true, "Foreign IP runs H3 only")',
     'if (false && foreign && want != "h3") return Rule("h3", true, "Foreign IP runs H3 only")'),
    ("one_opener", "masque",
     "opener: Some(candidate_opener(&dial.route, lane, dial.opener)),",
     "opener: Some(dial.opener),"),
    ("one_fingerprint", "masque",
     "fingerprint: Some(dial.fingerprint.clone()),",
     "fingerprint: None,"),
    ("no_scanner_pool", "masque",
     "the scanner setting does not narrow the MASQUE race",
     "the scanner setting narrows the MASQUE race"),
    ("entry_points", "lib",
     "run_masque(identity, listeners, lastconn_path, None).await", ""),
    ("entry_points", "lib",
     "run_masque(identity, listeners, lastconn_path, Some(inner_path)).await", ""),
    ("entry_points", "masque",
     "race_with_one_refresh(\n        identity,\n        shape,\n        avoid,\n        tls::session_ech(),\n        noize_config(),\n        RaceRoute::Direct,\n    )", ""),
    ("entry_points", "mim",
     "race_direct(&primary, &outer_shape, &avoid_inner).await", ""),
    ("entry_points", "masque",
     "match race_with_one_refresh(\n        identity,\n        &shape,\n        &[],\n        ech,\n        noize,\n        RaceRoute::Direct,\n    )", ""),
    ("entry_points", "lib",
     "run_mim(primary, secondary, listeners).await", ""),
    ("entry_points", "api",
     "crate::modes::masque::run_masque_tunnel(", ""),
    ("entry_points", "masque",
     "run_masque_race(identity, listeners, lastconn_path, shape).await", ""),
    ("entry_points", "masque",
     "crate::modes::gool::run_gool_on_hop(", ""),
    ("entry_points", "mim",
     "match race_through(", "match Ok::<RaceWin, RaceEnd>(unreachable!()) {"),
    ("entry_points", "prompt",
     'crate::settings::set("AETHER_MASQUE_HTTP2_CHOSEN", "1");', ""),
    ("refresh", "masque",
     "Err(RaceEnd::PinMismatch) => {",
     "Err(RaceEnd::Setup(_)) => {"),
    ("lane_choice", "settings",
     "LaneChoice::H3Only => policy.h3_only(),",
     "LaneChoice::H3Only => policy,"),
    ("lane_choice", "main",
     '"QUIC only; pick HTTP/2 where UDP is blocked"',
     '"QUIC first; falls back to HTTP/2 if UDP is blocked"'),
    ("winner_alive", "masque",
     "let alive = !win.hop.exit.is_finished();",
     "let alive = true;"),
    ("winner_alive", "masque",
     "if winner_is_accepted(alive, changed, race.terminal.is_some()) {",
     "if true {"),
    ("carrier_chain_choice", "lib",
     'crate::settings::set("AETHER_MASQUE_HTTP2_CHOSEN", "1");',
     ""),
    ("cli_choice", "cli",
     'set("AETHER_IP_CHOSEN", "1")',
     ""),
    ("cli_choice", "cli",
     'set("AETHER_MASQUE_HTTP2_CHOSEN", "1")',
     ""),
]


def load():
    files = {}
    for key, path in FILES.items():
        if not path.is_file():
            raise AssertionError(f"missing source file for {key}: {path}")
        files[key] = path.read_text(encoding="utf-8")
    return files


def main():
    files = load()
    for name, check in CHECKS.items():
        check(files)
        print(f"ok   {name}")

    killed = 0
    for check_name, key, old, new in MUTANTS:
        if old == new:
            raise AssertionError(f"mutant for {check_name} is a no-op")
        mutated = dict(files)
        if old not in mutated[key]:
            raise AssertionError(
                f"mutant for {check_name} does not apply to {key}: {old!r}"
            )
        mutated[key] = mutated[key].replace(old, new, 1)
        failed = False
        try:
            CHECKS[check_name](mutated)
        except AssertionError:
            failed = True
        if not failed:
            raise AssertionError(
                f"the {check_name} check stayed green on a mutated {key}"
            )
        print(f"killed mutant -> {check_name}")
        killed += 1

    print(f"{len(CHECKS)} checks green, {killed} mutants killed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
