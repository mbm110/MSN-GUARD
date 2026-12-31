#!/usr/bin/env python3
"""The 657 contract: family split off the MNI row, two scanner engines, the
WireGuard/WoW race, the old stored rows that must never act again.

Every check reads the working tree as it is and states one rule that the
build must keep. Run it on the code before the change: every rule is red.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app" / "src" / "main" / "java" / "com" / "msnguard" / "vpn"
SRC = ROOT / "core" / "aether" / "src"

FILES = {
    "main": APP / "MainActivity.kt",
    "config": APP / "CoreConfig.kt",
    "strings": APP / "Strings.kt",
    "russian": APP / "RussianStrings.kt",
    "link": APP / "AetherLinkSettings.kt",
    "gradle": ROOT / "app" / "build.gradle.kts",
    "wgmode": SRC / "modes" / "wireguard.rs",
    "gool": SRC / "modes" / "gool.rs",
    "wg_prober": SRC / "wg_prober.rs",
    "race": SRC / "wg_race.rs",
}


def text(files, key):
    path = files.get(key)
    if path is None:
        raise AssertionError(f"missing file for {key}")
    if isinstance(path, str):
        return path
    if not path.is_file():
        raise AssertionError(f"missing source file for {key}: {path}")
    return path.read_text(encoding="utf-8")


def need(files, key, fragment, why):
    body = text(files, key)
    if fragment not in body:
        raise AssertionError(f"{why}\n  missing in {key}: {fragment!r}")


def refuse(files, key, fragment, why):
    body = text(files, key)
    if fragment in body:
        raise AssertionError(f"{why}\n  forbidden in {key}: {fragment!r}")


# --- 1. the family row left the Sni box and its stored row is dead --------

def family_row_is_gone(f):
    refuse(f, "main", 'warpChoice(\n                "IP version",', "the Sni box offers no IP version row")
    refuse(f, "main", 'val ipValues = listOf("v4", "v6", "both")', "no family choice is offered")
    refuse(f, "main", "putString(CoreConfig.WARP_IP_VERSION_PREF", "nothing writes the removed row")
    config = text(f, "config")
    start = config.index("fun ipScanFor(")
    body = config[start:config.index("\n\n", start)]
    if "warpIpVersion" in body or "WARP_IP_VERSION_PREF" in body:
        raise AssertionError("AETHER_IP must not be fed by the removed row")
    refuse(f, "config", 'out["AETHER_IP_CHOSEN"] = "1"', "the app never names a family")


def the_old_row_is_ignored_out_loud(f):
    config = text(f, "config")
    if "warp_ip_version" not in config:
        raise AssertionError("CoreConfig must still name the removed pref so it can be reported")
    if "ignored" not in config.lower():
        raise AssertionError("the old stored family value must be reported as ignored")
    if "warpIpVersion(" in config:
        raise AssertionError("the removed row must not be read as a choice any more")


# --- 2. two scanner engines, both families, default the new one ----------

def scanner_is_two_buttons(f):
    main = text(f, "main")
    refuse(f, "main", "scannerPtechV6Btn", "the third button is gone")
    refuse(f, "main", "WARP_SCANNER_MODE_PTECH_V6", "the v6-only scanner mode is gone")
    need(f, "main", 'Strings.t("Normal - Ipv4/Ipv6")', "first button names the old engine and both families")
    need(f, "main", 'Strings.t("Ptech - Ipv4/Ipv6")', "second button names the new engine and both families")
    config = text(f, "config")
    need(f, "config", 'WARP_SCANNER_MODE_DEFAULT = "ptech"', "the default stays the new engine")
    if "WARP_SCANNER_MODE_PTECH_V6" in config or "WARP_SCANNER_MODE_PTECH_V4" in config:
        raise AssertionError("the split scanner modes must not survive in CoreConfig")
    if 'out["AETHER_WG_PORTS"]' in config:
        raise AssertionError("the scanner no longer sends a port list")
    start = config.index("run {\n            val sm = warpScannerMode(context)")
    block = config[start:config.index("\n        }\n", start)]
    if 'out["AETHER_IP"]' in block:
        raise AssertionError("no scanner may force a single family")


def scanner_never_narrows_masque(f):
    config = text(f, "config")
    start = config.index("run {\n            val sm = warpScannerMode(context)")
    block = config[start:config.index("\n        }\n", start)]
    if "if (isMasqueForEnv) {" not in block or "return@run" not in block:
        raise AssertionError("the scanner block must keep skipping every masque carrier")
    if "MASQUE keeps its own endpoints and races both families" not in block:
        raise AssertionError("the masque skip must say so in the log")
    if "never narrows it" not in text(f, "strings"):
        raise AssertionError("the scanner text must say it never narrows MASQUE")
    if "Masque stays v4" in text(f, "strings"):
        raise AssertionError("no scanner text may promise a masque family")


def scanner_docs_say_the_same_in_every_language(f):
    for key in ("strings", "russian"):
        body = text(f, key)
        if "Ptech-ipv4" in body or "Ptech-ipv6" in body or "Ptech ـ IPv6" in body:
            raise AssertionError(f"{key} still names the removed split scanner")


# --- 3. the WireGuard/WoW race -------------------------------------------

def race_numbers_come_from_the_code(f):
    race = text(f, "race")
    for fragment in (
        "TOTAL_LIMIT: usize = 14",
        "FAMILY_DELAY_MS: u64 = 250",
        "CANDIDATE_MS: u64 = 7_000",
        "BUDGET_MS: u64 = 80_000",
    ):
        if fragment not in race:
            raise AssertionError(f"race constant missing: {fragment}")


def race_runs_in_every_wg_and_wow_shape(f):
    for key in ("wgmode", "gool"):
        body = text(f, key)
        if "race_wg_endpoint" not in body:
            raise AssertionError(f"{key} must hand its endpoint hunt to the race")
    prober = text(f, "wg_prober")
    for fragment in (
        "wg_race::Race::new(first, second, 0)",
        "wg_race::split(&plan)",
        "tasks.abort_all();",
        "race.complete(id, true)",
    ):
        if fragment not in prober:
            raise AssertionError(f"the race driver is missing {fragment!r}")
    if "buffer_unordered" in prober:
        raise AssertionError("the old concurrency scan must not survive beside the race")


def race_uses_the_real_ports(f):
    if "wireguard::wg_ports()" not in text(f, "wgmode"):
        raise AssertionError("the WireGuard paths must dial the engine's own port table")
    wg = text(f, "wg_prober")
    if "WG_PORTS" not in wg and "build_wg_candidates" not in wg:
        raise AssertionError("the engine ports stay the code's own")


# --- 4. version ---------------------------------------------------------

def version_is_657(f):
    gradle = text(f, "gradle")
    if 'versionName = "3.5.64"' not in gradle or "versionCode = 666" not in gradle:
        raise AssertionError("version must be 3.5.64 / 666")


CHECKS = {
    "family_row_is_gone": family_row_is_gone,
    "the_old_row_is_ignored_out_loud": the_old_row_is_ignored_out_loud,
    "scanner_is_two_buttons": scanner_is_two_buttons,
    "scanner_never_narrows_masque": scanner_never_narrows_masque,
    "scanner_docs_say_the_same_in_every_language": scanner_docs_say_the_same_in_every_language,
    "race_numbers_come_from_the_code": race_numbers_come_from_the_code,
    "race_runs_in_every_wg_and_wow_shape": race_runs_in_every_wg_and_wow_shape,
    "race_uses_the_real_ports": race_uses_the_real_ports,
    "version_is_657": version_is_657,
}


def main():
    files = dict(FILES)
    failed = 0
    for name, check in CHECKS.items():
        try:
            check(files)
            print(f"ok   {name}")
        except AssertionError as error:
            failed += 1
            print(f"FAIL {name}: {error}")
    print(f"{len(CHECKS) - failed}/{len(CHECKS)} checks green")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
