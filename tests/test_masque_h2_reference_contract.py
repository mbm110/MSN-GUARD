from pathlib import Path


ROOT = Path(__file__).parents[1]
CORE = ROOT / "core/aether/src/lib.rs"
CORE_TEXT = CORE.read_text(encoding="utf-8")
# 3.5.51 piece-two item 2: these module-level tests run again; the masque and
# provisioning code they judge moved out of lib.rs into their own modules, so
# they read those modules (same properties, today's anchors).
MASQUE_TEXT = (ROOT / "core/aether/src/modes/masque.rs").read_text(encoding="utf-8")
PROVISION_TEXT = (ROOT / "core/aether/src/provision.rs").read_text(encoding="utf-8")


def test_masque_h2_uses_configured_sni_for_probe_cache_and_session():
    # the probe cache is saved with the name the session is using: 3.5.54 saves
    # the race's winning name (the one the tunnel was established with).
    block = MASQUE_TEXT.split("lastconn::save_masque(", 1)[1].split(");", 1)[0]
    assert "&win.sni," in block
    # the h2 session sends the sni the hop was established with, not the default
    block = MASQUE_TEXT.split("let tunnel_task = if h2", 1)[1].split("} else {", 1)[0]
    assert "\n            sni,\n" in block and "MASQUE_SNI" not in block
    # a quick verify with no explicit name walks the configured candidates and
    # marks the one that worked as in use
    block = MASQUE_TEXT.split("async fn quick_verify_masque_peer", 1)[1].split(
        "async fn verify_name", 1
    )[0]
    assert "crate::sni::candidates()" in block
    assert "crate::sni::in_use(&name)" in block


def test_existing_masque_identity_does_not_reenable_warp():
    block = PROVISION_TEXT.split("async fn load_or_provision_masque", 1)[1].split(
        "no masque identity found", 1
    )[0]
    assert "loaded existing masque identity" in block
    assert "enable_warp" not in block


def test_new_masque_identity_enables_warp_before_save():
    block = PROVISION_TEXT.split("no masque identity found", 1)[1].split(
        "provisioned and saved new masque identity", 1
    )[0]
    assert "enable_warp_on(&identity).await?" in block
    assert block.index("enable_warp") < block.index("config::save")


def test_h2_applies_fingerprint_to_context_and_connection_options():
    block = (ROOT / "core/aether/src/masque_h2.rs").read_text(encoding="utf-8")
    # One snapshot per connect: the race hands every candidate the same
    # fingerprint, and a tunnel with none reads the options once, here.
    assert "unwrap_or_else(tls::Fingerprint::configured)" in block
    assert "fingerprint.apply(&mut builder, H2_ALPN)?;" in block


def test_regular_ipv4_scan_uses_reference_gateway_set_before_ranges():
    prober = (ROOT / "core/aether/src/prober.rs").read_text(encoding="utf-8")
    assert "pub const MASQUE_GATEWAYS_V4" in prober
    assert "pub fn zero_trust_mode()" in prober
    assert "if !zero_trust_mode() {" in prober
    block = prober.split("let (v4_seeds, ranges) = if team {", 1)[1].split("};", 1)[0]
    assert "(MASQUE_GATEWAYS_V4, Vec::new())" in block
    assert "(MASQUE_SEEDS, masque_cidrs_v4())" in block


def test_masque_h2_keeps_api_ech_disabled_when_no_key_is_available():
    tls = (ROOT / "core/aether/src/tls.rs").read_text(encoding="utf-8")
    config = (ROOT / "app/src/main/java/com/msnguard/vpn/CoreConfig.kt").read_text(encoding="utf-8")
    assert 'variable: "AETHER_API_ECH"' in tls
    assert 'if (socksProxyForCore.isBlank() && !isMasqueForEnv)' in config
    assert 'out["AETHER_API_ECH"] = echValue' in config


def test_masque_h2_keeps_fragmentation_opt_in():
    config = (ROOT / "app/src/main/java/com/msnguard/vpn/CoreConfig.kt").read_text(encoding="utf-8")
    marker = '        // H2 fragmentation is opt-in, matching the working profile\'s default.\n'
    block = config.split(marker, 1)[1].split('        // ECH:', 1)[0]
    assert 'H2_FRAGMENTATION_PREF, "off"' in block
    assert 'if (isMasqueForEnv) {' in block
    assert 'out["AETHER_MASQUE_H2_FRAGMENT"] = if (fragOn && fragRule.applied) "1" else "0"' in block


def test_masque_does_not_prepare_api_or_session_ech():
    config = (ROOT / "app/src/main/java/com/msnguard/vpn/CoreConfig.kt").read_text(encoding="utf-8")
    block = config.split("// ECH:", 1)[1].split("// Zero Trust", 1)[0]
    assert "val isWarpForIdentity = !isMasqueForEnv" in block
    assert 'echLower.isEmpty() && isMasqueForEnv' not in block
    assert 'out["AETHER_API_ECH"]' in block
    assert 'out["AETHER_ECH"] = echValue' in block
    assert 'if (isMasqueForEnv) {' in block
    assert 'out.remove("AETHER_API_ECH")' in block


def test_masque_startup_budget_covers_api_and_scan():
    service = (ROOT / "app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").read_text(encoding="utf-8")
    activity = (ROOT / "app/src/main/java/com/msnguard/vpn/MainActivity.kt").read_text(encoding="utf-8")
    # the budget moved from the activity to the service's per-rung ladder; both
    # the default and the follow ladder carry it
    assert service.count("MtuConfig.Method.MASQUE -> 300_000L") >= 2
    assert "Protocol.MASQUE -> if (CoreConfig.mimArmed(this)) 300_000L else 300_000L" not in activity
