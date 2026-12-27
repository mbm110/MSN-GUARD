"""Guard the first-connect MASQUE budget and live Identity Vault state."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
UI = (APP / "MainActivity.kt").read_text()
SERVICE = (APP / "MsnGuardVpnService.kt").read_text()
CORE = (ROOT / "core/aether/src/lib.rs").read_text()
PROVISION = (ROOT / "core/aether/src/provision.rs").read_text()
MASQUE_MODE = (ROOT / "core/aether/src/modes/masque.rs").read_text()


class WarpUiContract(unittest.TestCase):
    def test_masque_first_connect_budget_is_80_seconds(self):
        # 3.4.x: the standalone autoScanBudgetMs()/AUTO_SCAN_LADDER the 2026-10
        # pin wanted was removed in the ladder refactor. The FIRST-CONNECT
        # patience now lives in two places, both pinned here:
        #  1. the MTU rung budget in the service (MASQUE 300s: 4×20s API
        #     retries can precede the 120s H2 gateway scan — 80s alone fires
        #     "no s0 listener" while a healthy core is still scanning),
        #  2. the verify gate's capped extensions (4 × 20s = 80s on top of the
        #     base budget).
        self.assertIn("MtuConfig.Method.MASQUE -> 300_000L", SERVICE)
        self.assertIn("const val VERIFY_RECONNECT_EXTENSION_MS = 20_000L", UI)
        self.assertIn("const val VERIFY_RECONNECT_EXTENSIONS = 4", UI)

    def test_vault_reflects_identity_created_on_home_screen(self):
        self.assertIn("IdentityRelayClient.provision(this@MsnGuardVpnService, relayProtocol)", SERVICE)
        self.assertIn("fun hasVaultIdentity(p: String): Boolean = IdentityProvisioner.hasIdentity", UI)
        self.assertIn("refreshWarpIdentityCards = ::refreshVaultCards", UI)
        self.assertIn("if (warpSettingPage != null) refreshWarpIdentityCards?.invoke()", UI)
        self.assertIn("refreshWarpIdentityCards = null", UI)
        self.assertRegex(UI, r"\(card\.getChildAt\(0\) as\? TextView\)\?\.text\s*=\s*\n\s*if \(isOk\)")

    def test_cache_is_after_warp_enable_in_core(self):
        # What keeps a stale identity out of a live session: the WARP enable happens while the
        # identity is being loaded, before the tunnel is built from it, and the cached gateway
        # is only reused inside that tunnel. The two now live in different files, so the order
        # is read off the call sites and the enable off the loader. The loader enables through
        # its own `enable_warp_on` wrapper (the engine's 2.5.0 name), which is what calls the
        # API; the enable must still land before the new identity is written to disk.
        load = CORE.index("load_or_provision_masque(&config_path)")
        run = CORE.index("run_masque(identity, listeners")
        self.assertLess(load, run)
        # Scope to THIS loader: enable_warp_on has other callers in the file.
        start = PROVISION.index("async fn load_or_provision_masque(")
        loader = PROVISION[start:PROVISION.index("\n}\n", start)]
        self.assertIn("enable_warp_on(&identity).await?;", loader)
        self.assertIn("account::enable_warp(&identity.device_id, &identity.access_token)", PROVISION)
        # A loaded identity is never enabled again; only a NEW one is, before its save.
        self.assertEqual(loader.count("enable_warp_on("), 1)
        tail = loader.index("no masque identity found")
        self.assertLess(
            loader.index("enable_warp_on(&identity).await?;", tail),
            loader.index("config::save(config_path, &identity)?;", tail),
        )
        # 3.5.54: the race no longer pre-verifies a remembered gateway (it races
        # the pool every connect); what the last connection still lends the next
        # one is its server name and its opener, adopted inside the tunnel.
        self.assertIn("if let Some(cached) = lastconn::load(&lastconn_path) {", MASQUE_MODE)
        self.assertIn("crate::sni::adopt(&cached.sni);", MASQUE_MODE)
        self.assertIn("crate::opener::adopt_named(&cached.opener);", MASQUE_MODE)


if __name__ == "__main__":
    unittest.main()
