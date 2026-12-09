#!/usr/bin/env python3
"""Contract: the MasterDNS transport (3.4.31, header-toggle step 2) is real
wiring, not UI decoration — and it does not touch the existing eight.

Pins:
  1. The service branch: proxy-mode refusal, the start path (TUN first, then
     engine, then Hev to 127.0.0.1:18000), the stop path killing the child.
  2. Engine bridge mechanics: ProcessBuilder on libstormdns.so, TOML built
     with reserved-key filtering, listener+session wait, destroyForcibly.
  3. Storage: key in SecureStore (never in the shareable JSON), share codecs.
  4. TunnelStatus counts the engine in isActive/isWholeDeviceRouting.
  5. The rail keeps exactly the pre-change eight transports — the ninth label
     must NOT appear there (it would shrink the dial), while the mode page
     still lists it.
  6. Every new user-visible string is in Strings.kt AND RussianStrings.kt.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
UI = (APP / "MainActivity.kt").read_text()
SVC = (APP / "MsnGuardVpnService.kt").read_text()
ENGINE = (APP / "MasterDnsEngine.kt").read_text()
CONFIGS = (APP / "MasterDnsConfigs.kt").read_text()
STATUS = (APP / "TunnelStatus.kt").read_text()
STRINGS = (APP / "Strings.kt").read_text()
RUSSIAN = (APP / "RussianStrings.kt").read_text()
ASSETS_7629 = (ROOT / "app/src/main/assets/resolvers_7629.txt").read_text()
ASSETS_4785 = (ROOT / "app/src/main/assets/resolvers_4785.txt").read_text()


class MasterDnsStep2Contract(unittest.TestCase):
    def test_service_branch_and_order(self):
        # Proxy mode is refused before any start.
        self.assertIn('proxyMode && currentProtocol.contains("MASTERDNS")', SVC)
        # The start branch is after SHARD's (SHARD keeps priority) and returns.
        self.assertIn('currentProtocol.contains("MASTERDNS")', SVC)
        self.assertIn("startMasterDnsTunnel()", SVC)
        # TUN is established BEFORE the engine (carrier routes exist first).
        start = SVC.split("private fun startMasterDnsTunnel", 1)[1].split("private fun", 1)[0]
        self.assertIn(".establish() ?: error(", start)
        self.assertLess(start.index(".establish()"), start.index("MasterDnsEngine.start"))
        # Hev drives the TUN into the engine's SOCKS port, mapdns as resolver.
        self.assertIn("val dnsSocksPort = if (slipnet) SlipNetEngine.BRIDGE_PORT else MasterDnsEngine.PORT", start)
        self.assertIn("TunEngineManager.start(this, tun!!, dnsSocksPort, mtu = mtu)", start)
        self.assertIn("HevEngine.MAP_DNS_ADDRESS", start)
        # Engine stop is wired into the disconnect path (the LAST branch, in
        # stopTunnel — earlier occurrences are the proxy refusal and the start
        # dispatcher).
        stop_branch = SVC.split('if (currentProtocol.contains("MASTERDNS")) {')[-1]
        # 3.4.61 added the cache-refresh stop ahead of the engine's; the window
        # only needs to reach the engine stop, so it is bounded by the next
        # top-level branch rather than a byte count. 3.4.83 replaced the bare
        # stop() with cancelStartup(), which sets the wait loop's flag and then
        # stops the engine — same teardown, without the monitor block.
        self.assertIn("MasterDnsEngine.cancelStartup()", stop_branch[:3000])

    def test_engine_bridge_mechanics(self):
        self.assertIn("libstormdns.so", ENGINE)
        self.assertIn("ProcessBuilder", ENGINE)
        self.assertIn('"--config", configFile.absolutePath', ENGINE)
        self.assertIn('"--resolvers", resolversFile.absolutePath', ENGINE)
        # 3.4.75: readiness is the listener, not a log marker. The engine only
        # opens SOCKS after its MTU tests and its handshake, and a printed
        # verdict is a failure — so the wait is portOpen() plus START_FAILURES.
        # 3.4.81: the wait moved into attempt(); 3.4.83 made it unbounded, so
        # the success path returns instead of returning a Boolean.
        self.assertIn("if (portOpen(probeHost, listenPort)) return", ENGINE)
        self.assertIn("private val START_FAILURES = listOf(", ENGINE)
        self.assertIn('"MTU tests failed"', ENGINE)
        self.assertIn("destroyForcibly", ENGINE)
        self.assertIn("LOCAL_DNS_ENABLED = false", ENGINE)
        # Reserved-key filtering: user TOML can never override identity.
        for reserved in ("DOMAINS", "ENCRYPTION_KEY", "DATA_ENCRYPTION_METHOD", "LISTEN_PORT"):
            self.assertIn(reserved, ENGINE.split("RESERVED_KEYS", 1)[1][:400])

    def test_storage_separates_key_from_json(self):
        self.assertIn("SecureStore.putSecret", CONFIGS)
        self.assertIn("SecureStore.getSecret", CONFIGS)
        # The JSON serializer never writes the key.
        serializer = CONFIGS.split("private fun save(", 1)[1].split("fun upsert", 1)[0]
        self.assertNotIn("putKey", serializer)
        self.assertNotIn('"key"', serializer)
        # Both share-link families decode; our own masterdns:// round-trips.
        self.assertIn("PingNG-MasterDNS://", CONFIGS)
        self.assertIn("pmd://", CONFIGS)
        self.assertIn("masterdns://", CONFIGS)
        self.assertIn("encodeShareLink", CONFIGS)

    def test_tunnel_status_counts_engine(self):
        self.assertIn("MasterDnsEngine.isRunning", STATUS)

    def test_rail_keeps_exactly_eight(self):
        # The filtered rail list excludes the ninth transport...
        self.assertIn("Protocol.entries.filter { it != Protocol.MASTERDNS }", UI)
        # ...and every select() resolves against that same list.
        self.assertGreaterEqual(UI.count("railProtocols.indexOf"), 2)
        # The mode page still lists all nine (it is a real connect choice).
        self.assertIn("Protocol.entries.forEachIndexed", UI)
        # The enum entry exists with the right core name.
        self.assertIn('MASTERDNS("MasterDNS", "masterdns"', UI)

    def test_dns_page_shape(self):
        # Cards: remark + domain + pills + row menu; empty state with add.
        self.assertIn("rebuildMasterDnsCards()", UI)
        # 3.4.39: the ⋮ text menu became three round icon actions on the card.
        self.assertIn("masterDnsIconAction(", UI)
        self.assertIn("confirmDeleteMasterDnsConfig(", UI)
        self.assertIn("selectMasterDnsConfig", UI)
        # Selecting a card selects the transport too — the play button must
        # connect with MasterDNS, not whatever the rail last had.
        self.assertIn("updateConnectionMode(Protocol.MASTERDNS)", UI)
        # Bottom bar shares the main connection state and connects via the
        # same toggle.
        self.assertIn("toggleTunnel()", UI)
        self.assertIn("renderMasterDnsBar()", UI)
        # Add sheet: manual / paste link / TXT import.
        self.assertIn("showMasterDnsAddSheet", UI)
        self.assertIn("pasteMasterDnsLink", UI)
        self.assertIn("importMasterDnsResolvers", UI)
        self.assertIn("MASTERDNS_IMPORT_REQUEST", UI)
        # 3.4.39: no per-card ping pill. The only latency number is the
        # connection test in the bottom bar, and it rides the tunnel.
        self.assertNotIn("pingMasterDnsCards()", UI)
        self.assertIn("onMasterDnsBarInfoTapped()", UI)

    def test_resolver_assets_bundled(self):
        # 3.4.45: two lists ship, each named for its own line count.
        self.assertIn("1.0.0.1", ASSETS_7629)
        self.assertIn("223.5.5.5", ASSETS_7629)
        self.assertEqual(len(ASSETS_7629.splitlines()), 7629)
        self.assertEqual(len(ASSETS_4785.splitlines()), 4785)
        # The old 18-line sample is gone: nothing baked a default into the editor.
        self.assertFalse((ROOT / "app/src/main/assets/masterdns_client_resolvers.txt").exists())

    def test_mtu_method_exists(self):
        self.assertIn("MASTERDNS(KEY_MASTERDNS", (APP / "MtuConfig.kt").read_text())

    def test_no_english_ui_text_bypasses_strings(self):
        # The new Toast/status literals inside the DNS code must all go
        # through Strings.t — scan the new functions for raw quoted Toast text.
        for fn in ("pasteMasterDnsLink", "readMasterDnsResolvers", "saveMasterDnsConfig"):
            body = UI.split(fn, 1)[1][:2400]
            for m in re.finditer(r'toastShort\("([^"]+)"\)', body):
                self.fail(f"raw toast text in {fn}: {m.group(1)}")

    def test_new_strings_present_in_all_locales(self):
        keys = [
            "Add config", "Add manually", "Add MasterDNS config",
            "Encryption key", "Method", "Resolvers",
            "MasterDNS connected via %s",
            "No MasterDNS config selected — add one on the DNS page",
        ]
        for key in keys:
            self.assertIn(f'"{key}" to Triple', STRINGS, f"Strings.kt missing: {key}")
            self.assertIn(f'"{key}" to "', RUSSIAN, f"RussianStrings.kt missing: {key}")


if __name__ == "__main__":
    unittest.main()
