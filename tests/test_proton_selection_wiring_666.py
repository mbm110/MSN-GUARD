"""Selection-to-connection wiring for the real Proton connect path.

Automatic selection runs inside the connect sequence through the injected
selector and carrier probe. A manual choice or a connection-pinned node is
resolved from the prepared directory and is never probed or overridden; an
unavailable selected node is an explicit selected_server_unavailable error with
no automatic fallback. The chosen node is remembered for the connection. A
no-response automatic fallback is never cached. No version bump and no
reference project names are allowed.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
MAIN = APP / "MainActivity.kt"
PROTON = APP / "proton"
CONNECT = PROTON / "ProtonConnect.kt"
SELECTOR = PROTON / "ProtonServerSelector.kt"
PROBE = PROTON / "ProtonCarrierProbe.kt"
SEQUENCE = PROTON / "ProtonChainSequence.kt"
BUILD = ROOT / "app/build.gradle.kts"
JVM = ROOT / "app/src/test/java/com/msnguard/vpn/proton/ProtonConnectTest.kt"
FORBIDDEN = ("us" + "que", "George" + "Xie")


class ProtonSelectionWiringContract(unittest.TestCase):
    def test_files_exist(self):
        for path in (CONNECT, SELECTOR, PROBE, SEQUENCE, JVM):
            self.assertTrue(path.is_file(), path.name)

    def test_version_is_unchanged(self):
        build = BUILD.read_text(encoding="utf-8")
        self.assertRegex(build, r"versionCode\s*=\s*672\b")
        self.assertRegex(build, r'versionName\s*=\s*"3\.5\.70"')

    def test_manual_and_pinned_selection_bypass_the_selector(self):
        text = CONNECT.read_text(encoding="utf-8")
        self.assertIn("val manual = record.selectedServer()", text)
        self.assertIn("val pinned = selection?.selected(record.id, manual)", text)
        self.assertIn("val selected = manual ?: pinned", text)
        self.assertRegex(
            text,
            r"selector\.choose\(\s*record\.serverCatalog,\s*null,\s*record\.catalogRevision\s*\)",
        )
        self.assertNotIn("selector.choose(record.serverCatalog, manual", text)
        self.assertNotIn("record.serverCatalog.firstOrNull", text)
        self.assertIn("selection?.remember(record.id, manual, meta.id)", text)

    def test_selected_node_unavailable_is_explicit_and_never_falls_back(self):
        text = CONNECT.read_text(encoding="utf-8")
        self.assertIn('throw ProtonFailure("selected_server_unavailable")', text)
        self.assertIn(
            "record.connectionCache?.peers?.firstOrNull { it.meta.id == selected }?.meta",
            text,
        )
        self.assertNotIn('"node_unavailable"', text)

    def test_automatic_fallback_flag_is_reported_and_not_cached(self):
        text = CONNECT.read_text(encoding="utf-8")
        self.assertRegex(text, r"val\s+fallbackUsed:\s*Boolean\s*=\s*false")
        self.assertRegex(text, r"fallbackUsed\s*=\s*seq\.fallbackUsed")
        sequence = SEQUENCE.read_text(encoding="utf-8")
        self.assertIn("val cachesFallback: Boolean get() = false", sequence)

    def test_automatic_selection_runs_inside_the_connect_sequence_with_the_probe(self):
        main = MAIN.read_text(encoding="utf-8")
        at = main.find("private fun startProtonConnect()")
        self.assertGreaterEqual(at, 0)
        block = main[at:main.find("private fun disconnectProton()", at)]
        self.assertRegex(block, r"ProtonServerSelector\(\s*ProtonCarrierProbe\(")
        self.assertIn("selector = selector,", block)
        connect = CONNECT.read_text(encoding="utf-8")
        self.assertIn("ProtonChainSequence(carrier, agent, tunnel, automatic, device, clock)", connect)
        self.assertIn("override fun probeSelection(automatic: Boolean): SelectionResult", connect)

    def test_manual_bypass_stays_before_the_probe_in_the_selector(self):
        text = SELECTOR.read_text(encoding="utf-8")
        manual = text.find("manualNodeId != null")
        probe = text.find("probe.roundTripMillis")
        self.assertGreater(manual, -1)
        self.assertGreater(probe, -1)
        self.assertLess(manual, probe)

    def test_jvm_test_pins_the_required_cases(self):
        test = JVM.read_text(encoding="utf-8")
        for name in (
            "automaticSelectionProbesInsideTheSequenceBetweenCarrierAndCertificate",
            "automaticNoResponseFallbackIsUsedButNotCachedInTheConnectPath",
            "manualSelectionIsNeverProbedOrOverriddenEvenWithWarmAutomaticCache",
            "manualUnavailableServerIsExplicitSelectedServerUnavailableWithNoFallback",
            "automaticWithEmptyCatalogFailsExplicitlyWithoutFallback",
            "pinnedSelectionSkipsTheSelectorAndNeverProbes",
            "pinnedMissingNodeFailsSelectedServerUnavailableWithoutProbe",
            "automaticSelectionRemembersTheChosenNodeForTheConnection",
        ):
            self.assertIn(name, test, name)

    def test_no_forbidden_reference_names(self):
        for path in (MAIN, CONNECT, SELECTOR, PROBE, SEQUENCE, JVM, Path(__file__)):
            text = path.read_text(encoding="utf-8").lower()
            for name in FORBIDDEN:
                self.assertNotIn(name.lower(), text, f"{name} in {path.name}")


if __name__ == "__main__":
    unittest.main()
