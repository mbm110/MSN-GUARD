"""3.4.63: the Scan button for the eight SlipNet modes — SlipNet's own
two-phase resolver scan, not the Storm/Cotten MTU probe.

One test per requirement of the change, pinned on the source that owns it, so
a later edit that re-hides the button, lets the MTU probe answer for a SlipNet
mode, writes a 5/6 resolver into the box, or freezes the UI fails here before
it reaches CI. Structural checks only: they prove the code says this, not that
a phone behaves this way.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
UI = (APP / "MainActivity.kt").read_text(encoding="utf-8")
PROBE = (APP / "SlipNetProbe.kt").read_text(encoding="utf-8")
SCAN = (APP / "SlipNetResolverScan.kt").read_text(encoding="utf-8")
SCANNER = (APP / "EngineScanner.kt").read_text(encoding="utf-8")
ENGINE = (APP / "SlipNetEngine.kt").read_text(encoding="utf-8")
CONFIGS = (APP / "MasterDnsConfigs.kt").read_text(encoding="utf-8")
STRINGS = (APP / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (APP / "RussianStrings.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
KTEST = (ROOT / "app/src/test/java/com/msnguard/vpn/SlipNetResolverScanTest.kt").read_text(encoding="utf-8")


def body_of(text, signature):
    """Brace-balanced body of the function starting at [signature]."""
    at = text.index(signature)
    cursor, depth = text.index("(", at), 0
    while True:
        char = text[cursor]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                break
        cursor += 1
    # An expression-body function (`… = expr`) has no brace: return up to the
    # next blank line, which is where every such one-liner in these files ends.
    rest = text[cursor + 1:]
    newline = rest.index("\n")
    if (rest[:newline].rstrip().endswith("=") or " = " in rest[:newline]) and "{" not in rest[:newline]:
        return text[at:cursor + 1 + rest.index("\n\n")]
    opened = text.index("{", cursor)
    depth, cursor = 0, opened
    while cursor < len(text):
        if text[cursor] == "{":
            depth += 1
        elif text[cursor] == "}":
            depth -= 1
            if depth == 0:
                return text[at:cursor + 1]
        cursor += 1
    raise AssertionError(f"{signature} has no closing brace")


def code_only(text):
    """Source without comments, so a negative pin reads CODE, not prose."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return "\n".join(line for line in text.splitlines() if not line.strip().startswith("//"))


EDIT = body_of(UI, "private fun editMasterDnsConfig(")
CLICK = EDIT[EDIT.index('createSettingsButton(Strings.t("Scan resolvers"))'):]
# 3.4.64: the SlipNet half of the Scan button is a branch of the scan service.
SCAN_SERVICE = (APP / "ResolverScanService.kt").read_text(encoding="utf-8")
SESSION = (APP / "ResolverScanSession.kt").read_text(encoding="utf-8")
SERVICE_START = body_of(SCAN_SERVICE, "private fun startScan(intent: Intent)")
RENDER_END = body_of(UI, "fun renderScanEnd(")
RENDER_STATE = body_of(UI, "fun renderScanState(")
WRITE_BOX = body_of(UI, "fun writeHealthyIntoBox(")
START_SCAN = body_of(UI, "fun startScan(resume: Boolean)")
SCAN_FUN = body_of(SCAN, "fun scan(")

SLIPNET_MODES = re.search(r"slipnetEngines\s*=\s*listOf\(([^)]*)\)", CONFIGS).group(1)
SLIPNET_MODE_NAMES = re.findall(r"ENGINE_([A-Z_]+)", SLIPNET_MODES)


class Item1ButtonForAllEightModes(unittest.TestCase):
    def test_the_eight_modes_are_the_ones_this_change_covers(self):
        self.assertEqual(
            sorted(SLIPNET_MODE_NAMES),
            sorted(["DNSTT", "DNSTT_SSH", "SAYEDNS", "SAYEDNS_SSH", "VAYDNS", "VAYDNS_SSH", "SOAR", "SOAR_SSH"]),
        )

    def test_no_gate_hides_or_refuses_the_button_for_a_slipnet_mode(self):
        # The button was never GONE for a SlipNet mode: the only hide was the
        # guard in its click handler, which returned before doing anything.
        # That guard must stay gone.
        self.assertNotIn("if (MasterDnsConfigs.isSlipNet(masterDnsEngineValue)) return@createSettingsButton", EDIT)
        self.assertIn('createSettingsButton(Strings.t("Scan resolvers"))', EDIT)
        # The status line is still hidden until a scan starts (it is empty).
        status = EDIT[EDIT.index('val scanStatus = label("", 12f, MUTED)'):EDIT.index("var scanButtonView: TextView? = null")]
        self.assertIn("visibility = View.GONE", status)
        # No SlipNet condition ever sets the button's or its row's visibility.
        for row in ("scanResolversRow", "importResolversRow"):
            for line in EDIT.splitlines():
                if row in line and "visibility" in line:
                    self.assertNotIn("isSlipNet", line, line)

    def test_the_ssh_modes_go_through_the_same_branch(self):
        # The branch is keyed on isSlipNet, which is true for all eight,
        # including the four _ssh modes — nothing keys on the SSH hop.
        # 3.4.64: the branch is the scan service's.
        self.assertIn("val isSlipNet = MasterDnsConfigs.isSlipNet(config.engine)", SERVICE_START)
        service = code_only(SERVICE_START)
        for ssh_only in ("isSshMode(", "sshHost", "sshPort", "SlipNetSsh"):
            self.assertNotIn(ssh_only, service, ssh_only)

    def test_the_button_still_sits_in_the_resolver_group_for_both_views(self):
        self.assertIn("reparent(resolverHost, scanResolversRow)", EDIT)
        self.assertEqual(EDIT.count("reparent(resolverHost, scanStatus)"), 2)


class Item2TwoPhasesSlipnetsOwn(unittest.TestCase):
    def test_phase_1_is_one_alive_query_per_candidate(self):
        self.assertIn("fun isAlive(", SCAN)
        alive = body_of(SCAN, "internal fun isAlive(")
        self.assertIn("SlipNetProbe.buildQuery(", alive)
        self.assertIn("QTYPE_A", alive)
        self.assertIn("isAliveReply(reply, QTYPE_A)", alive)

    def test_phase_1_runs_over_the_whole_selected_list(self):
        # Every parsed target is submitted; nothing is sampled or capped.
        self.assertIn("val targets = resolvers.mapNotNull", SCAN_FUN)
        self.assertIn("for (target in targets)", SCAN_FUN)
        self.assertNotIn(".take(", SCAN_FUN)
        self.assertNotIn("sampled", SCAN_FUN)

    def test_phase_1_parallelism_and_timeout_are_slipnets(self):
        self.assertIn("const val PHASE1_CONCURRENCY = 70", SCAN)
        self.assertIn("private val PROBE_TIMEOUT_MS = 3_000", SCAN)

    def test_phase_2_runs_only_for_the_alive_ones(self):
        self.assertIn("val survivors = ArrayList<Target>(alive)", SCAN_FUN)
        self.assertIn("for (target in survivors)", SCAN_FUN)
        self.assertLess(SCAN_FUN.index("val survivors = ArrayList<Target>(alive)"),
                        SCAN_FUN.index("for (target in survivors)"))

    def test_the_six_checks_exist_and_run_in_parallel(self):
        checks = body_of(SCAN, "internal fun tunnelChecks(")
        for check in ("nsSupport(", "txtSupport(", "randomSubdomain(", "tunnelRealism(",
                      "ednsMaxPayload(", "nxdomainCorrect("):
            self.assertIn(check, checks, check)
        self.assertIn("Executors.newFixedThreadPool(MAX_SCORE)", checks)

    def test_check_ns_is_ns_of_the_parent_then_a_for_the_first_ns(self):
        ns = body_of(SCAN, "internal fun nsSupport(")
        self.assertIn("val parent = parentDomain(domain)", ns)
        self.assertIn("ask(transport, parent, QTYPE_NS, random)", ns)
        self.assertIn("firstNsHost(nsReply)", ns)
        self.assertIn("ask(transport, nsHost, QTYPE_A, random)", ns)
        self.assertIn("firstAddress(glue) != null", ns)

    def test_check_txt_is_asked_under_the_parent_zone(self):
        txt = body_of(SCAN, "internal fun txtSupport(")
        self.assertIn("parentDomain(domain)", txt)
        self.assertIn("QTYPE_TXT", txt)

    def test_check_random_subdomain_is_under_the_tunnel_domain_twice(self):
        rnd = body_of(SCAN, "internal fun randomSubdomain(")
        self.assertIn('"${randomLabel(random)}.${randomLabel(random)}.$domain"', rnd)
        self.assertIn("return once() || once()", rnd)
        self.assertNotIn("parentDomain", rnd)

    def test_check_tunnel_realism_is_a_long_base32_txt_query(self):
        realism = body_of(SCAN, "internal fun tunnelRealism(")
        self.assertIn("REALISM_MAX_BYTES", realism)
        self.assertIn("base32(payload)", realism)
        self.assertIn("dotify(", realism)
        self.assertIn("QTYPE_TXT", realism)
        self.assertIn("const val REALISM_MAX_BYTES = 130", SCAN)

    def test_check_edns_probes_512_900_1232_and_needs_an_opt_record(self):
        self.assertIn("internal val EDNS_SIZES = intArrayOf(512, 900, 1232)", SCAN)
        edns = body_of(SCAN, "internal fun ednsMaxPayload(")
        self.assertIn("buildTypedQuery(", edns)
        self.assertIn("rcode(reply) != 1 && hasOptRecord(reply)", edns)

    def test_check_nxdomain_needs_two_of_three_correct(self):
        nxd = body_of(SCAN, "internal fun nxdomainCorrect(")
        self.assertIn('"nxd-${randomLabel(random)}.invalid"', nxd)
        self.assertIn("rcode(reply) == 3", nxd)
        self.assertIn("const val NXDOMAIN_ATTEMPTS = 3", SCAN)
        self.assertIn("const val NXDOMAIN_PASS = 2", SCAN)

    def test_the_test_domain_comes_from_the_config(self):
        # The editor's own Domain field is what the scan is given.
        self.assertIn('val domain = masterDnsEditorFields["domain"]?.text?.toString()?.trim().orEmpty()', START_SCAN)
        self.assertIn("if (domain.isBlank()) {", START_SCAN)

    def test_transport_is_udp_on_the_existing_probe(self):
        self.assertIn("SlipNetProbe.exchange(", SCAN)
        self.assertIn("SlipNetProbe.DnsTransport", SCAN)
        # No second socket stack: the scan opens no socket of its own.
        self.assertNotIn("DatagramSocket(", SCAN)
        self.assertNotIn("Socket(", SCAN)
        self.assertIn("internal fun exchange(", PROBE)
        self.assertIn("DatagramSocket()", PROBE)

    def test_the_realism_probe_honours_the_profiles_query_size(self):
        # 3.4.64: the profile's SlipNet settings travel to the scan service.
        self.assertIn("putExtra(EXTRA_SLIPNET, config.slipnet.toJson().toString())", SCAN_SERVICE)
        self.assertIn("querySize = config.slipnet.dnsPayloadSize,", SERVICE_START)


class Item3ResultLikeStormCotten(unittest.TestCase):
    def test_only_a_six_of_six_resolver_is_reported_healthy(self):
        self.assertIn("const val MAX_SCORE = 6", SCAN)
        self.assertIn("val isCompatible: Boolean get() = score == MAX_SCORE", SCAN)
        self.assertIn("if (checks.isCompatible) {", SCAN_FUN)
        self.assertIn("healthy.add(target.token)", SCAN_FUN)

    def test_healthy_resolvers_land_in_the_box_and_the_source_becomes_custom(self):
        # The box is filled by the one shared writer, the same three steps
        # typing into the box performs.
        self.assertIn('resolverEdit?.setText(healthy.joinToString("\\n"))', WRITE_BOX)
        self.assertIn("masterDnsResolverSource = MasterDnsResolvers.SOURCE_CUSTOM", WRITE_BOX)
        self.assertIn("syncResolverLabel()", WRITE_BOX)
        self.assertIn("applyResolverHint()", WRITE_BOX)
        self.assertIn("writeHealthyIntoBox(s.healthy)", RENDER_END)

    def test_progress_is_shown_with_probed_alive_and_healthy(self):
        # SlipNet's progress reaches the page while the scan runs: the count of
        # FINAL verdicts, the alive resolvers left, and the healthy ones.
        self.assertIn("postProgress(s, scannedBefore + p.settled, s.total, healthyBefore + p.healthy, p.alive)", SERVICE_START)
        receiver = body_of(UI, "val scanReceiver = object : BroadcastReceiver()")
        self.assertIn("renderScanEnd()", receiver)

    def test_the_result_is_announced(self):
        # Both probes announce through the one ending, with the total healthy
        # count (kept + fresh after a Resume).
        self.assertIn('Strings.tf("%d healthy resolvers found", s.healthy.size)', RENDER_END)

    def test_it_runs_off_the_ui_thread(self):
        self.assertIn('}, "resolver-scan").start()', SERVICE_START)
        self.assertNotIn("EngineScanner.scan(", code_only(UI))

    def test_a_stopped_scan_keeps_what_it_found_in_the_box(self):
        # 3.4.63: an interrupted scan no longer throws its healthy resolvers
        # away. 3.4.64: the service merges them into the session and the
        # editor writes them into the box (as Custom) whenever there is any.
        self.assertIn("writeHealthyIntoBox(s.healthy)", RENDER_END)
        finish = body_of(SESSION, "fun finish(")
        self.assertIn("healthy = ResolverScanState.mergeHealthy(healthy, healthyFound, list)", finish)

    def test_the_scan_touches_neither_identity_nor_lock(self):
        for forbidden in ("putKey(", "MasterDnsConfigs.upsert(", "isLocked", "lockPasswordHash",
                          "boundDeviceId", "expirationDate", "allowSharing"):
            self.assertNotIn(forbidden, SERVICE_START, forbidden)
            self.assertNotIn(forbidden, RENDER_END + START_SCAN + body_of(UI, "fun promptSaveScannedList("), forbidden)

    def test_the_new_strings_exist_in_every_locale(self):
        for key in ("No resolvers to scan", "Scanning… %s · %s alive · %s healthy"):
            self.assertIn(f'"{key}" to Triple(', STRINGS)
            self.assertIn(f'"{key}" to "', RUSSIAN)


class Item3Cancellable(unittest.TestCase):
    def test_a_second_press_stops_a_running_slipnet_scan(self):
        # 3.4.64: Stop is the same press for both probes; the SlipNet worker
        # polls the one flag the press flips.
        self.assertIn("cancelled = { s.stopFlag.get() }", SERVICE_START)

    def test_the_worker_polls_the_stop_flag(self):
        self.assertIn("if (cancelled()) return@submit", SCAN_FUN)

    def test_leaving_the_page_stops_it_too(self):
        # 3.4.64 reversed the 3.4.63 rule: the scan outlives the editor page.
        self.assertNotIn("page !== masterDnsEditorPage", SCAN_SERVICE)
        self.assertNotIn("masterDnsEditorPage !== mp", code_only(UI))


class Item4LockedView(unittest.TestCase):
    def setUp(self):
        self.locked = EDIT[EDIT.index("val applyLockedRows: () -> Unit = {"):EDIT.index("applyBasicRows = rows@{")]

    def test_the_locked_body_offers_the_scan_button_when_the_list_is_not_hidden(self):
        self.assertIn("if (existing?.resolversHidden == true)", self.locked)
        self.assertIn("basicBody.addView(hiddenResolversRow)", self.locked)
        self.assertIn("reparent(resolverHost, scanResolversRow)", self.locked)
        self.assertIn("basicBody.addView(resolverHost)", self.locked)

    def test_a_hidden_list_still_shows_only_the_count(self):
        # The hidden row replaces the whole group; the Scan button is inside
        # that group and so is not on the page.
        hidden = self.locked[self.locked.index("if (existing?.resolversHidden == true) {"):]
        hidden = hidden[:hidden.index("} else {")]
        self.assertIn("basicBody.addView(hiddenResolversRow)", hidden)
        self.assertNotIn("resolverHost", hidden)

    def test_the_slipnet_block_hides_the_group_only_for_a_hidden_list(self):
        # buildSlipNetSection adds resolverHost unless the locked page's list is hidden.
        block = body_of(UI, "private fun buildSlipNetSection(")
        gate = block[block.index("if (lockedView && hiddenResolverCount >= 0) {"):]
        gate = gate[:gate.index("if (manyResolvers)")]
        self.assertIn("rows.add(resolverHost)", gate)

    def test_save_keeps_identity_and_lock_and_writes_the_scanned_list(self):
        save = body_of(UI, "private fun saveLockedProfileEdits(")
        self.assertIn("resolvers = if (keepHidden) existing.resolvers else boxResolvers", save)
        self.assertIn("resolverSource = masterDnsResolverSource", save)
        self.assertIn("existing.copy(", save)
        for forbidden in ("remark =", "domain =", "engine =", "isLocked =", "lockPasswordHash =", "putKey("):
            self.assertNotIn(forbidden, save, forbidden)

    def test_the_locked_page_saves_through_that_path(self):
        self.assertIn("if (lockedView) saveLockedProfileEdits(existing) else saveMasterDnsConfig(existing)", UI)


class NeverTheMtuProbe(unittest.TestCase):
    def test_the_slipnet_branch_never_calls_the_engine_scanner(self):
        # The SlipNet run of the service never touches the engine. Code only:
        # KDoc names EngineScanner to say why it is NOT used.
        slip = SERVICE_START[SERVICE_START.index("if (isSlipNet) {"):SERVICE_START.index("if (!EngineScanner.tryAcquire())")]
        # EngineScanner.StopReason is the one shared "why it ended" type, so
        # its NAME may appear; no call into the engine may.
        self.assertNotIn("EngineScanner.StopReason.", slip.replace("EngineScanner.StopReason.CANCELLED", ""))
        for call in ("EngineScanner.scan(", "EngineScanner.tryAcquire(", "EngineScanner.release(",
                     "--scan-only", "writeScanTree", "MasterDnsEngine.", "MTU"):
            self.assertNotIn(call, code_only(slip), call)
        self.assertIn("SlipNetResolverScan.scan(", slip)

    def test_the_slipnet_branch_never_takes_the_engine_lock(self):
        # The lock is taken for the engine's probe only: SlipNet opens no
        # engine process, so a background refresh must never block its scan.
        self.assertLess(SERVICE_START.index("SlipNetResolverScan.scan("), SERVICE_START.index("EngineScanner.tryAcquire()"))
        self.assertIn("if (!EngineScanner.tryAcquire())", SERVICE_START)
        # The editor itself never takes the lock: it only starts the service.
        self.assertNotIn("EngineScanner.tryAcquire()", code_only(UI))

    def test_the_engine_scanner_is_untouched(self):
        # The Storm/Cotten probe itself still runs the engine's own scan.
        self.assertIn('"--scan-only"', SCANNER)
        self.assertIn("MasterDnsEngine.writeScanTree(", SCANNER)


class UnitTestsExist(unittest.TestCase):
    def test_the_pure_logic_is_covered_by_a_kotlin_unit_test(self):
        for case in ("six_of_six_is_the_only_compatible_score", "ns_is_the_parent_zones_ns_then_an_a_for_it",
                     "txt_is_asked_under_the_parent_zone", "the_random_subdomain_is_asked_under_the_tunnel_domain",
                     "tunnel_realism_is_a_long_base32_txt_query_in_57_char_labels",
                     "edns_is_probed_at_512_900_and_1232", "nxdomain_is_correct_only_without_hijacking",
                     "only_the_six_of_six_resolvers_are_reported_healthy",
                     "the_healthy_list_keeps_the_input_order_whatever_order_the_threads_finish_in",
                     "a_dead_resolver_is_never_asked_the_six_checks", "a_cancelled_scan_stops_and_says_so"):
            self.assertIn(f"fun {case}(", KTEST, case)


class Version(unittest.TestCase):
    def test_version(self):
        self.assertIn("versionCode = 583", GRADLE)
        self.assertIn('versionName = "3.4.75"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
