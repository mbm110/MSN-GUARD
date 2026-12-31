"""3.5.60 — the Proton page's account actions reach the engine and the store.

Refresh, server choice, forget, sign-out and node choice are wired end to end:
the page's one door carries the action, account id, node id and server page
offset to the engine; the engine validates them, runs the workflow on the
worker for anything that needs the network, and answers the read-only server
pages and account mutations from local storage without a socket. The selected
account and its chosen server survive closing and reopening the page. The old
"empty door" note is gone from both files.

Every pin names a real call site; the mutation cases delete the call and
require the matching assertion to go red.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
GRADLE = ROOT / "app/build.gradle.kts"

MAIN = APP / "MainActivity.kt"
PAGE = APP / "ProtonPage.kt"
STRINGS = APP / "Strings.kt"
RU = APP / "RussianStrings.kt"
ENGINE = APP / "proton/ProtonEngine.kt"
STORE = APP / "proton/ProtonStore.kt"
WORKFLOW = APP / "proton/ProtonWorkflow.kt"
API = APP / "proton/ProtonApi.kt"
JVM = ROOT / "app/src/test/java/com/msnguard/vpn"

FORBIDDEN = ("us" + "que", "George" + "Xie")

ALL_ACTIONS = {
    "get", "guest", "login", "cancel", "totp", "verify", "select_node",
    "refresh", "logout", "forget", "servers", "choose_server",
}

SITE_COUNTS = {
    "get": 3, "cancel": 3, "verify": 1, "totp": 1, "select_node": 1,
    "refresh": 2, "choose_server": 2, "forget": 1, "logout": 1,
    "guest": 1, "login": 1, "servers": 1,
}


def site(action, call, before=""):
    """One real call site: its action, the call text, and the unique context it sits in."""
    return (action, call, before + call)


# Each of the 18 call sites in MainActivity.kt, pinned by its own context so
# removing one site cannot be hidden by another site with the same text.
SITES = (
    site("get", 'protonCommand("get", jobId = state.job.id)'),
    site("servers", 'protonCommand("servers", profileId = profileId, offset = offset)'),
    site("cancel", 'protonCommand("cancel", jobId = next.job.id)'),
    site("get", 'protonCommand("get")',
         '// The reference asks for the current state as the panel opens.\n        '),
    site("cancel", 'protonCommand("cancel", jobId = protonPageState.job.id)',
         'if (protonPageState.running) '),
    site("get", 'protonCommand("get")', 'if (!protonPageState.blocked) '),
    site("cancel", 'protonCommand("cancel", jobId = protonPageState.job.id)',
         'protonPageState.copy(verificationFailure = null)\n                        '),
    site("verify", 'protonCommand(\n                            "verify",'),
    site("totp", 'protonCommand("totp", jobId = protonPageState.job.id, input = code)'),
    site("select_node", 'protonCommand("select_node", jobId = protonPageState.job.id, nodeId = node.id)'),
    site("refresh", 'protonCommand("refresh", profileId = account.id)',
         'if (ProtonPage.serverActionsEnabled(protonPageState, account)) {\n                '),
    site("choose_server", 'protonCommand("choose_server", profileId = account.id, nodeId = null)'),
    site("choose_server", 'protonCommand("choose_server", profileId = account.id, nodeId = server.id)'),
    site("refresh", 'protonCommand("refresh", profileId = account.id)', '"refresh" -> '),
    site("forget", 'protonCommand("forget", profileId = account.id)'),
    site("logout", 'protonCommand("logout", profileId = account.id)'),
    site("guest", 'protonCommand("guest")'),
    site("login", 'protonCommand("login", profileId = profileId, input = payload)'),
)


def src(path):
    return path.read_text(encoding="utf-8")


def fn(text, signature):
    at = text.find(signature)
    assert at >= 0, f"missing signature: {signature!r}"
    stop = text.find("\n    }\n", at)
    assert stop >= 0, f"no end brace for {signature!r}"
    return text[at:stop + len("\n    }\n")]


def body(code):
    lines = []
    for line in code.splitlines():
        cut = line.split("//")[0]
        lines.append(cut)
    return "\n".join(lines)


def region(text, start, end):
    at = text.index(start)
    stop = text.index(end, at + len(start))
    return text[at:stop]


def sites(text):
    found = re.findall(r'protonCommand\(\s*"(\w+)"', text)
    counts = {}
    for action in found:
        counts[action] = counts.get(action, 0) + 1
    return counts


class AccountActionsReachTheEngine(unittest.TestCase):

    def test_version_is_not_bumped_in_this_piece(self):
        g = src(GRADLE)
        self.assertIn('versionName = "3.5.61"', g)
        self.assertIn("versionCode = 663", g)

    def test_the_old_empty_door_note_is_gone_from_both_files(self):
        main = src(MAIN)
        page = src(PAGE)
        for old in (
            "deliberately empty door",
            "The Proton chain is NOT in this build",
            "keeps empty on purpose",
            "the Proton chain is the next piece",
        ):
            with self.subTest(old=old):
                self.assertNotIn(old, main)
                self.assertNotIn(old, page)
        self.assertIn(
            "Account actions (refresh, server choice, forget, sign-out, node choice)", main,
        )
        self.assertIn(
            "Account actions (refresh, server choice, forget, sign-out, node choice)", page,
        )

    def test_every_page_action_is_wired_to_the_engine(self):
        m = src(MAIN)
        wired = re.search(r"protonWiredActions = setOf\(([^)]*)\)", m)
        self.assertIsNotNone(wired, "the wired action list is missing")
        actions = set(re.findall(r'"(\w+)"', wired.group(1)))
        # "certificate" is wired for the engine only; no page control calls it.
        self.assertEqual(ALL_ACTIONS | {"certificate"}, actions)
        code = body(fn(m, "    private fun protonCommand("))
        self.assertIn("offset: Int = 0,", code)
        self.assertIn(
            "engine.command(action, profileId, jobId, challengeId, nodeId, input, offset)", code,
        )
        self.assertIn(
            "protonMain.post { protonApply(reply, refused, action, profileId, offset) }", code,
        )
        apply_sig = body(fn(m, "    private fun protonApply("))
        self.assertIn("action: String?,", apply_sig)
        self.assertIn("profileId: String?,", apply_sig)
        self.assertIn("offset: Int,", apply_sig)

    def test_the_page_site_count_is_pinned_and_each_call_matters(self):
        m = src(MAIN)
        self.assertEqual(SITE_COUNTS, sites(m))
        self.assertEqual(18, len(SITES))
        for action, call, context in SITES:
            with self.subTest(site=context):
                # The context must match exactly one place in the real source.
                self.assertEqual(1, m.count(context))
                self.assertEqual(1, context.count(call))
                # Removing this one site lowers its own action count by exactly one.
                mutated = m.replace(context, context.replace(call, "", 1))
                counts = sites(mutated)
                self.assertEqual(SITE_COUNTS[action] - 1, counts.get(action, 0))
                self.assertNotEqual(SITE_COUNTS, counts)

    def test_the_servers_page_helper_is_the_only_servers_call(self):
        m = src(MAIN)
        helper = body(fn(m, "    private fun protonServersPage("))
        self.assertIn('protonCommand("servers", profileId = profileId, offset = offset)', helper)
        self.assertEqual(1, sites(m)["servers"])
        load = body(fn(m, "    private fun protonLoadServers("))
        self.assertIn("protonSettingPage == null", load)
        self.assertIn("ProtonPage.shouldLoadServers(", load)
        self.assertIn("protonServerPending.add(id)", load)
        self.assertIn("protonServerPages[id] = ArrayList()", load)
        self.assertIn("protonServersPage(id, 0)", load)
        for call in ("protonServerPending.add(id)", "protonServersPage(id, 0)"):
            with self.subTest(call=call):
                self.assertIn(call, load)
                self.assertNotIn(call, load.replace(call, ""))

    def test_the_page_merges_server_pages_and_continues_to_the_next(self):
        apply = body(fn(src(MAIN), "    private fun protonApply("))
        for pin in (
            "action == \"servers\"",
            "ProtonPage.acceptServerPage(",
            "page.all { item -> pending.none { it.id == item.id } }",
            "protonServerPending.contains(profileId)",
            "protonServerPages.getOrPut(profileId) { ArrayList() }",
            "snapshot.serverOffset",
            "snapshot.serverTotal",
            "snapshot.serverRevision",
            "protonServersPage(continueAccount, continueOffset)",
            "protonServerLoaded.add(profileId)",
            "protonServerInvalid.add(profileId)",
            "servers = servers + (profileId to pending.toList())",
            "servers = servers - profileId",
            "protonLoadServers()",
        ):
            with self.subTest(pin=pin):
                self.assertIn(pin, apply)
        for call in (
            "ProtonPage.acceptServerPage(",
            "protonServersPage(continueAccount, continueOffset)",
            "protonLoadServers()",
        ):
            with self.subTest(call=call):
                self.assertIn(call, apply)
                self.assertNotIn(call, apply.replace(call, ""))

    def test_the_page_keeps_the_account_selection_and_its_server_choice(self):
        m = src(MAIN)
        apply = body(fn(m, "    private fun protonApply("))
        self.assertIn("ProtonPage.keepSelection(", apply)
        self.assertIn("val carried = current.selectedId ?: ProtonAndroid.selectedId", apply)
        self.assertIn("if (selected != current.selectedId) ProtonAndroid.selectedId = selected", apply)
        self.assertIn('action == "choose_server" && error == null', apply)
        self.assertIn("profileId ?: current.serverChanged", apply)
        self.assertIn("protonCompletedJobs.add(", apply)
        self.assertNotIn("val selected = if (job.state == \"completed\"", apply)
        row = body(fn(m, "    private fun protonAccountRow("))
        self.assertIn("ProtonAndroid.selectedId = account.id", row)
        self.assertIn("protonLoadServers()", row)
        self.assertNotIn("protonLoadServers()", row.replace("protonLoadServers()", ""))
        for pin in ("ProtonPage.keepSelection(", "ProtonAndroid.selectedId = selected"):
            self.assertIn(pin, apply)

    def test_closing_the_page_forgets_the_loaded_server_pages(self):
        close = body(fn(src(MAIN), "    private fun closeProtonSettingScreen()"))
        for pin in (
            "protonMain.removeCallbacks(protonPoll)",
            'protonCommand("cancel", jobId = protonPageState.job.id)',
            "protonServerLoaded.clear()",
            "protonServerPending.clear()",
            "protonServerPages.clear()",
            "protonServerMeta.clear()",
            "protonServerInvalid.clear()",
            "servers = emptyMap()",
            "serverChanged = null",
            "query = \"\"",
        ):
            with self.subTest(pin=pin):
                self.assertIn(pin, close)
        for call in ("protonServerLoaded.clear()", "protonServerPages.clear()"):
            with self.subTest(call=call):
                self.assertIn(call, close)
                self.assertNotIn(call, close.replace(call, ""))

    def test_the_engine_dispatches_every_account_action(self):
        engine = body(src(ENGINE))
        for branch in (
            '"servers" -> {',
            '"choose_server" -> {',
            '"forget" -> {',
            '"guest", "login", "refresh", "logout", "certificate" -> {',
            '"cancel" -> {',
            '"totp", "verify", "select_node" -> {',
            '"get" -> {',
            'else -> throw ProtonFailure("invalid_request")',
        ):
            with self.subTest(branch=branch):
                self.assertIn(branch, engine)

    def test_the_engine_validates_before_any_work(self):
        engine = body(src(ENGINE))
        self.assertIn("const val MAX_INPUT_BYTES = 40 * 1024", engine)
        validate = body(fn(src(ENGINE), "    private fun validate("))
        for pin in (
            '"guest", "login", "get", "cancel", "totp", "verify", "select_node",',
            '"refresh", "logout", "forget", "servers", "choose_server",',
            "validUuid(profileId)",
            "validUuid(jobId)",
            "validUuid(challengeId)",
            "validServerId(nodeId)",
            "offset > MAX_CATALOG_NODES",
            "offset != 0 && action != \"servers\"",
            '"invalid_request"',
            "MAX_INPUT_BYTES",
            '"invalid_sensitive_input"',
        ):
            with self.subTest(pin=pin):
                self.assertIn(pin, validate)
        self.assertIn('validate(action, profileId, jobId, challengeId, nodeId, input, offset)', engine)

    def test_servers_choose_and_forget_never_open_a_socket(self):
        engine = body(src(ENGINE))
        for start, end in (
            ('"servers" -> {', '"choose_server" -> {'),
            ('"choose_server" -> {', '"forget" -> {'),
            ('"forget" -> {', '"guest", "login", "refresh", "logout", "certificate" -> {'),
        ):
            with self.subTest(start=start):
                block = region(engine, start, end)
                self.assertNotIn("Thread(", block)
                self.assertNotIn("ProtonClient(", block)
                self.assertNotIn("proton-setup", block)
        servers = region(engine, '"servers" -> {', '"choose_server" -> {')
        for pin in (
            "val id = profileId ?: throw ProtonFailure(\"missing_profile\")",
            "val record = store.load(id)",
            "catalog = catalog.filter { it.id == nodeId }",
            "if (offset > total) throw ProtonFailure(\"invalid_request\")",
            "catalog.drop(offset).take(CATALOG_PAGE_SIZE)",
            "serverOffset = offset",
            "serverTotal = total",
            "serverRevision = record.catalogRevision",
        ):
            with self.subTest(pin=pin):
                self.assertIn(pin, servers)
        choose = region(engine, '"choose_server" -> {', '"forget" -> {')
        for pin in (
            "if (running) throw ProtonFailure(\"job_busy\")",
            "record.serverCatalog.none { it.id == nodeId }",
            "throw ProtonFailure(\"invalid_node\")",
            "store.save(record.copy(version = 5, serverId = nodeId))",
            "done.finish(id, null, false)",
        ):
            with self.subTest(pin=pin):
                self.assertIn(pin, choose)
        forget = region(engine, '"forget" -> {', '"guest", "login", "refresh", "logout", "certificate" -> {')
        for pin in (
            "if (running) throw ProtonFailure(\"job_busy\")",
            "ProtonWorkflow.forget(store, id)",
            "done.finishRemoved()",
        ):
            with self.subTest(pin=pin):
                self.assertIn(pin, forget)
        for call in (
            "ProtonWorkflow.forget(store, id)",
            "store.save(record.copy(version = 5, serverId = nodeId))",
            "catalog.drop(offset).take(CATALOG_PAGE_SIZE)",
        ):
            with self.subTest(call=call):
                self.assertIn(call, engine)
                self.assertNotIn(call, engine.replace(call, ""))

    def test_the_network_actions_run_on_a_worker_and_clean_up_after_failure(self):
        engine = body(src(ENGINE))
        network = region(engine, '"guest", "login", "refresh", "logout", "certificate" -> {', '"cancel" -> {')
        for pin in (
            "if (running) throw ProtonFailure(\"job_busy\")",
            "val request = ProtonRequest(",
            "action = action,",
            'Thread({ run(request, fresh, signal) }, "proton-setup").start()',
        ):
            with self.subTest(pin=pin):
                self.assertIn(pin, network)
        run = body(fn(src(ENGINE), "    private fun run("))
        for pin in (
            "ProtonWorkflow.refresh(",
            "ProtonWorkflow.logout(",
            "ProtonWorkflow.provision(",
            'request.action == "refresh"',
            "client.revokeRetired(cleanup)",
            "client.revokeAll(cleanup)",
            'ProtonFailure("cleanup_failed_remote_state_unknown")',
            "worker_failed_remote_state_unknown",
            "target.finishRemoved()",
            "target.finish(result, error, signal.isCancelled)",
            "running = false",
        ):
            with self.subTest(pin=pin):
                self.assertIn(pin, run)
        for call in (
            "client.revokeRetired(cleanup)",
            "client.revokeAll(cleanup)",
            "target.finish(result, error, signal.isCancelled)",
        ):
            with self.subTest(call=call):
                self.assertIn(call, run)
                self.assertNotIn(call, run.replace(call, ""))

    def test_the_snapshot_carries_the_server_page_and_the_unfinished_job(self):
        engine = body(src(ENGINE))
        for pin in (
            "val servers: List<ProtonNodeMeta> = emptyList(),",
            "val serverOffset: Int = 0,",
            "val serverTotal: Int = 0,",
            "val serverRevision: String? = null,",
            "private fun replyWithJob(): Snapshot {",
            "Snapshot(null, emptyList(), emptySet(), error)",
        ):
            with self.subTest(pin=pin):
                self.assertIn(pin, engine)
        self.assertIn("fun finishRemoved()", src(ENGINE))
        removed = body(fn(src(ENGINE), "    fun finishRemoved()"))
        self.assertIn('state = "completed"', removed)
        self.assertIn('phase = "complete"', removed)

    def test_the_workflow_has_forget_logout_and_refresh(self):
        w = src(WORKFLOW)
        for signature in (
            "    fun forget(store: ProtonStore, id: String)",
            "    fun logout(",
            "    fun refresh(",
        ):
            with self.subTest(signature=signature):
                code = body(fn(w, signature))
                self.assertTrue(len(code) > 40)
        forget = body(fn(w, "    private fun removalRecords("))
        self.assertIn('failure.reason == "session_not_found"', forget)
        self.assertIn("it.session.userId == target.session.userId", forget)
        self.assertIn("sortedWith(compareBy<ProtonRecord>({ it.id == id }, { it.id }))", forget)
        forget_pub = body(fn(w, "    fun forget(store: ProtonStore, id: String)"))
        self.assertIn("val records = removalRecords(store, id)", forget_pub)
        self.assertIn("if (records.isEmpty()) listOf(id) else records.map { it.id }", forget_pub)
        self.assertIn("removeLocal(store, item)", forget_pub)
        logout = body(fn(w, "    fun logout("))
        for pin in (
            "val records = removalRecords(store, id)",
            "for (record in records) store.save(record.copy(rotationPending = true))",
            'interaction.phase("session_revoke")',
            "for (record in records.reversed())",
            "retiredHandle(record.session, record.apiIdentity)",
            "if (!revoked.add(handle.session.uid)) continue",
            "client.identity = handle.apiIdentity",
            "client.session = handle.session",
            "if (!client.revokeAll(cancel))",
            'throw ProtonFailure("revocation_failed_remote_state_unknown")',
            "removeLocal(store, record.id)",
        ):
            with self.subTest(pin=pin):
                self.assertIn(pin, logout)
        refresh = body(fn(w, "    fun refresh("))
        for pin in (
            'if (record.rotationPending) throw ProtonFailure("reauthentication_required")',
            "client.session = record.session",
            "client.identity = record.apiIdentity",
            "access.cleanup(cancel)",
            "access.permissions(interaction, cancel)",
            "access.directory(interaction, cancel)",
            "version = 5",
            "serverId = access.record.selectedServer()",
            "access.save(cancel)",
            "client.session = ProtonSession()",
            "return access.record.id",
        ):
            with self.subTest(pin=pin):
                self.assertIn(pin, refresh)

    def test_the_access_recovery_journal_matches_the_rules(self):
        w = src(WORKFLOW)
        access = w[w.index("    private class ProtonAccess("):]
        for pin in (
            "private var recovered = false",
            "private fun check(cancel: ProtonCancel)",
            "cancel.throwIfCancelled()",
            "fun cleanup(cancel: ProtonCancel)",
            "val cleanupClient = client.forHandle(handle.apiIdentity, handle.session)",
            "record = record.copy(retiredSessions = record.retiredSessions.drop(1))",
            'throw ProtonFailure("cleanup_failed_remote_state_unknown")',
            "private fun recover(",
            'if (recovered || record.rotationPending || client.uncertain) throw ProtonFailure("reauthentication_required")',
            "recovered = true",
            "record = record.copy(rotationPending = true)",
            "if (client.session.uid != record.session.uid ||",
            "client.session.accessToken != record.session.accessToken",
            "val kept = record.retiredSessions.filter { it.session.uid != handle.session.uid }",
            "record = record.copy(retiredSessions = kept + handle)",
            "client.retired.clear()",
            "client.session.validate()",
            'throw ProtonFailure("protected_user_mismatch")',
            "certificateChain = \"\"",
            "expiresAt = 0",
            "refreshAt = 0",
            "record.copy(session = client.session",
            "rotationPending = false",
            "cleanup(cancel)",
            "fun permissions(",
            'if (oldTier != record.maxTier) {',
            "record = record.copy(maxTier = result)",
            "permissionsAt =",
            "private fun get(",
            "error.httpStatus == 401 && !client.uncertain && !recovered",
            "fun directory(",
        ):
            with self.subTest(pin=pin):
                self.assertIn(pin, access)
        for call in (
            "cleanupClient.revokeAll(cancel)",
            "record = record.copy(rotationPending = true)",
            "val kept = record.retiredSessions.filter { it.session.uid != handle.session.uid }",
            "client.retired.clear()",
        ):
            with self.subTest(call=call):
                self.assertIn(call, access)
                self.assertNotIn(call, access.replace(call, ""))

    def test_the_page_model_answers_the_server_pages_and_the_selection(self):
        page = src(PAGE)
        self.assertIn("import com.msnguard.vpn.proton.CATALOG_PAGE_SIZE", page)
        self.assertIn("import com.msnguard.vpn.proton.MAX_CATALOG_NODES", page)
        accept = body(fn(page, "    fun acceptServerPage("))
        for pin in (
            "if (revision.isNullOrEmpty()) return false",
            "if (offset != expectedOffset || offset < 0 || offset > total) return false",
            "if (total !in 0..MAX_CATALOG_NODES) return false",
            "if (servers.size > CATALOG_PAGE_SIZE) return false",
            "if (servers.isEmpty() && offset < total) return false",
            "if (offset + servers.size > total) return false",
            "if (servers.map { it.id }.toSet().size != servers.size) return false",
            "if (offset == 0) return true",
            "return known != null && known.first == total && known.second == revision",
        ):
            with self.subTest(pin=pin):
                self.assertIn(pin, accept)
        keep = body(fn(page, "    fun keepSelection("))
        self.assertIn("val id = offered ?: return null", keep)
        self.assertIn("return if (accounts.any { it.related.contains(id) }) id else null", keep)
        load = body(page[page.index("    fun shouldLoadServers("):])
        self.assertIn("account != null && !blocked && account.serverCount > 0 && !loaded && !pending", load)
        store = src(STORE)
        self.assertIn("const val CATALOG_PAGE_SIZE = 128", store)

    def test_the_jvm_account_tests_are_present_and_pinned(self):
        accounts = src(JVM / "ProtonAccountsTest.kt")
        for name in (
            "refreshRotatesTheSessionAndSavesTheDirectory",
            "refreshDemandsSignInAfterAnEarlierRotation",
            "chooseServerSavesTheNodeAndRefusesAnUnknownOne",
            "forgetRemovesEveryRecordOfTheAccount",
            "logoutRevokesEveryHandleBeforeRemoving",
            "logoutKeepsTheRecordWhenRevocationIsUnconfirmed",
            "serversPagesComeFromTheSavedCatalogWithoutNetwork",
            "serversFilterByNodeAndRefuseOffsetPastTheEnd",
            "selectNodeIsRefusedWhileNoNodeWaitIsActive",
            "badInputIsRefusedBeforeAnyRequest",
        ):
            with self.subTest(name=name):
                self.assertIn(f"fun {name}()", accounts)
        for pin in (
            "ProtonEngine(",
            "ProtonStore(",
            "ProtonTransport",
            "engine.command(",
            "ProtonWorkflow",
        ):
            self.assertIn(pin, accounts)
        page_test = src(JVM / "ProtonPageTest.kt")
        for name in (
            "serverPagesMustMatchTheListTheyBelongTo",
            "selectionSurvivesOnlyWhileTheAccountIsOffered",
            "serversLoadOnceForTheSelectedAccount",
        ):
            with self.subTest(name=name):
                self.assertIn(f"fun {name}()", page_test)

    def test_the_action_catalog_stays_without_the_reference_name(self):
        for path in (
            ENGINE, WORKFLOW, PAGE, MAIN, STORE, API, Path(__file__),
            JVM / "ProtonAccountsTest.kt", JVM / "ProtonPageTest.kt",
        ):
            text = path.read_text(encoding="utf-8")
            for token in FORBIDDEN:
                with self.subTest(path=path.name, token=token):
                    self.assertNotIn(token, text)


if __name__ == "__main__":
    unittest.main()
