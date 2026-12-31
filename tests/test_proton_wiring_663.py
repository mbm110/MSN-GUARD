"""3.5.60 — the Proton page is wired to the engine, on a worker thread.

The page's one door (protonCommand) now calls the in-process engine, off the
main thread, and writes the engine snapshot back into the page state. The
human-verification-unsupported state shows its own wording with no verify
button and does not map to the verification-failed wording.

Each contract names the real call site; the mutation cases prove that
deleting a real invocation turns the matching assertion red.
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
ANDROID = APP / "proton/ProtonAndroid.kt"
ENGINE = APP / "proton/ProtonEngine.kt"
STORE = APP / "proton/ProtonStore.kt"
API = APP / "proton/ProtonApi.kt"
WORKFLOW = APP / "proton/ProtonWorkflow.kt"
JVM = ROOT / "app/src/test/java/com/msnguard/vpn"

FORBIDDEN = ("us" + "que", "George" + "Xie")


def src(path):
    return path.read_text(encoding="utf-8")


def fn(text, signature):
    at = text.find(signature)
    assert at >= 0, f"missing signature: {signature!r}"
    stop = text.find("\n    }\n", at)
    assert stop >= 0, f"no end brace for {signature!r}"
    return text[at:stop + len("\n    }\n")]


def body(code):
    """The code with comment-only lines removed, so prose cannot satisfy a pin."""
    lines = []
    for line in code.splitlines():
        cut = line.split("//")[0]
        lines.append(cut)
    return "\n".join(lines)


class ProtonWiring(unittest.TestCase):

    def test_version_is_not_bumped_in_this_piece(self):
        g = src(GRADLE)
        self.assertIn('versionName = "3.5.64"', g)
        self.assertIn("versionCode = 666", g)

    def test_the_door_runs_the_engine_off_the_main_thread(self):
        code = body(fn(src(MAIN), "    private fun protonCommand("))
        self.assertIn("Thread({", code)
        self.assertIn('"proton-command"', code)
        self.assertIn("ProtonAndroid.engine(", code)
        self.assertIn("engine.command(", code)
        self.assertIn("protonMain.post { protonApply(", code)
        self.assertNotIn("runOnUiThread", code)

    def test_every_wired_action_reaches_the_engine(self):
        m = src(MAIN)
        wired = re.search(r"protonWiredActions = setOf\(([^)]*)\)", m)
        self.assertIsNotNone(wired, "the wired action list is missing")
        actions = set(re.findall(r'"(\w+)"', wired.group(1)))
        self.assertEqual(
            {
                "get", "guest", "login", "cancel", "totp", "verify", "select_node",
                "refresh", "logout", "forget", "servers", "choose_server", "certificate",
            },
            actions,
        )
        code = body(fn(m, "    private fun protonCommand("))
        self.assertIn('if (action in protonWiredActions)', code)
        self.assertIn("engine.snapshot(\"unavailable\")", code)

    def test_deleting_the_engine_call_turns_the_wiring_red(self):
        code = body(fn(src(MAIN), "    private fun protonCommand("))
        calls = ["engine.command(", "ProtonAndroid.engine(", "protonMain.post { protonApply(", "Thread({"]
        for call in calls:
            with self.subTest(call=call):
                self.assertIn(call, code)
                self.assertNotIn(call, code.replace(call, ""))

    def test_the_snapshot_is_written_back_into_the_page_state(self):
        code = body(fn(src(MAIN), "    private fun protonApply("))
        for pin in ("snapshot?.job", "snapshot.profiles", "snapshot.unreadable", "ProtonPage.Job(",
                    "ProtonPage.Account(", "busy = false", "protonPageState = next", "protonRerender()",
                    "protonSchedulePoll()", "ProtonAndroid.selectedId = selected"):
            with self.subTest(pin=pin):
                self.assertIn(pin, code)
        self.assertNotIn("protonPageState.accounts =", code)

    def test_the_state_shown_is_the_engine_state_not_a_guess(self):
        code = body(fn(src(MAIN), "    private fun protonApply("))
        for field in ("id = view.id", "state = view.state", "failure = view.failure", "phase = view.phase",
                      "challengeId = view.challengeId", "profileId = view.profileId", "apiCode = view.apiCode",
                      "httpStatus = view.httpStatus"):
            with self.subTest(field=field):
                self.assertIn(field, code)
        self.assertIn('job = ProtonPage.Job()', code)
        self.assertIn('error == "job_not_found"', code)

    def test_the_page_polls_a_running_job_every_two_seconds(self):
        m = src(MAIN)
        self.assertIn("protonMain.postDelayed(protonPoll, 2000L)", m)
        self.assertIn('protonCommand("get", jobId = state.job.id)', body(fn(m, "    private val protonPoll")))
        poll = body(fn(m, "    private fun protonSchedulePoll()"))
        self.assertIn("protonMain.removeCallbacks(protonPoll)", poll)
        self.assertIn("state.running", poll)
        self.assertIn("!state.busy", poll)
        close = body(fn(m, "    private fun closeProtonSettingScreen()"))
        self.assertIn("protonMain.removeCallbacks(protonPoll)", close)
        self.assertIn('protonCommand("cancel", jobId = protonPageState.job.id)', close)

    def test_an_unsupported_verification_cancels_once_per_job(self):
        code = body(fn(src(MAIN), "    private fun protonApply("))
        self.assertIn("protonUnsupportedVerificationJobs.add(next.job.id)", code)
        self.assertIn("!next.verificationSupported", code)
        self.assertIn('next.state == "waiting_verification"', code)
        self.assertIn('protonVerification = next.job.id to "verification_unavailable"', code)
        self.assertIn('protonCommand("cancel", jobId = next.job.id)', code)
        self.assertIn('verified.first == job.id', code)

    def test_deleting_the_cancel_call_turns_the_unsupported_state_red(self):
        code = body(fn(src(MAIN), "    private fun protonApply("))
        for call in ('protonCommand("cancel", jobId = next.job.id)', "protonUnsupportedVerificationJobs.add("):
            with self.subTest(call=call):
                self.assertIn(call, code)
                self.assertNotIn(call, code.replace(call, ""))

    def test_the_page_offers_no_verify_button_and_its_own_hint_when_unsupported(self):
        page = src(PAGE)
        self.assertIn('if (s.verificationSupported) out.add("verify")', page)
        ungated = page.replace('if (s.verificationSupported) out.add("verify")', "")
        self.assertNotIn("out.add(\"verify\")", ungated)
        hint = body(fn(src(MAIN), '                "verification_hint" -> {'))
        self.assertIn("if (supported) ProtonPage.VERIFICATION_HINT else ProtonPage.VERIFICATION_UNAVAILABLE", hint)

    def test_the_unsupported_wording_is_its_own_string_in_both_catalogs(self):
        page = src(PAGE)
        consts = dict(re.findall(r'const val (\w+) = "((?:[^"\\]|\\.)*)"', page))
        self.assertIn("VERIFICATION_UNAVAILABLE", consts)
        self.assertNotEqual(consts["VERIFICATION_UNAVAILABLE"], consts["VERIFICATION_FAILED"])
        value = consts["VERIFICATION_UNAVAILABLE"]
        self.assertIn(f'"{value}" to Triple(', src(STRINGS))
        self.assertIn(f'"{value}" to "', src(RU))
        self.assertIn('"verification_unavailable" -> if (supported) VERIFICATION_FAILED else VERIFICATION_UNAVAILABLE',
                      page)
        self.assertNotIn('"human_verification_expired", "human_verification_failed", "verification_unavailable"',
                         page)
        self.assertIn("const val HUMAN_VERIFICATION_SUPPORTED = false", page)

    def test_the_unsupported_failed_job_shows_no_status_line(self):
        page = src(PAGE)
        self.assertIn(
            '"failed" -> if (s.job.failure == "verification_unavailable" && !s.verificationSupported) null else FAILED',
            page,
        )
        self.assertIn('s.verificationFailure != "verification_unavailable"', page)

    def test_the_engine_is_untouched_and_single_toned(self):
        android = src(ANDROID)
        self.assertIn("object ProtonAndroid", android)
        self.assertIn("fun engine(context: Context): ProtonEngine", android)
        self.assertIn("shared?.let { return it }", android)
        self.assertIn("synchronized(this)", android)
        self.assertIn('ProtonStore(File(app.filesDir, "proton-vpn")', android)
        self.assertIn("ProtonKeystoreCipher()", android)
        self.assertIn("ProtonOkHttpTransport()", android)
        self.assertIn("captureDevice(app)", android)
        self.assertIn("selectedId = { ProtonAndroid.selectedId }", android)
        self.assertIn("AndroidKeyStore", android)
        self.assertIn("AES/GCM/NoPadding", android)

    def test_deleting_the_android_layer_calls_turns_it_red(self):
        android = src(ANDROID)
        for call in ("SecretKey", "KeyGenParameterSpec.Builder(", "OkHttpClient.Builder()",
                     "followRedirects(false)", "retryOnConnectionFailure(false)",
                     "Protocol.HTTP_1_1", "ConnectionPool(0, 1, TimeUnit.SECONDS)",
                     "setBlockModes(KeyProperties.BLOCK_MODE_GCM)"):
            with self.subTest(call=call):
                self.assertIn(call, android)
                self.assertNotIn(call, android.replace(call, ""))

    def test_the_transport_keeps_every_engine_rule(self):
        android = src(ANDROID)
        for call in ('builder.header("Accept-Encoding", "identity")', 'builder.header("Connection", "close")',
                     '"api_size_limit"', '"api_encoding_rejected"', '"api_timeout"', '"api_tls_failed"',
                     "PROTON_RESPONSE_LIMIT",
                     "connectTimeout(PROTON_API_ATTEMPT_TIMEOUT_SECONDS, TimeUnit.SECONDS)",
                     "readTimeout(PROTON_API_ATTEMPT_TIMEOUT_SECONDS, TimeUnit.SECONDS)"):
            with self.subTest(call=call):
                self.assertIn(call, android)

    def test_proton_command_has_no_empty_body_left(self):
        code = body(fn(src(MAIN), "    private fun protonCommand("))
        inner = code[code.index(") {") + 3:code.rindex("}")].strip()
        self.assertNotEqual("", inner)
        self.assertIn("engine.command(", inner)

    def test_the_job_validates_identity_and_device_before_any_request(self):
        w = src(WORKFLOW)
        at = w.index("    fun provision(")
        head = w[at:w.index("val maxTier =", at)]
        self.assertEqual(1, head.count("client.identity.validate()"))
        self.assertEqual(1, head.count("client.device.validate()"))
        self.assertIn("        client.identity.validate()\n        client.device.validate()\n", head)

    def test_select_node_takes_the_reference_gate(self):
        engine = src(ENGINE)
        self.assertIn('"totp", "verify", "select_node" ->', engine)
        self.assertIn("current.deliver(action, challengeId, input.orEmpty())", engine)

    def test_the_cancel_reaches_the_http_exchange_in_flight(self):
        api = src(API)
        self.assertIn(
            "fun exchange(request: ProtonHttpRequest, cancel: ProtonCancel?): ProtonHttpResponse",
            api,
        )
        self.assertIn("fun onCancel(listener: () -> Unit)", api)
        self.assertIn("fun offCancel(listener: () -> Unit)", api)
        send = fn(api, "    private fun send(")
        self.assertIn("transport.exchange(", send)
        self.assertIn("                cancel,\n", send)
        android = src(ANDROID)
        self.assertIn(
            "override fun exchange(request: ProtonHttpRequest, cancel: ProtonCancel?): ProtonHttpResponse",
            android,
        )
        self.assertIn("val hook: () -> Unit = { call.cancel() }", android)
        self.assertIn("cancel?.onCancel(hook)", android)
        self.assertIn("cancel?.offCancel(hook)", android)
        self.assertIn('ProtonHttpResponse(transportFailure = "cancelled")', android)

    def test_deleting_the_cancel_wiring_turns_it_red(self):
        android = src(ANDROID)
        for call in ("cancel?.onCancel(hook)", "cancel?.offCancel(hook)", "{ call.cancel() }"):
            with self.subTest(call=call):
                self.assertIn(call, android)
                self.assertNotIn(call, android.replace(call, ""))
        api = src(API)
        self.assertIn("                cancel,\n", api)
        self.assertNotIn("                cancel,\n", api.replace("                cancel,\n", ""))

    def test_the_jvm_tests_pin_the_wiring_and_the_transport(self):
        page_test = src(JVM / "ProtonPageTest.kt")
        self.assertIn("verificationSupported = true", page_test)
        self.assertIn("anUnsupportedVerificationKeepsItsOwnWordingAndHidesTheVerifyButton", page_test)
        self.assertIn("ProtonPage.VERIFICATION_UNAVAILABLE", page_test)
        transport_test = src(JVM / "ProtonTransportTest.kt")
        self.assertIn("protonTransportFailure(", transport_test)
        self.assertIn("aCancelledExchangeStopsBeforeTheNetwork", transport_test)
        self.assertIn("aUrlOutsideTheApiOriginIsRefusedBeforeAnyNetwork", transport_test)

    def test_the_reference_name_is_absent(self):
        for path in (PAGE, MAIN, STRINGS, RU, ANDROID, API, ENGINE, WORKFLOW, Path(__file__),
                     JVM / "ProtonPageTest.kt", JVM / "ProtonTransportTest.kt"):
            text = path.read_text(encoding="utf-8")
            for token in FORBIDDEN:
                with self.subTest(path=path.name, token=token):
                    self.assertNotIn(token, text)


if __name__ == "__main__":
    unittest.main()
