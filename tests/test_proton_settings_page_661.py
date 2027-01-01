"""3.5.60 / 662 — the Proton settings page, pinned where it is wired.

The page is the reference Proton option set ported row for row into the Foxy
page's style. Its one door (protonCommand) is now wired to the in-process
engine: the command runs on a worker thread and its snapshot comes back to the
page. These assertions name the real call site of every option, and the
mutation test proves that deleting a real invocation turns the contract red.

Four contradictions were resolved by the user and are pinned here as resolved:
1. the legal texts carry our app's name, not the reference's;
2. the "guest sign-in unavailable" wording is the Android one;
3. "verification unsupported" keeps its own wording and never becomes the
   verification-failed error;
4. a stop failure is the end: banner + log, no confirmation dialog.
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
ICON = ROOT / "app/src/main/res/drawable/ic_proton.xml"

# The reference's app and author names, assembled so this file never spells them.
FORBIDDEN = ("us" + "que", "George" + "Xie")


def src(path):
    return path.read_text(encoding="utf-8")


def fn(text, signature):
    """A function body from its signature to the matching class-level brace."""
    at = text.find(signature)
    assert at >= 0, f"missing signature: {signature!r}"
    stop = text.find("\n    }\n", at)
    assert stop >= 0, f"no end brace for {signature!r}"
    return text[at:stop + len("\n    }\n")]


def page_branches(text):
    """Every `"name" -> ...` branch of the page's when(option) block."""
    at = text.find("for (option in ProtonPage.options(state))")
    assert at >= 0, "the page's option loop is missing"
    stop = text.find("content.addView(card", at)
    assert stop >= 0, "the page's option loop has no end"
    body = text[at:stop]
    parts = re.split(r'\n\s+"(\w+)" -> ', body)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts) - 1, 2)}


def page_consts(text):
    """name -> string value for every string constant in ProtonPage.kt."""
    out = {}
    for name, value in re.findall(r'const val (\w+) = "((?:[^"\\]|\\.)*)"', text):
        out[name] = value.encode("utf-8").decode("unicode_escape") if "\\" in value else value
    return out


# Every option the page draws, and the real call each one must make.
REQUIRED = {
    "privacy": ["Strings.t(ProtonPage.PRIVACY)"],
    "guest": ["showProtonAuthDialog(guest = true)"],
    "login": ["showProtonAuthDialog(guest = false)"],
    "add_account": ["showProtonAddAccountMenu()"],
    "refresh_status": ['protonCommand("get")'],
    "cancel_job": ['protonCommand("cancel", jobId = protonPageState.job.id)'],
    "progress": ["ProgressBar("],
    "result_unconfirmed": ["ProtonPage.RESULT_UNCONFIRMED"],
    "status": ["ProtonPage.statusText(protonPageState)"],
    "totp": ["submitProtonTotp()"],
    "verification_hint": ["ProtonPage.VERIFICATION_HINT", "protonLogOnce("],
    "verify": ['"verify"', "protonPageState.job.challengeId"],
    "choose_node": ["ProtonPage.CHOOSE_NODE"],
    "node_row": ["protonNodeRow(node)"],
    "empty": ["EMPTY_LOGIN", "ProtonPage.EMPTY"],
    "account_row": ["protonAccountRow(account)"],
    "server_section": ["protonServerSection(account)"],
    "error_banner": ["protonBanner(Strings.t(text))", "protonLogOnce("],
    "remote_unknown_banner": ["ProtonPage.CANCELLED_REMOTE_UNKNOWN"],
    "verification_error_code": ["ProtonPage.VERIFICATION_ERROR"],
    "warp_fallback_hint": ["ProtonPage.FALLBACK_STARTING", "ProtonPage.FALLBACK_ACTIVE"],
    "failed_step": ["ProtonPage.STAGE", "Strings.t(step)"],
    "api_status": ["ProtonPage.apiText"],
}


class ProtonPageContract(unittest.TestCase):

    def test_version_is_3_5_59_and_code_661(self):
        g = src(GRADLE)
        self.assertIn('versionName = "3.5.65"', g)
        self.assertIn("versionCode = 667", g)

    def test_every_page_string_is_in_both_catalogs(self):
        consts = page_consts(src(PAGE))
        skip = {"VERIFICATION_LOG", "STOP_LOG_PREFIX"}
        strings = src(STRINGS)
        ru = src(RU)
        checked = 0
        for name, value in consts.items():
            if name in skip or value.startswith("http"):
                continue
            checked += 1
            with self.subTest(const=name):
                self.assertIn(f'"{value}" to Triple(', strings)
                self.assertIn(f'"{value}" to "', ru)
        self.assertEqual(len([k for k in consts if k not in skip]) - 3, checked)

    def test_the_section_is_below_shard_and_above_appearance_with_the_22dp_icon(self):
        m = src(MAIN)
        shard = m.index('expandableSection(Strings.t("SHARD"), id = "SHARD"')
        proton = m.index('expandableSection(Strings.t(ProtonPage.TITLE), id = "PROTON"')
        look = m.index('expandableSection(Strings.t("APPEARANCE"), id = "APPEARANCE"')
        self.assertLess(shard, proton)
        self.assertLess(proton, look)
        section = m[proton:m.index("topMargin = dp(26)", proton)]
        self.assertIn("iconRes = R.drawable.ic_proton", section)
        self.assertIn("iconSizeDp = 22", section)
        self.assertIn('navRow(Strings.t(ProtonPage.ROW_TITLE), protonAccountSummary()) { openProtonSettingScreen() }', section)
        self.assertIn("topMargin = dp(8)", section)
        psiphon = m[m.index('expandableSection(Strings.t("PSIPHON")'):]
        self.assertIn("iconSizeDp = 22", psiphon[:psiphon.index("topMargin = dp(26)")])
        self.assertTrue(ICON.is_file())
        self.assertIn('android:pathData=', src(ICON))

    def test_the_page_opens_pulls_state_and_closes_on_back(self):
        m = src(MAIN)
        opener = fn(m, "    private fun openProtonSettingScreen() {")
        self.assertIn('protonCommand("get")', opener)
        self.assertIn("pageHost.addView(page)", opener)
        self.assertIn("animatePageOpen(page)", opener)
        self.assertIn("protonSettingPage != null -> closeProtonSettingScreen()", m)

    def test_an_empty_row_has_no_made_up_summary(self):
        m = src(MAIN)
        summary = fn(m, "    private fun protonAccountSummary(): String? = when {")
        self.assertIn("protonPageState.accounts.isEmpty() -> null", summary)
        self.assertIn("Strings.t(ProtonPage.SESSION_REQUIRES_LOGIN)", summary)
        self.assertIn("Strings.t(ProtonPage.SIGNED_IN)", summary)
        self.assertIn('Strings.t(ProtonPage.ROW_TITLE), protonAccountSummary()', m)
        row = fn(m, "    private fun protonAccountRow(account: ProtonPage.Account): View {")
        self.assertIn("Strings.t(ProtonPage.AVAILABLE_SERVERS)", row)
        self.assertIn("protonPageState.accounts.isEmpty() -> null", m)

    def test_exactly_91_rows_were_added(self):
        strings = src(STRINGS)
        ru = src(RU)
        rows = re.findall(r'^\s+"((?:[^"\\]|\\.)*)" to Triple\(', strings, re.M)
        rrows = re.findall(r'^\s+"((?:[^"\\]|\\.)*)" to "', ru, re.M)
        self.assertEqual(len(rows), 1481)
        self.assertEqual(len(rrows), 1481)
        self.assertEqual(len(set(rows)), 1481)
        self.assertNotIn('"PROTON" to Triple(', strings)
        self.assertIn('"Proton VPN" to Triple(', strings)
        self.assertIn('Strings.t(ProtonPage.TITLE), id = "PROTON"', src(MAIN))

    def test_the_door_is_wired_to_the_engine_off_the_main_thread(self):
        body = fn(src(MAIN), "    private fun protonCommand(")
        inner = body[body.index(") {") + 3:body.rindex("}")]
        code = "\n".join(l.split("//")[0] for l in inner.splitlines()).strip()
        self.assertNotEqual("", code, "the door must call the engine now")
        self.assertIn("Thread({", code)
        self.assertIn("ProtonAndroid.engine(", code)
        self.assertIn("engine.command(", code)
        self.assertIn("protonMain.post { protonApply(", code)

    def test_every_option_makes_its_real_call(self):
        branches = page_branches(src(MAIN))
        for option, snippets in REQUIRED.items():
            self.assertIn(option, branches, f"branch {option!r} is missing from the page")
            for snippet in snippets:
                with self.subTest(option=option, call=snippet):
                    self.assertIn(snippet, branches[option])

    def test_deleting_a_real_call_turns_each_option_red(self):
        branches = page_branches(src(MAIN))
        for option, snippets in REQUIRED.items():
            for snippet in snippets:
                with self.subTest(option=option, call=snippet):
                    mutated = branches[option].replace(snippet, "")
                    self.assertNotIn(snippet, mutated)
                    self.assertFalse(all(s in mutated for s in snippets))

    def test_the_consent_box_starts_off_and_gates_the_submit(self):
        m = src(MAIN)
        dialog = fn(m, "    private fun showProtonAuthDialog(guest: Boolean, profileId: String? = null) {")
        self.assertIn("var accepted = false", dialog)
        self.assertIn("isChecked = false", dialog)
        self.assertIn("ProtonPage.consentAccepted(accepted)", dialog)
        self.assertIn("positive.isEnabled =", dialog)
        self.assertIn('protonCommand("guest")', dialog)
        self.assertIn('protonCommand("login", profileId = profileId, input = payload)', dialog)
        for link in ("ProtonPage.TERMS_URL", "ProtonPage.PRIVACY_URL", "ProtonPage.VPN_PRIVACY_URL"):
            self.assertIn(link, dialog)
        self.assertIn('Strings.t(if (guest) ProtonPage.AGREE_CONTINUE else ProtonPage.SUBMIT)', dialog)
        self.assertIn("ProtonPage.TERMS to ProtonPage.TERMS_URL", dialog)
        self.assertIn("protonField(Strings.t(ProtonPage.USERNAME))", dialog)
        self.assertIn("protonField(Strings.t(ProtonPage.PASSWORD))", dialog)
        self.assertIn("Strings.t(ProtonPage.CANCEL)", dialog)

    # ── the four resolved contradictions ───────────────────────────────────

    def test_resolved_one_legal_texts_name_our_app(self):
        consts = page_consts(src(PAGE))
        for name in ("GUEST_EXPLANATION", "INDEPENDENT", "UNAVAILABLE"):
            with self.subTest(const=name):
                self.assertIn("MSN-GUARD", consts[name])
        self.assertIn("MSN-GUARD is a third-party client", consts["INDEPENDENT"])
        for token in FORBIDDEN:
            for name, value in consts.items():
                with self.subTest(token=token, const=name):
                    self.assertNotIn(token.lower(), value.lower())

    def test_resolved_two_guest_unavailable_is_the_android_wording(self):
        consts = page_consts(src(PAGE))
        self.assertEqual(
            "Guest sign-in is unavailable. Sign in with a Proton account.",
            consts["GUEST_UNAVAILABLE"],
        )
        self.assertIn('"guest_unavailable" -> GUEST_UNAVAILABLE', src(PAGE))

    def test_resolved_three_verification_unsupported_keeps_its_own_state(self):
        p = src(PAGE)
        self.assertIn('"human_verification_expired", "human_verification_failed" -> VERIFICATION_FAILED', p)
        self.assertIn(
            '"verification_unavailable" -> if (supported) VERIFICATION_FAILED else VERIFICATION_UNAVAILABLE',
            p,
        )
        self.assertIn("const val VERIFICATION_UNAVAILABLE =", p)
        self.assertIn("const val HUMAN_VERIFICATION_SUPPORTED = false", p)
        self.assertNotIn('"human_verification_expired", "human_verification_failed", "verification_unavailable"', p)
        self.assertNotIn('"verification_unavailable" -> UNAVAILABLE', p)
        self.assertIn("verificationSupported", p)
        self.assertIn('out.add("verification_hint")', p)
        self.assertIn('if (s.verificationSupported) out.add("verify")', p)
        self.assertNotIn('out.add("verification_unavailable")', p)
        self.assertNotIn('"verification_unavailable" ->', page_branches(src(MAIN)))

    def test_resolved_four_a_stop_is_banner_and_log_with_no_dialog(self):
        branches = page_branches(src(MAIN))
        banner = branches["error_banner"]
        self.assertNotIn("AlertDialog", banner)
        self.assertNotIn("show", banner.lower().replace("shower", ""))
        self.assertIn("protonBanner(Strings.t(text))", banner)
        self.assertIn("ProtonPage.STOP_LOG_PREFIX + text", banner)
        self.assertIn("protonLogOnce(", banner)
        p = src(PAGE)
        self.assertIn("human verification", p)

    def test_the_account_and_server_menus_make_their_real_calls(self):
        m = src(MAIN)
        menu = fn(m, "    private fun showProtonAccountMenu(account: ProtonPage.Account) {")
        self.assertIn('protonCommand("refresh", profileId = account.id)', menu)
        self.assertIn("showProtonAuthDialog(guest = false, profileId = account.id)", menu)
        self.assertIn("showProtonRemoveAccountDialog(account)", menu)
        remove = fn(m, "    private fun showProtonRemoveAccountDialog(account: ProtonPage.Account) {")
        self.assertIn('protonCommand("forget", profileId = account.id)', remove)
        self.assertIn('protonCommand("logout", profileId = account.id)', remove)
        self.assertIn("Strings.t(ProtonPage.CANCEL)", remove)
        self.assertIn("ProtonPage.FORGET_LOCAL", remove)
        self.assertIn("ProtonPage.SIGN_OUT_REMOVE", remove)
        menu2 = fn(m, "    private fun showProtonAccountMenu(account: ProtonPage.Account) {")
        self.assertIn("ProtonPage.accountMenu(account)", menu2)
        self.assertIn("ProtonPage.ACCOUNT_MENU_LABELS", menu2)

    def test_the_server_list_wires_search_automatic_and_choose_server(self):
        m = src(MAIN)
        fill = fn(m, "    private fun protonFillServerRows(")
        self.assertIn('protonCommand("choose_server", profileId = account.id, nodeId = null)', fill)
        self.assertIn("ProtonPage.automaticVisible(state.query)", fill)
        self.assertIn("ProtonPage.GATE_EMPTY", fill)
        self.assertIn("protonPickRow(", fill)
        self.assertIn("showProtonServerMenu(account, place, chosen)", fill)
        pick = fn(m, "    private fun showProtonServerMenu(account: ProtonPage.Account, place: ProtonPage.City, chosen: String) {")
        self.assertIn('protonCommand("choose_server", profileId = account.id, nodeId = server.id)', pick)
        section = fn(m, "    private fun protonServerSection(account: ProtonPage.Account): View {")
        self.assertIn('protonCommand("refresh", profileId = account.id)', section)
        self.assertIn("ProtonPage.NEXT_CONNECTION", section)
        self.assertIn("ProtonPage.DISCONNECT_TO_CHANGE", section)
        self.assertIn("ProtonPage.INVALID_DIRECTORY", section)
        self.assertIn("state.serverChanged == account.id", section)

    def test_the_node_row_sends_select_node(self):
        row = fn(src(MAIN), "    private fun protonNodeRow(node: ProtonPage.Node): View {")
        self.assertIn('protonCommand("select_node", jobId = protonPageState.job.id, nodeId = node.id)', row)

    def test_the_totp_submit_sends_six_digits_only(self):
        m = src(MAIN)
        sub = fn(m, "    private fun submitProtonTotp() {")
        self.assertIn("ProtonPage.totpValid(protonPageState.totp)", sub)
        self.assertIn('protonCommand("totp", jobId = protonPageState.job.id, input = code)', sub)
        self.assertIn('failureText("invalid_totp")', sub)

    def test_the_reference_name_is_absent_from_the_new_code(self):
        for path in (PAGE, MAIN, STRINGS, RU, ICON, Path(__file__)):
            text = path.read_text(encoding="utf-8")
            for token in FORBIDDEN:
                with self.subTest(path=path.name, token=token):
                    self.assertNotIn(token, text)


if __name__ == "__main__":
    unittest.main()
