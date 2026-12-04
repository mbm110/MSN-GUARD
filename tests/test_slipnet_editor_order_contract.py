#!/usr/bin/env python3
"""Contract: the SlipNet editor parity (field order + the missing parameters).

The eight SlipNet modes must read exactly as SlipNet's own editor does
(EditProfileScreen.kt, normal-profile branch), with MSN-GUARD's extra row last.
These checks do not compare prose: they parse `rows.add(...)` out of
MainActivity.buildSlipNetSection, replay its real `if` guards per mode, and
compare the resulting list with the target order.

Run: python3 tests/test_slipnet_editor_order_contract.py
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


UI = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
START = UI.index("applyBasicRows = ")  # lambda may carry a label, e.g. rows@{
SETTINGS = read("app/src/main/java/com/msnguard/vpn/SlipNetSettings.kt")
STRINGS = read("app/src/main/java/com/msnguard/vpn/Strings.kt")
RU = read("app/src/main/java/com/msnguard/vpn/RussianStrings.kt")
LINK = read("app/src/main/java/com/msnguard/vpn/SlipNetLink.kt")

CANON = {
    "publicKeyRow": "publicKey", "transportRow": "dnsTransport",
    "dohServerRow": "dohServer", "dohUrlRow": "dohUrl", "resolverHost": "resolvers",
    "resolverModeRow": "resolverMode", "spreadRow": "rrSpread",
    "authoritativeRow": "authoritative", "autoTuneRow": "autoTune",
    "payloadRow": "payload", "stealthRow": "stealth",
    "vayCompatRow": "vaydnsCompat", "recordTypeRow": "recordType",
    "maxQnameRow": "maxQname", "rpsRow": "rps", "idleRow": "idle",
    "keepaliveRow": "keepalive", "udpTimeoutRow": "udpTimeout",
    "maxLabelsRow": "maxLabels", "clientIdRow": "clientId",
    "discoveryRow": "discovery", "discoveryListRow": "discoveryList",
    "countryRow": "discoveryCountry", "customCandidatesRow": "customCandidates",
    "tcp53Row": "tcp53", "querySizeRow": "querySize",
    "socksUsernameRow": "socksUser", "socksPasswordRow": "socksPass",
    "sshUsernameRow": "sshUser", "sshPasswordRow": "sshPass",
    "sshPortRow": "sshPort", "sshHostRow": "sshHost", "sshAuthRow": "sshAuth",
    "sshKeyRow": "sshKey", "sshPassphraseRow": "sshPassphrase",
    "soarSshWarningRow": "soarSshWarning", "mtuRow": "tunMtu",
}


def section() -> str:
    start = UI.index("private fun buildSlipNetSection(")
    return UI[start:UI.index("private fun withCottenNumber(", start)]


def order_part(region: str) -> str:
    """From the first rows.add to the end: only ifs and adds live there."""
    return region[region.index("rows.add(publicKeyRow)"):]


def _strip_comment(line: str) -> str:
    out, quote = [], False
    for i, ch in enumerate(line):
        if ch == '"' and (i == 0 or line[i - 1] != "\\"):
            quote = not quote
        if not quote and line.startswith("//", i):
            break
        out.append(ch)
    return "".join(out)


class _S:
    pass


class _Settings:
    MODE_ROUND_ROBIN = "roundrobin"
    MODE_FANOUT = "fanout"
    LIST_SOAR = "soar"
    LIST_APP = "app"
    LIST_CUSTOM = "custom"
    AUTH_KEY = "key"
    TRANSPORT_DOH = "doh"


def _py(expr: str) -> str:
    e = expr.replace("SlipNetSettings.", "Settings.").replace("Int.MAX_VALUE", "1000000")
    e = e.replace("&&", " and ").replace("||", " or ")
    e = re.sub(r"!(?!=)", " not ", e)
    return e.strip()


def kotlin_flags(region: str, *, soar, vay, noiz, ssh, transport, resolver_count,
                 authoritative, auto_tune, discovery=False, discovery_list="soar",
                 auth="password", resolver_mode="roundrobin") -> dict:
    """Evaluate the section's OWN boolean definitions, in their own order."""
    s = _S()
    s.soarDiscovery = discovery
    s.soarDiscoveryList = discovery_list
    s.sshAuthType = auth
    s.dnsTransport = transport
    s.resolverMode = resolver_mode
    s.dnsttAuthoritative = authoritative
    s.dnsAutoTune = auto_tune
    env = dict(soar=soar, vay=vay, noiz=noiz, ssh=ssh, s=s, Settings=_Settings,
               boxTokenCount=resolver_count, masterDnsResolverSource="custom",
               # 3.4.51: the section builder grew a locked view. This contract is
               # about the UNLOCKED editor's order, so the flag is off here and
               # the credential rows are always allowed.
               lockedView=False, allowCreds=True)
    # Every scenario here is a Custom box, so the built-in shortcut is off and
    # resolverCount is exactly the token count the caller passed.
    env["MasterDnsResolvers"] = type("R", (), {"isBuiltIn": staticmethod(lambda src: False)})
    # resolverCount is the one if-expression spanning two lines.
    m = re.search(r"val resolverCount =\s*if \((.+?)\)\s*(\S+) else (\S+)", region)
    cond = _py(m.group(1))
    env["resolverCount"] = int(env[m.group(2)]) if eval(cond, {}, env) else env[m.group(3)]
    for name in ("doh", "manyResolvers", "showSpread", "showAuthoritative",
                 "showAutoTune", "showPayload", "showVaySizing"):
        rhs = re.search(r"val %s = (.+)" % name, region).group(1)
        env[name] = bool(eval(_py(rhs), {}, env))
    return env


def visible_rows(section_src: str, env: dict) -> list:
    stack, out = [], []
    for raw in order_part(section_src).splitlines():
        line = _strip_comment(raw).strip()
        if not line:
            continue
        m = re.match(r"^\} else if \((.+)\) \{$", line)
        if m:
            f = stack.pop(); f["chain"].append(m.group(1)); f["active"] = m.group(1)
            stack.append(f); continue
        if re.match(r"^\} else \{$", line):
            f = stack.pop(); f["active"] = None; stack.append(f); continue
        m = re.match(r"^if \((.+)\) \{$", line)
        if m:
            stack.append({"chain": [m.group(1)], "active": m.group(1)}); continue
        m = re.match(r"^if \((.+)\) rows\.add\((\w+)\)$", line)
        if m:
            live = bool(eval(_py(m.group(1)), {}, env))
            for f in stack:
                if f["active"] is None:
                    live = live and not any(eval(_py(c), {}, env) for c in f["chain"])
                else:
                    live = live and bool(eval(_py(f["active"]), {}, env))
            if live:
                out.append(CANON[m.group(2)])
            continue
        m = re.match(r"^rows\.add\((\w+)\)$", line)
        if m:
            live = True
            for f in stack:
                if f["active"] is None:
                    live = live and not any(eval(_py(c), {}, env) for c in f["chain"])
                else:
                    live = live and bool(eval(_py(f["active"]), {}, env))
            if live:
                out.append(CANON[m.group(1)])
            continue
        if line == "}" and stack:
            stack.pop()
    return out


PREFIX = ["engine", "remark", "domain"]
SUFFIX = ["parallelMtu", "fastMode", "save"]

DNSTT = (PREFIX + ["publicKey", "dnsTransport", "resolvers", "resolverMode", "rrSpread",
                   "authoritative", "autoTune", "payload", "socksUser", "socksPass",
                   "tunMtu"] + SUFFIX)
SSH_BLOCK = ["sshUser", "sshPass", "sshPort", "sshHost", "sshAuth"]
KEY_BLOCK = ["sshKey", "sshPassphrase"]

TARGETS = {
    "dnstt": DNSTT,
    "dnstt_ssh": (PREFIX + ["publicKey", "dnsTransport", "resolvers", "resolverMode",
                            "rrSpread", "authoritative", "autoTune", "payload"] + SSH_BLOCK
                  + KEY_BLOCK + ["tunMtu"] + SUFFIX),
    "noiz": (PREFIX + ["publicKey", "dnsTransport", "resolvers", "resolverMode", "rrSpread",
                       "authoritative", "autoTune", "payload", "stealth", "socksUser",
                       "socksPass", "tunMtu"] + SUFFIX),
    "noiz_ssh": (PREFIX + ["publicKey", "dnsTransport", "resolvers", "resolverMode",
                           "rrSpread", "authoritative", "autoTune", "payload", "stealth"]
                 + SSH_BLOCK + KEY_BLOCK + ["tunMtu"] + SUFFIX),
    "vay": (PREFIX + ["publicKey", "dnsTransport", "resolvers", "resolverMode", "rrSpread",
                      "vaydnsCompat", "recordType", "autoTune", "payload", "maxQname", "rps",
                      "idle", "keepalive", "udpTimeout", "maxLabels", "clientId",
                      "socksUser", "socksPass", "tunMtu"] + SUFFIX),
    "vay_ssh": (PREFIX + ["publicKey", "dnsTransport", "resolvers", "resolverMode", "rrSpread",
                          "vaydnsCompat", "recordType", "autoTune", "payload", "maxQname",
                          "rps", "idle", "keepalive", "udpTimeout", "maxLabels", "clientId"]
                + SSH_BLOCK + KEY_BLOCK + ["tunMtu"] + SUFFIX),
    "soar": (PREFIX + ["publicKey", "resolvers", "discovery", "discoveryList",
                       "discoveryCountry", "tcp53", "querySize", "tunMtu"] + SUFFIX),
    "soar_ssh": (PREFIX + ["publicKey", "resolvers", "discovery", "discoveryList",
                           "discoveryCountry", "tcp53", "querySize", "soarSshWarning"]
                 + SSH_BLOCK + KEY_BLOCK + ["tunMtu"] + SUFFIX),
}

SCEN = {
    "dnstt": dict(soar=False, vay=False, noiz=False, ssh=False, transport="udp"),
    "dnstt_ssh": dict(soar=False, vay=False, noiz=False, ssh=True, transport="udp"),
    "noiz": dict(soar=False, vay=False, noiz=True, ssh=False, transport="udp"),
    "noiz_ssh": dict(soar=False, vay=False, noiz=True, ssh=True, transport="udp"),
    "vay": dict(soar=False, vay=True, noiz=False, ssh=False, transport="udp"),
    "vay_ssh": dict(soar=False, vay=True, noiz=False, ssh=True, transport="udp"),
    "soar": dict(soar=True, vay=False, noiz=False, ssh=False, transport="udp"),
    "soar_ssh": dict(soar=True, vay=False, noiz=False, ssh=True, transport="udp"),
}


def plan(mode, **kw):
    scen = SCEN[mode]
    env = kotlin_flags(
        section(),
        soar=scen["soar"], vay=scen["vay"], noiz=scen["noiz"], ssh=scen["ssh"],
        transport=kw.get("transport", scen["transport"]),
        resolver_count=kw.get("resolver_count", 3),
        authoritative=kw.get("authoritative", False),
        auto_tune=kw.get("auto_tune", False),
        discovery=kw.get("discovery", mode.startswith("soar")),
        discovery_list=kw.get("discovery_list", "soar"),
        auth=kw.get("auth", "key"),
        resolver_mode=kw.get("resolver_mode", "roundrobin"),
    )
    return PREFIX + visible_rows(section(), env) + SUFFIX


class OrderContract(unittest.TestCase):
    def test_eight_modes_match_the_target_order(self):
        for mode, target in TARGETS.items():
            with self.subTest(mode=mode):
                self.assertEqual(plan(mode), target)

    def test_remark_and_domain_lead_above_the_engine_block(self):
        body = UI[START:UI.index("rebuildCottenSection?.invoke()\n\n        // ---- Advance")]
        self.assertLess(body.index('reparent(basicBody, rowViews["remark"])'),
                        body.index("reparent(basicBody, cottenHost)"),
                        "SlipNet reads Remark/Domain above its own block")

    def test_storm_and_cotten_keep_their_order(self):
        body = UI[START:UI.index("rebuildCottenSection?.invoke()\n\n        // ---- Advance")]
        else_branch = body[body.index("} else {"):body.index('reparent(basicBody, rowViews["mtuParallel"])')]
        order = [m.group(1) for m in re.finditer(
            r'reparent\(basicBody, (cottenHost|rowViews\["(?:remark|domain)"\]|legacyHost)\)', else_branch)]
        self.assertEqual(order, ["cottenHost", 'rowViews["remark"]', 'rowViews["domain"]',
                                 "legacyHost"])


class VisibilityContract(unittest.TestCase):
    def test_d1_doh_hides_the_resolver_group(self):
        rows = plan("dnstt", transport="doh")
        self.assertIn("dohServer", rows)
        self.assertIn("dohUrl", rows)
        self.assertNotIn("resolvers", rows)
        # the picker+URL take the resolver group's slot, right under transport
        self.assertLess(rows.index("dnsTransport"), rows.index("dohServer"))
        self.assertLess(rows.index("dohUrl"), rows.index("socksUser"))

    def test_d2_resolver_count_gates_mode_and_spread(self):
        single = plan("dnstt", resolver_count=1)
        self.assertNotIn("resolverMode", single)
        self.assertNotIn("rrSpread", single)
        many_fanout = plan("dnstt", resolver_count=2, resolver_mode="fanout")
        self.assertIn("resolverMode", many_fanout)
        self.assertNotIn("rrSpread", many_fanout)
        many_rr = plan("dnstt", resolver_count=2, resolver_mode="roundrobin")
        self.assertIn("rrSpread", many_rr)

    def test_d3_payload_hides_under_auto_tune(self):
        rows = plan("dnstt", auto_tune=True)
        self.assertIn("autoTune", rows)
        self.assertNotIn("payload", rows)
        self.assertIn("payload", plan("dnstt"))

    def test_d4_auto_tune_hides_under_authoritative(self):
        rows = plan("dnstt", authoritative=True)
        self.assertIn("authoritative", rows)
        self.assertNotIn("autoTune", rows)

    def test_d5_vaydns_has_no_authoritative_row(self):
        for mode in ("vay", "vay_ssh"):
            with self.subTest(mode=mode):
                self.assertNotIn("authoritative", plan(mode))
        vay_block = section()[section().index("if (vay) {"):section().index("} else if (soar) {")]
        self.assertNotIn("authoritativeRow", vay_block)

    def test_d6_vaydns_sizing_hides_under_auto_tune(self):
        rows = plan("vay", auto_tune=True)
        self.assertNotIn("maxQname", rows)
        self.assertNotIn("rps", rows)
        self.assertNotIn("payload", rows)
        self.assertIn("idle", rows)

    def test_d7_soar_has_no_socks_payload_or_auto_tune(self):
        for mode in ("soar", "soar_ssh"):
            with self.subTest(mode=mode):
                rows = plan(mode)
                for gone in ("socksUser", "socksPass", "payload", "autoTune",
                             "authoritative", "dnsTransport", "resolverMode", "rrSpread"):
                    self.assertNotIn(gone, rows)

    def test_d8_soar_discovery_allows_an_empty_list(self):
        save = UI[UI.index("private fun saveMasterDnsConfig("):]
        self.assertIn("val slipDiscovery", save)
        check = save[save.index("if (customResolvers"):save.index("toastShort(Strings.t(\"Enter at least one resolver\"))")]
        self.assertIn("!slipDoh", check)
        self.assertIn("!slipDiscovery", check)

    def test_soar_discovery_list_precedes_country(self):
        rows = plan("soar")
        self.assertLess(rows.index("discoveryList"), rows.index("discoveryCountry"))
        custom = PREFIX + visible_rows(section(), kotlin_flags(
            section(), soar=True, vay=False, noiz=False, ssh=False, transport="udp",
            resolver_count=3, authoritative=False, auto_tune=False,
            discovery=True, discovery_list="custom", auth="key"))
        self.assertIn("customCandidates", custom)
        self.assertNotIn("discoveryCountry", custom)


class PresetContract(unittest.TestCase):
    REFERENCE = [
        ("Google", "https://dns.google/dns-query"),
        ("Cloudflare", "https://cloudflare-dns.com/dns-query"),
        ("Quad9", "https://dns.quad9.net/dns-query"),
        ("OpenDNS", "https://doh.opendns.com/dns-query"),
        ("CleanBrowsing", "https://doh.cleanbrowsing.org/doh/security-filter/"),
        ("Canadian Shield", "https://private.canadianshield.cira.ca/dns-query"),
        ("Mullvad", "https://base.dns.mullvad.net/dns-query"),
        ("Applied Privacy", "https://doh.applied-privacy.net/query"),
        ("Digitale Gesellschaft", "https://dns.digitale-gesellschaft.ch/dns-query"),
        ("DNS.SB", "https://doh.dns.sb/dns-query"),
        ("42l Association", "https://doh.42l.fr/dns-query"),
        ("Andrews & Arnold", "https://dns.aa.net.uk/dns-query"),
        ("IIJ Japan", "https://public.dns.iij.jp/dns-query"),
        ("DNS for Family", "https://dns-doh.dnsforfamily.com/dns-query"),
        ("Rethink DNS", "https://sky.rethinkdns.com/dns-query"),
        ("JoinDNS4EU", "https://unfiltered.joindns4.eu/dns-query"),
        ("AdGuard DNS", "https://dns.adguard.com/dns-query"),
        ("AdGuard Unfiltered", "https://unfiltered.adguard-dns.com/dns-query"),
        ("Cloudflare Security", "https://security.cloudflare-dns.com/dns-query"),
        ("Cloudflare Family", "https://family.cloudflare-dns.com/dns-query"),
        ("CleanBrowsing Family", "https://doh.cleanbrowsing.org/doh/family-filter/"),
        ("DNS4EU Protective", "https://protective.joindns4.eu/dns-query"),
        ("Cisco Umbrella", "https://doh.umbrella.com/dns-query"),
        ("Mozilla DNS", "https://mozilla.cloudflare-dns.com/dns-query"),
        ("Mullvad DoH", "https://doh.mullvad.net/dns-query"),
        ("AliDNS", "https://dns.alidns.com/dns-query"),
        ("Control D", "https://freedns.controld.com/p0"),
        ("UncensoredDNS", "https://unicast.uncensoreddns.org/dns-query"),
        ("ComSS", "https://dns.comss.one/dns-query"),
    ]

    def table(self):
        seg = SETTINGS[SETTINGS.index("val DOH_PRESETS"):]
        seg = seg[:seg.index("\n        )")]
        return re.findall(r'"([^"]+)"\s*to\s*"([^"]+)"', seg)

    def test_twenty_nine_presets_name_for_name(self):
        self.assertEqual(len(self.REFERENCE), 29)
        self.assertEqual(self.table(), self.REFERENCE)

    def test_picker_writes_doh_url_and_keeps_custom(self):
        body = section()[section().index("val dohServerRow"):section().index("val dohUrlRow")]
        self.assertIn("cur.copy(dohUrl = preset.second)", body)
        self.assertIn("SlipNetSettings.dohPresetIndex(cur.dohUrl) < 0 -> cur", body)
        self.assertIn("else -> cur.copy(dohUrl = \"\")", body)
        # the last dropdown row is the manual-URL escape hatch
        self.assertIn('+ Strings.t("Custom URL…")', section())

    def test_blank_url_means_google(self):
        self.assertIn('const val DEFAULT_DOH_URL = "https://dns.google/dns-query"', SETTINGS)
        self.assertEqual(self.table()[0], ("Google", "https://dns.google/dns-query"))
        idx = SETTINGS[SETTINGS.index("fun dohPresetIndex"):]
        self.assertIn("ifBlank { DEFAULT_DOH_URL }", idx)

    def test_picker_is_above_the_url_field(self):
        rows = plan("dnstt", transport="doh")
        self.assertLess(rows.index("dohServer"), rows.index("dohUrl"))


class KeyImportContract(unittest.TestCase):
    def test_button_sits_with_the_pem_field(self):
        body = section()[section().index("val sshKeyRow"):section().index("val sshPassphraseRow")]
        self.assertIn('Strings.t("Import Key File")', body)
        self.assertIn("masterDnsKeyImportTarget = keyEdit", body)
        self.assertIn("importMasterDnsPrivateKey()", body)

    def test_reader_fills_the_field_and_keeps_the_old_value_on_failure(self):
        reader = UI[UI.index("private fun readMasterDnsPrivateKey("):]
        reader = reader[:reader.index("private fun saveMasterDnsConfig(")]
        fail = reader[reader.index("if (text.isNullOrBlank())"):reader.index("target.setText(text)")]
        self.assertIn("toastShort", fail)
        self.assertNotIn("setText", fail.replace("target.setText", "X"))
        self.assertIn("target.setText(text)", reader)
        self.assertIn("sshPrivateKey = text", reader)

    def test_pick_request_is_wired(self):
        self.assertIn("MASTERDNS_KEY_IMPORT_REQUEST = 105", UI)
        self.assertIn("if (requestCode == MASTERDNS_KEY_IMPORT_REQUEST)", UI)
        self.assertIn("::readMasterDnsPrivateKey", UI)


class WarningContract(unittest.TestCase):
    KEY = ("The Soar server connects to SSH at 127.0.0.1:%s. Run soar-server with "
           "-allow-private and -allow-ports including the SSH port, or it refuses the connection.")

    def test_only_soar_ssh_shows_it(self):
        self.assertIn("soarSshWarning", plan("soar_ssh"))
        for mode in ("dnstt_ssh", "noiz_ssh", "vay_ssh", "soar"):
            with self.subTest(mode=mode):
                self.assertNotIn("soarSshWarning", plan(mode))

    def test_it_carries_the_current_port_and_all_four_languages(self):
        body = section()[section().index("val soarSshWarningRow"):section().index("val mtuRow")]
        self.assertIn("s.sshPort", body)
        self.assertIn(f'"{self.KEY}" to Triple(', STRINGS)
        self.assertIn(f'"{self.KEY}" to "', RU)


class NoLossContract(unittest.TestCase):
    def test_shared_rows_are_built_once_and_reparented(self):
        self.assertEqual(UI.count('field("remark"'), 1)
        self.assertEqual(UI.count('field("resolvers"'), 1)
        self.assertEqual(UI.count('val resolverSourceRow = group(Strings.t("Resolver source")'), 1)
        self.assertIn("val rowViews = LinkedHashMap<String, LinearLayout>()", UI)

    def test_rebuild_repaints_the_order_after_the_section(self):
        hook = UI[UI.index("rebuildCottenSection = {"):UI.index('field("remark"')]
        self.assertLess(hook.index("buildSlipNetSection("), hook.index("applyBasicRows()"),
                        "the section is rebuilt before the order is applied")

    def test_text_fields_never_rebuild_on_typing(self):
        for name in ("transportRow", "resolverModeRow", "autoTuneRow", "authoritativeRow",
                     "discoveryRow", "discoveryListRow"):
            with self.subTest(row=name):
                self.assertIn(f"val {name} = ", section())
        # only dropdowns/switches call rebuildSoon; the resolver box uses focus loss
        self.assertIn("resolverField.setOnFocusChangeListener", UI)
        self.assertNotIn("resolverField.addTextChangedListener(object : android.text.TextWatcher {\n            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}\n            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}\n            override fun afterTextChanged(s: android.text.Editable?) {\n                // A programmatic clear (picking a built-in) is not the user typing.\n                if (resolverGuard) return\n                if (s.isNullOrBlank()) return\n                if (masterDnsResolverSource == MasterDnsResolvers.SOURCE_CUSTOM) return\n                masterDnsResolverSource = MasterDnsResolvers.SOURCE_CUSTOM\n                syncResolverLabel()\n                applyResolverHint()\n                rebuildCottenSection?.invoke()", UI)


class LinkContract(unittest.TestCase):
    def test_both_values_round_trip_through_the_existing_columns(self):
        self.assertIn("clean(s.dohUrl),                                // 21", LINK)
        self.assertIn("b64(s.sshPrivateKey),                           // 24", LINK)
        self.assertIn("dohUrl = f(21),", LINK)
        self.assertIn("sshPrivateKey = unb64(f(24)),", LINK)
        # no new column was introduced for either feature
        self.assertNotIn("dohPreset", LINK)
        self.assertNotIn("keyFile", LINK)


if __name__ == "__main__":
    unittest.main()
