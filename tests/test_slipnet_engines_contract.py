"""Contract: the SlipNet engines added in 3.4.51 (eight modes, one AAR).

These are source-level checks bound to the exact places that make the feature
work, not to "a string exists somewhere". The eight modes are pinned by their
SlipNet TunnelType names (NoizDNS is `sayedns`, never `noizdns`), the AAR must
be the lite build that excludes Snowflake, the MTU wiring must reach the right
setter per family, and a SlipNet profile must never require a SecureStore key.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


SETTINGS = read("app/src/main/java/com/msnguard/vpn/SlipNetSettings.kt")
ENGINE = read("app/src/main/java/com/msnguard/vpn/SlipNetEngine.kt")
BRIDGE = read("app/src/main/java/com/msnguard/vpn/SlipNetSocksBridge.kt")
SSH = read("app/src/main/java/com/msnguard/vpn/SlipNetSsh.kt")
LINK = read("app/src/main/java/com/msnguard/vpn/SlipNetLink.kt")
PROBE = read("app/src/main/java/com/msnguard/vpn/SlipNetProbe.kt")
CONFIGS = read("app/src/main/java/com/msnguard/vpn/MasterDnsConfigs.kt")
SERVICE = read("app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt")
STATUS = read("app/src/main/java/com/msnguard/vpn/TunnelStatus.kt")
UI = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
MANIFEST = read("app/src/main/AndroidManifest.xml")
GRADLE = read("app/build.gradle.kts")


def body_of(source, start, end):
    i = source.index(start)
    return source[i:source.index(end, i)]


class AarContract(unittest.TestCase):
    """
    3.4.51 ships a sidecar executable, not a gomobile AAR.

    The AAR route is closed for good: psiphon.aar already owns libgojni.so and
    the go/Seq glue, so :app:mergeReleaseNativeLibs fails with "2 files found
    with path 'lib/arm64-v8a/libgojni.so'" before anything can be packaged.
    """

    def test_the_aar_is_gone(self):
        self.assertFalse((ROOT / "app/libs/golibs-lite.aar").exists())
        self.assertFalse((ROOT / ".github/workflows/build-golibs-aar.yml").exists())

    def test_sidecar_is_gated_in_gradle(self):
        """
        The binary cannot be built locally (SlipNet's Go module + NDK), so the
        build must refuse to produce an APK without it. The file itself is
        committed by the workflow run; the gate is what makes its absence loud.
        """
        self.assertIn('tasks.register("verifySlipNetSidecar")', GRADLE)
        self.assertIn("libslipnetsvc.so is missing for", GRADLE)
        self.assertIn('tasks.named("preBuild").configure { dependsOn(verifySlipNetSidecar) }', GRADLE)

    def test_vendored_binary_is_a_valid_android_pie_when_present(self):
        for abi, machine in (("arm64-v8a", 0xB7), ("armeabi-v7a", 0x28), ("x86_64", 0x3E)):
            f = ROOT / ("app/src/main/jniLibs/%s/libslipnetsvc.so" % abi)
            if not f.is_file():
                continue  # gated by verifySlipNetSidecar in the build
            head = f.read_bytes()[:20]
            self.assertEqual(head[:4], b"\x7fELF", "%s is not an ELF" % f)
            self.assertEqual(int.from_bytes(head[18:20], "little"), machine, "%s wrong machine" % f)
            self.assertEqual(int.from_bytes(head[16:18], "little") & 0x3, 0x3,
                             "%s is not PIE (ET_DYN/ET_EXEC mismatch)" % f)
            self.assertIn(b"/system/bin/linker", f.read_bytes(), "%s is not linked for Android" % f)

    def test_workflow_builds_the_sidecar(self):
        wf = read(".github/workflows/slipnet-binary.yml")
        self.assertIn("core/slipnetsvc/main.go", wf)
        self.assertIn("libslipnetsvc.so", wf)
        self.assertIn("-buildmode=pie", wf)
        # Snowflake is deliberately out of this build; it is a Tor transport.
        self.assertNotIn("build-full", wf)

    def test_engine_execs_the_sidecar(self):
        self.assertIn("ProcessBuilder(binary.absolutePath, \"--config\"", ENGINE)
        self.assertIn('File(context.applicationInfo.nativeLibraryDir, "libslipnetsvc.so")', ENGINE)
        self.assertIn("awaitReady(child)", ENGINE)
        # No JNI bindings may come back.
        for pkg in ("mobile.Mobile", "vaydns.Vaydns", "soar.Soar", "import go."):
            self.assertNotIn(pkg, ENGINE)

    def test_kotlin_config_keys_are_all_consumed_by_go(self):
        """Every key the app writes must exist as a json tag in the sidecar.

        A typo here is invisible until a device run — the process would just
        start with the engine's defaults — so it is pinned statically.
        """
        go = read("core/slipnetsvc/main.go")
        tags = set(re.findall(r'json:"(\w+)"', go))
        written = set(re.findall(r'json\.put\("(\w+)"', ENGINE))
        self.assertTrue(written, "the engine no longer writes a config")
        self.assertEqual(sorted(written - tags), [], "keys with no Go field")
        # The JSON file must also be the argv contract's only input.
        self.assertIn('"--config"', ENGINE)
        self.assertIn('json.put("engine", engine)', ENGINE)


class ModeContract(unittest.TestCase):
    def test_eight_modes_with_slipnet_names(self):
        expected = {
            "ENGINE_DNSTT": "dnstt",
            "ENGINE_DNSTT_SSH": "dnstt_ssh",
            "ENGINE_SAYEDNS": "sayedns",
            "ENGINE_SAYEDNS_SSH": "sayedns_ssh",
            "ENGINE_VAYDNS": "vaydns",
            "ENGINE_VAYDNS_SSH": "vaydns_ssh",
            "ENGINE_SOAR": "soar",
            "ENGINE_SOAR_SSH": "soar_ssh",
        }
        for name, value in expected.items():
            self.assertRegex(CONFIGS, r'const val %s = "%s"' % (name, re.escape(value)))

    def test_noizdns_is_never_spelled_noizdns_as_a_mode(self):
        # The trap: the mode id is SlipNet's "sayedns", not a transliteration.
        self.assertNotRegex(CONFIGS, r'ENGINE_\w+ = "noizdns(_ssh)?"')
        self.assertNotIn('"noizdns" to', CONFIGS)

    def test_slipnet_list_has_exactly_eight(self):
        block = body_of(CONFIGS, "val slipnetEngines = listOf(", ")")
        self.assertEqual(len(re.findall(r"ENGINE_[A-Z_]+", block)), 8)

    def test_helpers_classify_every_family(self):
        self.assertIn("engine == ENGINE_SOAR || engine == ENGINE_SOAR_SSH", CONFIGS)
        self.assertIn("engine == ENGINE_VAYDNS || engine == ENGINE_VAYDNS_SSH", CONFIGS)
        self.assertIn('engine?.endsWith("_ssh") == true', CONFIGS)


class DefaultsContract(unittest.TestCase):
    def test_defaults_match_slipnet(self):
        self.assertIn("val dnsPayloadSize: Int = 0", SETTINGS)
        self.assertIn("const val DEFAULT_VAYDNS_MAX_QNAME = 101", SETTINGS)
        self.assertIn('const val TCP_AUTO = "auto"', SETTINGS)
        self.assertIn('const val MODE_FANOUT = "fanout"', SETTINGS)
        self.assertIn("val rrSpreadCount: Int = 3", SETTINGS)
        self.assertIn("val sshPort: Int = 22", SETTINGS)
        self.assertIn('const val DEFAULT_SSH_HOST = "127.0.0.1"', SETTINGS)
        self.assertIn("val dnsTransport: String = TRANSPORT_UDP", SETTINGS)
        self.assertIn("val dnsAutoTune: Boolean = false", SETTINGS)

    def test_no_encryption_method_field(self):
        # These engines fix their crypto; a method selector would be dead UI.
        self.assertNotIn("encryptionMethod", SETTINGS)
        self.assertNotIn("cipher", SETTINGS.lower())


class KeyContract(unittest.TestCase):
    def test_key_rules_per_family(self):
        block = body_of(SETTINGS, "fun isValidPublicKey(", "fun hexBytes(")
        # 32 bytes either way: 64 hex, or base64 for Soar's Ed25519 key.
        self.assertIn("hexBytes(k)?.size == 32", block)
        self.assertIn("base64Bytes(k)?.size == 32", block)
        self.assertIn("MasterDnsConfigs.isSoar(engine)", block)

    def test_base64_accepts_url_safe_and_unpadded(self):
        block = body_of(SETTINGS, "fun base64Bytes(", "fun resolverTokens(")
        self.assertIn("replace('-', '+')", block)
        self.assertIn("replace('_', '/')", block)
        self.assertIn("NO_WRAP", block)


class WiringContract(unittest.TestCase):
    """
    The wiring now crosses a process boundary, so it is pinned on both sides:
    the Kotlin JSON the app writes, and the Go setters the sidecar calls.
    """

    GO = read("core/slipnetsvc/main.go")

    def go_block(self, start, end=None):
        i = self.GO.index(start)
        return self.GO[i:] if end is None else self.GO[i:self.GO.index(end, i)]

    def test_payload_reaches_dnstt_and_vaydns(self):
        dnstt = self.go_block("func startDnstt(", "func startVaydns(")
        vay = self.go_block("func startVaydns(", "func startSoar(")
        # The gap this version closes: SlipNet hardcoded maxPayload=0 for VayDNS.
        self.assertIn("c.SetMaxPayload(cfg.PayloadSize)", dnstt)
        self.assertIn("c.SetMaxPayload(cfg.PayloadSize)", vay)
        self.assertIn("c.SetMaxQnameLen(cfg.MaxQnameLen)", vay)
        # ...and the app must send that number for every family.
        self.assertIn('json.put("payloadSize", s.dnsPayloadSize)', ENGINE)

    def test_soar_query_size_uses_safe_qname(self):
        soar = self.go_block("func startSoar(")
        self.assertIn("c.SetSafeQName(cfg.SafeQName)", soar)
        self.assertIn("c.SetDiscovery(cfg.Discovery, cfg.Country)", soar)
        self.assertIn("c.SetTCPMode(cfg.TCPMode)", soar)
        self.assertIn('json.put("safeQName", s.soarQuerySize)', ENGINE)

    def test_noizdns_mode_and_stealth(self):
        dnstt = self.go_block("func startDnstt(", "func startVaydns(")
        self.assertIn("c.SetNoizMode(true)", dnstt)
        self.assertIn("c.SetStealthMode(true)", dnstt)
        self.assertIn("c.SetDeviceManufacturer(cfg.Manufacturer)", dnstt)
        # NoizDNS is only NoizMode when the mode says so — not for plain DNSTT.
        self.assertIn('json.put("noiz", true)', ENGINE)

    def test_setters_precede_start(self):
        # Every setter must run before Start(); the bindings read them once.
        for name, end in (("func startDnstt(", "func startVaydns("),
                          ("func startVaydns(", "func startSoar("),
                          ("func startSoar(", None)):
            block = self.go_block(name, end)
            self.assertIn("c.Start()", block)
            start_at = block.index("c.Start()")
            for m in re.finditer(r"c\.Set\w+\(", block):
                self.assertLess(m.start(), start_at)

    def test_sidecar_refuses_unknown_engines(self):
        self.assertIn('return fmt.Errorf("unsupported engine %q", cfg.Engine)', self.GO)
        # All eight modes route here; the switch is grouped by engine family.
        for mode in ("dnstt", "dnstt_ssh", "sayedns", "sayedns_ssh",
                     "vaydns", "vaydns_ssh", "soar", "soar_ssh"):
            self.assertIn('"%s"' % mode, self.GO, "%s is not routed" % mode)

    def test_bridge_and_ssh_ports(self):
        self.assertIn("const val BRIDGE_PORT = 10886", ENGINE)
        self.assertIn("const val ENGINE_PORT = 10885", ENGINE)
        self.assertIn("SlipNetEngine.BRIDGE_PORT", BRIDGE)
        # Raw engines dial the engine port directly; Soar rides its own SOCKS5.
        self.assertIn("if (upstreamIsSocks5) {\n                sess.setProxy(ProxySOCKS5", SSH)
        self.assertIn('"direct-tcpip"', SSH)

    def test_service_uses_the_bridge_and_its_own_mtu(self):
        self.assertIn("SlipNetEngine.start(this, config)", SERVICE)
        self.assertIn("SlipNetEngine.BRIDGE_PORT", SERVICE)
        self.assertIn("config.slipnet.normalized().tunMtu", SERVICE)
        self.assertIn("SlipNetEngine.stop()", SERVICE)

    def test_status_counts_the_new_engines(self):
        self.assertGreaterEqual(STATUS.count("SlipNetEngine.isRunning"), 2)

    def test_prober_is_real_dns(self):
        self.assertIn("DatagramPacket", PROBE)
        self.assertIn("fun maxQnameLen", PROBE)
        self.assertIn("fun payloadForQname", PROBE)


class ResolverAuthContract(unittest.TestCase):
    """
    SlipNet exports resolvers as `host:port:auth` and the auth flag is NUMERIC
    (0 or 1). A guard requiring a NON-numeric third field therefore left
    "8.8.8.8:53:0" intact, and the engine got "[8.8.8.8:53:0]:53" — an address
    no engine can dial, so the eight DNS engines never started from a link.

    Kotlin cannot run here, so the decode rule is mirrored in Python and pinned
    to the real sources by the assertions at the bottom of this class; the last
    test demonstrates the old rule producing the broken string, so this file
    fails if the guard ever comes back.
    """

    # A real v30 record: 84 pipe fields, the resolver list in field 4 exactly as
    # SlipNet writes it. Field 70 is SlipNet's "reserved empty" slot, so the
    # empty fields are meaningful, not sloppy.
    LINK = (
        "slipnet://MzB8ZG5zdHR8YXV0aDAgcmVzb2x2ZXJzfHQuZXhhbXBsZS5jb218OC44LjguODo1Mzow"
        "LDEuMS4xLjE6NTM6MHx8fHx8fHwwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw"
        "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwfHx8fHx8fHx8fHx1ZHB8fHx8fHx8fHx8fHx8fHx8"
        "fHx8fHx8fHx8fHx8fHx8fHx8fHx8fGZhbm91dHwzfHx8fHx8fHx8MXx8fHx8fHx8fDB8fGF1dG98"
        "c29hcnw="
    )

    @staticmethod
    def tokens(text):
        import re as _re
        return [x for x in _re.split(r"[,\s]+", text.strip()) if x]

    @staticmethod
    def split(host_port, keep_numeric_auth=False):
        """Mirror of splitHostPort in SlipNetLink.kt / SlipNetEngine.kt."""
        if host_port.startswith("["):
            close = host_port.index("]")
            rest = host_port[close + 1:].lstrip(":")
            return host_port[1:close], (int(rest.split(":")[0]) if rest.split(":")[0] else None)
        parts = host_port.split(":")
        n = len(parts)
        if n == 2:
            return parts[0], (int(parts[1]) if parts[1] else None)
        if n == 3:
            if keep_numeric_auth and parts[2].lstrip("-").isdigit():
                return host_port, None          # the OLD, broken guard
            return parts[0], (int(parts[1]) if parts[1] else None)
        if n > 1:
            return host_port, None              # bare IPv6 literal
        return host_port, None

    @staticmethod
    def host_port(ip, port):
        return "[%s]:%d" % (ip, port) if ":" in ip else "%s:%d" % (ip, port)

    @classmethod
    def resolvers(cls, field, keep_numeric_auth=False):
        out = []
        for tok in cls.tokens(field):
            host, port = cls.split(tok, keep_numeric_auth)
            out.append(host if port is None else cls.host_port(host, port))
        return out

    @classmethod
    def dns_addr(cls, addrs):
        """Mirror of dnsAddress() for the default udp transport."""
        def with_default(a):
            if a.startswith("["):
                return a if a[a.index("]") + 1:].startswith(":") else cls.host_port(a[1:a.index("]")], 53)
            return a if a.count(":") == 1 else cls.host_port(a, 53)
        return ",".join(with_default(a) for a in addrs)

    def decoded_fields(self):
        import base64
        payload = self.LINK[len("slipnet://"):]
        return base64.b64decode(payload).decode("utf-8").split("|")

    def test_real_link_decodes_with_clean_resolvers(self):
        fields = self.decoded_fields()
        self.assertEqual(len(fields), 84)
        self.assertEqual(fields[1], "dnstt")
        self.assertEqual(fields[3], "t.example.com")
        self.assertEqual(fields[4], "8.8.8.8:53:0,1.1.1.1:53:0")
        # 64 hex is the DNSTT-family key rule; the link must carry one.
        self.assertEqual(len(fields[11]), 64)

    def test_auth_digit_is_dropped_not_kept(self):
        fields = self.decoded_fields()
        self.assertEqual(self.resolvers(fields[4]), ["8.8.8.8:53", "1.1.1.1:53"])
        self.assertEqual(self.dns_addr(self.resolvers(fields[4])), "8.8.8.8:53,1.1.1.1:53")

    def test_old_guard_would_produce_an_undialable_address(self):
        """The regression this class exists for — must never match the code."""
        fields = self.decoded_fields()
        broken = self.resolvers(fields[4], keep_numeric_auth=True)
        self.assertEqual(broken, ["8.8.8.8:53:0", "1.1.1.1:53:0"])
        self.assertEqual(self.dns_addr(broken), "[8.8.8.8:53:0]:53,[1.1.1.1:53:0]:53")
        self.assertNotEqual(self.resolvers(fields[4]), broken)

    def test_both_sources_drop_numeric_auth(self):
        # Pins the mirror above to the actual Kotlin: the non-numeric guard is
        # gone from BOTH files, and a 3-part token is split unconditionally.
        for name, src in (("SlipNetLink.kt", LINK), ("SlipNetEngine.kt", ENGINE)):
            self.assertNotIn("parts[2].toIntOrNull() == null", src, name)
            block = body_of(src, "private fun splitHostPort(", "\n    }")
            self.assertIn("parts.size == 3 ->", block, name)

    def test_three_part_token_is_not_a_bare_ipv6(self):
        # The split must keep the host/port pair, not fall through to the
        # "bare IPv6 literal" branch that returns the token untouched.
        block = body_of(ENGINE, "private fun splitHostPort(", "\n    }")
        three = block.index("parts.size == 3 ->")
        ipv6 = block.index("parts.size > 1 ->")
        self.assertLess(three, ipv6)


class LinkContract(unittest.TestCase):
    def test_scheme_and_layout(self):
        self.assertIn('const val SCHEME = "slipnet://"', LINK)
        self.assertIn('private const val VERSION = "30"', LINK)
        self.assertIn("private const val FIELD_COUNT = 84", LINK)
        self.assertIn("check(fields.size == FIELD_COUNT)", LINK)

    def test_manifest_and_importer_accept_it(self):
        self.assertIn('android:scheme="slipnet"', MANIFEST)
        self.assertIn("SlipNetLink.SCHEME", CONFIGS)
        self.assertIn("SlipNetLink.decode(text)", CONFIGS)

    def test_profiles_need_no_securestore_key(self):
        # Import must not reject a SlipNet link for lacking a SecureStore key.
        self.assertIn("key.isEmpty() && !isSlipNet(", CONFIGS)
        self.assertIn("if (!slipnet && key.isBlank())", SERVICE)
        self.assertIn("if (isSlipNet(config.engine)) return SlipNetLink.encode(config)", CONFIGS)

    def test_unsupported_engines_are_refused(self):
        self.assertIn("is not supported by this build", LINK)


class StorageContract(unittest.TestCase):
    def test_schema_bumped_and_block_persisted(self):
        self.assertIn("private const val SCHEMA_VERSION = 4", CONFIGS)
        self.assertIn('put("slipnet", c.slipnet.toJson())', CONFIGS)
        self.assertIn('slipnet = SlipNetSettings.fromJson(o.optJSONObject("slipnet"))', CONFIGS)


class EditorContract(unittest.TestCase):
    def test_slipnet_section_exists_and_has_no_method_selector(self):
        self.assertIn("private fun buildSlipNetSection(", UI)
        block = body_of(UI, "private fun buildSlipNetSection(", "private fun withCottenNumber(")
        self.assertNotIn("masterDnsMethodLabels", block)

    def test_masterdns_only_fields_hidden_for_slipnet(self):
        self.assertIn("if (MasterDnsConfigs.isSlipNet(masterDnsEngineValue)) View.GONE else View.VISIBLE", UI)
        self.assertIn("masterDnsSlipnet = existing?.slipnet ?: SlipNetSettings.DEFAULTS", UI)

    def test_dropdown_covers_all_eleven_rows(self):
        # Ten engine ids plus the MasterDNS alias of StormDNS.
        self.assertIn("MasterDnsConfigs.engines.map { MasterDnsConfigs.engineLabelFor(it) }", UI)


class DependencyContract(unittest.TestCase):
    def test_pinned_ssh_dependencies(self):
        self.assertIn('com.github.mwiede:jsch:2.27.7', GRADLE)
        self.assertIn('org.bouncycastle:bcprov-jdk18on:1.80', GRADLE)
        self.assertNotIn('com.jcraft:jsch:', GRADLE)


if __name__ == "__main__":
    unittest.main()
