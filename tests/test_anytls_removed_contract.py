#!/usr/bin/env python3
"""Contract: AnyTLS is gone from the SHARD engine, and only that.

SHARD ran a second engine for `anytls://` nodes. Nothing could build such a
node — the importer refused the scheme and the bundled seed held none — so the
sidecar, its binaries, its vendored tree and both race branches were dead code
that still cost ~20 MB of shipped .so and a licence question.

These checks pin the removal and, just as importantly, pin what was NOT
touched: vless/trojan, the seed, the Warp exit's own 1826 listener, the Lantern
bridge's unrelated sing-anytls dependency, and every other native library.

Run: python3 tests/test_anytls_removed_contract.py
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
KOTLIN = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


SHARD_MANAGER = read("app/src/main/java/com/msnguard/vpn/ShardManager.kt")
FETCHER = read("app/src/main/java/com/msnguard/vpn/WarpIdentityFetcher.kt")
CONFIGS = read("app/src/main/java/com/msnguard/vpn/ShardConfigs.kt")
IMPORT = read("app/src/main/java/com/msnguard/vpn/shard/ShardImport.kt")
EXIT = read("app/src/main/java/com/msnguard/vpn/WarpExitManager.kt")
CORE = read("app/src/main/java/com/msnguard/vpn/CoreConfig.kt")
REDACTOR = read("app/src/main/java/com/msnguard/vpn/LogRedactor.kt")
DECODER = read("tools/log-decode.py")

ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64")


def body_of(source, start, end):
    i = source.index(start)
    return source[i:source.index(end, i)]


class Binaries(unittest.TestCase):
    def test_no_libanytls_in_any_abi(self):
        for abi in ABIS:
            with self.subTest(abi=abi):
                self.assertFalse((ROOT / f"app/src/main/jniLibs/{abi}/libanytls.so").exists())

    def test_every_other_native_library_survived(self):
        # 3.4.75: libtun2proxy.so joins both device ABIs — the TUN side of the
        # DNS path is tun2proxy dialing the engine's SOCKS port.
        pinned = {
            "arm64-v8a": {"libcottendns_client.so", "libhev-socks5-tunnel.so", "libobfs4proxy.so",
                          "libslipnetsvc.so", "libstormdns.so", "libtor.so", "libtun2proxy.so",
                          "libxray.so", "libzeptun-jni.so", "libzeptun.so"},
            "armeabi-v7a": {"libcottendns_client.so", "libhev-socks5-tunnel.so", "libobfs4proxy.so",
                            "libslipnetsvc.so", "libstormdns.so", "libtor.so", "libtun2proxy.so",
                            "libxray.so", "libzeptun-jni.so", "libzeptun.so"},
            # The emulator ABI never shipped the two DNS sidecars.
            "x86_64": {"libhev-socks5-tunnel.so", "libobfs4proxy.so", "libslipnetsvc.so",
                       "libtor.so", "libxray.so", "libzeptun-jni.so", "libzeptun.so"},
        }
        for abi, expected in pinned.items():
            with self.subTest(abi=abi):
                have = {p.name for p in (ROOT / f"app/src/main/jniLibs/{abi}").glob("*.so")}
                self.assertEqual(have, expected)

    def test_the_launcher_and_the_vendored_tree_are_gone(self):
        self.assertFalse((KOTLIN / "AnyTlsManager.kt").exists())
        self.assertFalse((ROOT / "anytls").exists())
        self.assertFalse((ROOT / ".github/workflows/anytls-binary.yml").exists())


class Wiring(unittest.TestCase):
    def test_no_anytls_reference_in_the_managers(self):
        for name, source in (("ShardManager", SHARD_MANAGER), ("WarpIdentityFetcher", FETCHER)):
            with self.subTest(file=name):
                self.assertNotIn("AnyTlsManager", source)
                self.assertNotIn("ANYTLS_PROBE_BASE_PORT", source)

    def test_supported_set_is_gone(self):
        self.assertNotIn('"anytls"', CONFIGS)
        self.assertNotIn("SUPPORTED", CONFIGS)

    def test_no_race_left_and_the_importer_refuses_anytls(self):
        # The slice race is gone: a connect now measures every config by real
        # delay (ShardRealDelayTester) and walks the healthy ones fastest first.
        self.assertNotIn("private fun race(", SHARD_MANAGER)
        self.assertNotIn("launchProbe", SHARD_MANAGER)
        # The importer never accepts the scheme, so no such node can reach a
        # connect in the first place.
        self.assertNotIn("anytls", IMPORT.lower())
        self.assertNotIn("anytls", FETCHER.lower())

    def test_fast_race_is_xray_only(self):
        fast = body_of(FETCHER, "private fun tryFastShard(", "\n    private fun finishShardProvision")
        self.assertNotIn("anytls", fast.lower())
        self.assertIn("val xray = slice", fast)
        # 3.5.50 item 1: the batch carries the per-node ports, so only live
        # nodes get an entry — the mapping is never shifted by a refused node.
        self.assertIn("ShardConfigs.probeBatch(", fast)
        self.assertIn("xray.forEachIndexed { idx, node -> if (ports[idx] > 0) portOf[node] = ports[idx] }", fast)

    def test_engine_enum_and_live_dispatch_are_gone(self):
        for gone in ("enum class Engine", "liveEngine", "Engine.ANYTLS"):
            with self.subTest(token=gone):
                self.assertNotIn(gone, SHARD_MANAGER)
        self.assertIn("get() = running.get() && process?.isAlive == true", SHARD_MANAGER)
        # Health is the reference request again (3.5.40 removed the web gate);
        # still no second engine.
        health = SHARD_MANAGER.split("fun isHealthy(): Boolean", 1)[1]
        self.assertIn("if (!isRunning) return false", health)
        self.assertIn("ShardProbe.checkDetailed(listenPort, PROBE_TIMEOUT_MS)", health)
        self.assertNotIn("ShardWebProbe", health)

    def test_codebook_mirrors_are_both_clean(self):
        for source in (REDACTOR, DECODER):
            self.assertNotIn("A2p", source)
            self.assertNotIn('"AnyTls"', source)
            self.assertNotIn('"anytls"', source)


class Preserved(unittest.TestCase):
    def test_parser_still_skips_anytls_and_keeps_vless_trojan(self):
        parse_one = body_of(IMPORT, "fun parseOne(", "\n    } catch")
        self.assertIn("ShardType.VLESS.scheme", parse_one)
        self.assertIn("ShardType.TROJAN.scheme", parse_one)
        self.assertIn("else -> null", parse_one)
        self.assertNotIn("anytls", parse_one)

    def test_seed_is_untouched(self):
        seed = read("app/src/main/assets/shard-seed.txt").splitlines()
        self.assertEqual(len(seed), 64)
        self.assertEqual(sum(1 for l in seed if l.startswith("vless://")), 40)
        self.assertEqual(sum(1 for l in seed if l.startswith("trojan://")), 5)
        self.assertFalse([l for l in seed if "anytls" in l.lower()])

    def test_warp_exit_keeps_its_own_1826_listener(self):
        self.assertIn("const val SOCKS_PORT = 1826", EXIT)
        self.assertIn("ShardImport.parseOne", EXIT)
        self.assertIn("anytls and everything else", EXIT)  # documents the refusal
        self.assertNotIn("AnyTlsManager", EXIT)

    def test_reserved_ports_still_hold_1826(self):
        self.assertIn("1824, 1825, 1826, 1827", CORE)

    def test_lantern_bridge_dependency_is_untouched(self):
        go_sum = read("core/lanternbridge/go.sum")
        self.assertIn("github.com/anytls/sing-anytls", go_sum)
        # Lantern's sing-box resolves it through go.sum, not this module's go.mod.
        self.assertIn("anytls", go_sum)

    def test_build_workflow_never_downloaded_the_binary(self):
        build = read(".github/workflows/build.yml")
        self.assertNotIn("libanytls", build)
        self.assertNotIn("anytls", build)


if __name__ == "__main__":
    unittest.main()
