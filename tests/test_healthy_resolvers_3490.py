"""3.4.90: "Healthy resolvers before connect" — Basic Setting -> DNS.

The user picks how many healthy resolvers the session waits for (8, 32, 40;
default 8) and that ONE choice has to reach four places that must agree:

  * the editor's dropdown and the config's own JSON (survives a restart),
  * the engine's TOML (`MTU_EARLY_START_TARGET`), rendered from the config,
  * the engine's `initialMTUEarlyStartTarget`, which is both the early-start
    gate (`runEarlyStartMTUTests`) and — through `poolMTUTarget` — the cohort
    `need` that `finalizeValidResolvers` hands to `choosePoolMTU`,
  * the app-side SOCKS-proxy gate (`awaitDnsEarlyStart`).

The default must be a no-op: 8 is what `max(uploadSetup, downloadSetup)` and
`poolActiveFloor` already are, so a config that never touches the row has to
behave exactly as 3.4.89 did. Nothing here invents a number: the three options
are the ones the request names, and 8 is the value already in the source.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def read(*parts):
    return (ROOT.joinpath(*parts)).read_text(encoding="utf-8")


CONFIGS = read("app/src/main/java/com/msnguard/vpn/MasterDnsConfigs.kt")
UI = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
ENGINE = read("app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt")
SERVICE = read("app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt")
STRINGS = read("app/src/main/java/com/msnguard/vpn/Strings.kt")
RU = read("app/src/main/java/com/msnguard/vpn/RussianStrings.kt")
GO_CONFIG = read("engine/internal/config/client.go")
GO_MTU = read("engine/internal/client/mtu.go")
GO_POOL = read("engine/internal/client/mtu_pool.go")
GO_STATE = read("engine/internal/client/resolver_runtime_state.go")
GRADLE = read("app/build.gradle.kts")

LABEL = "Healthy resolvers before connect"


def go_early_start():
    at = GO_MTU.index("func (c *Client) initialMTUEarlyStartTarget(")
    depth, started = 0, False
    for i in range(at, len(GO_MTU)):
        if GO_MTU[i] == "{":
            depth += 1
            started = True
        elif GO_MTU[i] == "}":
            depth -= 1
            if started and depth == 0:
                return GO_MTU[at:i + 1]
    raise AssertionError("initialMTUEarlyStartTarget body not closed")


def kotlin_func(source, signature):
    at = source.index(signature)
    depth, started = 0, False
    for i in range(at, len(source)):
        if source[i] == "{":
            depth += 1
            started = True
        elif source[i] == "}":
            depth -= 1
            if started and depth == 0:
                return source[at:i + 1]
    raise AssertionError(f"{signature} body not closed")


class TheDropdownOffersExactlyThreeValues(unittest.TestCase):
    def test_the_three_options_and_their_meaning(self):
        self.assertIn("const val HEALTHY_RESOLVERS_DEFAULT = 8", CONFIGS)
        self.assertIn("listOf(8, 32, 40)", CONFIGS)

    def test_the_field_defaults_to_eight(self):
        self.assertIn("val healthyResolvers: Int = HEALTHY_RESOLVERS_DEFAULT", CONFIGS)

    def test_the_row_is_the_shared_dropdown(self):
        body = kotlin_func(UI, "private fun editMasterDnsConfig(")
        self.assertIn(LABEL, body)
        # The row's control is masterDnsDropdown — not a new dropdown, and not
        # a switch. One construction, resolved by value like its siblings.
        row = body[body.index(LABEL):][:1200]
        self.assertIn("masterDnsDropdown(", row)
        self.assertNotIn("MaterialSwitch(", row)
        self.assertNotIn("AutoCompleteTextView(", row)

    def test_the_pick_is_stored_on_the_activity_state(self):
        body = kotlin_func(UI, "private fun editMasterDnsConfig(")
        self.assertIn("masterDnsHealthyResolvers = ", body)

    def test_the_label_is_in_every_catalogue(self):
        for table, name in ((STRINGS, "Strings.kt"), (RU, "RussianStrings.kt")):
            self.assertIn(f'"{LABEL}"', table, f"{LABEL} missing from {name}")


class TheChoiceSurvivesARestart(unittest.TestCase):
    def test_the_config_carries_it(self):
        self.assertIn('put("healthy"', CONFIGS)
        self.assertIn('optInt("healthy"', CONFIGS)

    def test_reading_it_back_keeps_the_default_for_old_entries(self):
        # An entry written before this build has no key: it must read as 8.
        lines = [l for l in CONFIGS.splitlines() if 'optInt("healthy"' in l]
        self.assertTrue(lines, 'the reader never reads "healthy" back')
        self.assertIn("HEALTHY_RESOLVERS_DEFAULT", lines[0])

    def test_saving_the_row_writes_the_config_field(self):
        body = kotlin_func(UI, "private fun saveMasterDnsConfig(")
        self.assertIn("healthyResolvers = masterDnsHealthyResolvers", body)

    def test_a_share_link_carries_it(self):
        # Same rule as the source and Fast: a link that dropped the number hands
        # the recipient a different profile than the sender saw.
        self.assertIn('if (config.healthyResolvers != HEALTHY_RESOLVERS_DEFAULT) {', CONFIGS)
        self.assertIn('put("healthy", config.healthyResolvers)', CONFIGS)
        decode = CONFIGS[CONFIGS.index("private fun decodePlain("):]
        decode = decode[:decode.index("\n    }\n")]
        self.assertIn('optInt("healthy", HEALTHY_RESOLVERS_DEFAULT)', decode)
        self.assertIn("it in HEALTHY_RESOLVERS_OPTIONS", decode)

    def test_a_new_profile_opens_on_the_default(self):
        body = kotlin_func(UI, "private fun editMasterDnsConfig(")
        self.assertIn("existing?.healthyResolvers ?: MasterDnsConfigs.HEALTHY_RESOLVERS_DEFAULT", body)


class TheTomlKeyComesFromTheUsersValue(unittest.TestCase):
    def test_the_key_is_rendered_from_the_config(self):
        self.assertIn('"MTU_EARLY_START_TARGET = ${config.healthyResolvers}"', ENGINE)

    def test_the_key_is_reserved_so_an_advance_line_cannot_define_it_twice(self):
        self.assertIn('"MTU_EARLY_START_TARGET"', ENGINE)
        reserved = ENGINE[ENGINE.index("RESERVED_KEYS"):]
        self.assertIn("MTU_EARLY_START_TARGET", reserved[:reserved.index(")") + 1])

    def test_the_same_config_object_reaches_both_paths(self):
        tunnel = kotlin_func(SERVICE, "private fun startMasterDnsTunnel(")
        proxy = kotlin_func(SERVICE, "private fun startMasterDnsProxy(")
        self.assertIn("MasterDnsEngine.start(this, config, key)", tunnel)
        # Proxy mode names its own listener port; the config is the same object.
        self.assertIn("MasterDnsEngine.start(this, config, key, listenHost = host, listenPort = port)", proxy)


class TheEngineObeysIt(unittest.TestCase):
    def test_config_has_the_key(self):
        self.assertIn('toml:"MTU_EARLY_START_TARGET"', GO_CONFIG)

    def test_the_target_is_the_users_number(self):
        body = go_early_start()
        self.assertIn("c.cfg.MTUEarlyStartTarget", body)
        self.assertIn("return want", body)

    def test_no_sixteen_ceiling_on_the_users_value(self):
        # The 16 cap bounds the duplication-derived value only. The configured
        # path returns before it, so it can express 32 and 40.
        body = go_early_start()
        self.assertIn("c.cfg.MTUEarlyStartTarget", body)
        self.assertIn("return want", body)
        configured = body[body.index("c.cfg.MTUEarlyStartTarget"):body.index("return want") + len("return want")]
        self.assertNotIn("16", configured)

    def test_the_configured_value_is_capped_by_the_roster_and_floored_at_one(self):
        body = go_early_start()
        self.assertIn("want > total", body)
        self.assertIn("want < 1", body)

    def test_no_key_keeps_the_old_derivation(self):
        body = go_early_start()
        # The duplication path is still there, unchanged, after the early return.
        self.assertIn("directionalDuplicationCounts()", body)
        self.assertIn("target > 16", body)
        self.assertIn("target = 3", body)
        self.assertIn("target > total", body)

    def test_the_cohort_need_no_longer_flows_from_the_target(self):
        # 3.4.92 corrected this pin. 3.4.90 wired the download MTU cohort to the
        # early-start target, which made the setting work against itself: at 40
        # the cohort became the 40th largest value in the pool (the field log's
        # 320 on a pool whose eighth largest is 3288). The setting moves the
        # wait; the cohort is the 3.4.84 eight.
        self.assertIn("need := c.poolMTUCohortCount(len(valid))", GO_STATE)
        self.assertNotIn("poolMTUTarget", GO_STATE)
        self.assertIn("const poolMTUCohort = 8", GO_POOL)
        pool = GO_POOL[GO_POOL.index("func (c *Client) poolMTUCohortCount("):]
        pool = pool[:pool.index("\n}\n") + 3]
        self.assertNotIn("initialMTUEarlyStartTarget", pool)

    def test_the_active_floor_is_untouched(self):
        self.assertIn("const poolActiveFloor = 8", GO_POOL)


class FewerThanTheAskedNumberStillConnects(unittest.TestCase):
    def test_one_healthy_after_the_scan_settles_connects(self):
        # Engine: the channel ends with valid < target; anything above zero goes
        # straight to activateInitialMTUSelection.
        body = GO_MTU[GO_MTU.index("func (c *Client) runEarlyStartMTUTests("):]
        body = body[:body.index("\n}\n") + 3]
        self.assertIn("if len(validConns) == 0 {", body)
        zero = body[body.index("if len(validConns) == 0 {"):]
        zero = zero[:zero.index("return c.activateInitialMTUSelection")]
        self.assertIn("ErrNoValidConnections", zero, "zero healthy must fail")
        after = body[body.index("ErrNoValidConnections"):]
        self.assertIn("return c.activateInitialMTUSelection(validConns)", after)

    def test_the_app_gate_matches_that_rule(self):
        gate = kotlin_func(SERVICE, "private fun awaitDnsEarlyStart(")
        # The target is a goal; the settled scan with anything above zero is
        # allowed through, and zero is the only failure.
        self.assertIn("if (poolValid >= 1 || scanHealthy >= 1) return", gate)
        self.assertIn('error(Strings.t("Scan finished with no healthy resolvers"))', gate)
        # Every exit is a fact, not a timer.
        self.assertNotIn("elapsedRealtime", gate)
        self.assertNotIn("System.currentTimeMillis", gate)
        self.assertNotIn("BUDGET", gate)

    def test_the_gate_reads_the_users_number(self):
        proxy = kotlin_func(SERVICE, "private fun startMasterDnsProxy(")
        self.assertIn("awaitDnsEarlyStart(config.healthyResolvers)", proxy)
        target = kotlin_func(SERVICE, "private fun dnsEarlyStartTarget(")
        self.assertIn("minOf(wanted, total)", target)
        self.assertIn("if (total <= 0) 0 else", target)


class TheProxyGateStillCountsOnlyThePool(unittest.TestCase):
    def test_pool_first(self):
        gate = kotlin_func(SERVICE, "private fun awaitDnsEarlyStart(")
        self.assertIn("MasterDnsStats.resolvers()", gate)
        self.assertLess(
            gate.index("if (target > 0 && (poolValid >= target || scanHealthy >= target)) return"),
            gate.index("if (state.done >= state.total)"),
        )


class VersionAndShape(unittest.TestCase):
    def test_version_moved_one_step(self):
        self.assertIn("versionCode = 601", GRADLE)
        self.assertIn('versionName = "3.4.93"', GRADLE)


if __name__ == "__main__":
    unittest.main()
