"""Source contracts only: no native build or network access required."""
from pathlib import Path
import unittest

SRC = Path(__file__).resolve().parents[1] / 'core/aether/src'
GOOL = (SRC / 'modes/gool.rs').read_text()
NATIVE = (SRC / 'nat64.rs').read_text()


def body(source, name):
    return source.partition('fn ' + name + ('<T>(' if name == 'nat64_stage' else '('))[2].partition('\n}')[0]


class WowRoutes(unittest.TestCase):
    def settings(self, source):
        run = body(source, 'run_gool_on_hop')
        self.assertIn('let strict = crate::settings::flag("AETHER_NAT64_STRICT");', run)
        self.assertIn('establish_inner(&outer.stack, &inner_identity, &policy, strict)', run)
        self.assertIn('nat64::setting()?', body(source, 'gool_inner_routes'))
        self.assertIn('crate::settings::var("AETHER_NAT64")', body(NATIVE, 'setting'))
        self.assertNotIn('AETHER_NAT64', body(source, 'run_warp_in_warp'))

    def planning(self, source):
        plan = body(source, 'gool_inner_routes')
        self.assertIn('Auto if !strict && handoff::via().is_some()', plan)
        self.assertIn('nat64::prefixes(&setting, policy, &identity.device_id)', plan)
        strict, _, legacy = plan.partition('if auto && edges.iter()')
        self.assertIn('if strict {', strict)
        self.assertIn('plan_routes(edges, &prefixes, false)', strict)
        self.assertIn('routes.retain(|route| route.nat64.is_some());', strict)
        self.assertIn('if routes.is_empty()', strict)
        self.assertIn('return Ok(routes);', strict)
        self.assertNotIn('join_all', strict)
        self.assertIn('join_all(answers)', legacy)
        self.assertIn('Ok(plan_routes(edges, &prefixes, auto))', legacy)
        planner = body(source, 'plan_routes')
        self.assertIn('IpAddr::V6(prefix.embed(ip))', planner)
        self.assertIn('if routes.is_empty() || fall_back', planner)

    def attempts(self, source):
        # 3.5.55: the translated inner hop is a race, not a sequential loop.
        inner = ' '.join(body(source, 'establish_inner').split())
        self.assertIn('gool_inner_routes(outer, identity, policy.as_ref(), strict)', inner)
        self.assertIn('wg_race::split(&dials)', inner)
        self.assertIn('wg_race::TOTAL_LIMIT', inner)
        self.assertIn('wg_race::FAMILY_DELAY_MS', inner)
        self.assertIn('tasks.abort_all();', inner)
        self.assertIn('race.complete(id, false);', inner)
        self.assertIn('Err(last_error)', inner)
        self.assertNotIn('join_all', inner)
        attempt = ' '.join(body(source, 'inner_route_attempt').split())
        self.assertIn('spawn_udp_forwarder(outer, route.dial)', attempt)
        self.assertIn('establish_wg(identity, forwarder, INNER_MTU, false, 25, "inner")', attempt)
        self.assertIn('settle_inner(&stack, policy, strict)', attempt)
        self.assertIn('ExitAbort::new(exit)', attempt)
        self.assertIn('Ok(InnerHop {', attempt)

    def diagnostics(self, source):
        stage = body(source, 'nat64_stage')
        self.assertIn('if !strict', stage)
        self.assertIn('started.elapsed().as_millis()', stage)
        self.assertIn('failed: {e}', stage)
        compact = ' '.join(source.split())
        for name in ('outer', 'identity', 'routes', 'forwarder', 'wireguard', 'settle'):
            self.assertIn(f'nat64_stage( strict, "{name}"', compact.replace('nat64_stage(strict', 'nat64_stage( strict'))
        settle = body(source, 'settle_inner')
        self.assertIn('if !strict || policy.is_some()', settle)
        self.assertIn('exitloc::settle(stack, policy, "gool")', settle)
        self.assertIn('exitloc::trace_through(&stack).await', settle)
        self.assertIn('exitloc::parse_exit(&body, rtt)', settle)
        self.assertIn('exit.country', settle)
        self.assertIn('gool exit: {}', settle)

    def test_settings(self):
        self.settings(GOOL)

    def test_native_plan_and_legacy_auto(self):
        self.planning(GOOL)

    def test_sequential_first_success(self):
        self.attempts(GOOL)

    def test_strict_diagnostics(self):
        self.diagnostics(GOOL)

    def test_mutations(self):
        for check, old, new in (
            (self.settings, 'AETHER_NAT64_STRICT', 'AETHER_NAT64'),
            (self.planning, '!strict && handoff', 'handoff'),
            (self.planning, 'route.nat64.is_some());', 'true);'),
            (self.planning, '&prefixes, false', '&prefixes, true'),
            (self.planning, '&prefixes, auto', '&prefixes, false'),
            (self.attempts, 'outer, route.dial', 'outer, route.edge'),
            (self.attempts, 'wg_race::split(&dials)', 'split(&dials)'),
            (self.diagnostics, 'exitloc::parse_exit(&body, rtt)', 'requested_exit'),
            (self.diagnostics, 'started.elapsed().as_millis()', '0'),
        ):
            with self.subTest(mutation=old):
                self.assertIn(old, GOOL)
                with self.assertRaises(AssertionError):
                    check(GOOL.replace(old, new))


if __name__ == '__main__':
    unittest.main()
