"""The scanner of 3.5.27: every name tested, one priority winner, a proved ring,
both families asked for, and a keepalive that can be dated on the wire.

The 3.5.26 field log, item by item:

* only the first batch of 16 names was ever tried; all 16 passed, the first one
  won, and names 17..38 were never asked. The pass stopped at the first batch that
  had an answer.
* the winner answered a keepalive in the proof and then went silent on the live
  tunnel 15 + 20 s later, and the app tore the session down instead of moving on.
* the run asked for IPv4 and IPv6 was never probed, even in "both": the candidate
  list put every IPv4 address first, so an early success satisfied the scan before
  an IPv6 one was tried.

Each rule below is tied to the line that keeps it.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / 'core/aether/src'

PROBER = (CORE / 'prober.rs').read_text()
SNI = (CORE / 'sni.rs').read_text()
MASQUE = (CORE / 'modes/masque.rs').read_text()
H2 = (CORE / 'masque_h2.rs').read_text()
QUIC = (CORE / 'quic.rs').read_text()
FRAGMENT = (CORE / 'fragment.rs').read_text()
ORDER = (CORE / 'sni_order.rs').read_text()
GRADLE = (ROOT / 'app/build.gradle.kts').read_text()


def race() -> str:
    return PROBER.split('async fn race_names(')[1].split('\nasync fn verify_one(')[0]


class Scanner(unittest.TestCase):

    # ---- 1. every name is tested; the winner is the highest priority ----

    def test_no_batch_ends_the_pass(self):
        body = race()
        # The old shape: the first batch with an answer returned at once.
        self.assertNotIn('return Some(found);', body)
        self.assertNotIn('if let Some(found) = results.into_iter().flatten().next()', body)
        self.assertIn('testing all {} names', body)
        # Every batch runs, and every name in it is reported by its number.
        self.assertIn('for chunk in groups.chunks(batch) {', body)
        self.assertIn('"[+] name {}/{} {sni} proved on {ip}:{port} rtt={rtt:?}"', body)
        self.assertIn('"[-] name {}/{} {sni} did not prove on {ip}:{port}: {e}"', body)

    def test_the_winner_is_the_highest_name_that_answered(self):
        body = race()
        # The winner is only set for the FIRST accepted name, and the loop keeps
        # testing after it: that is priority order winning over speed.
        self.assertIn('if winner.is_none() {', body)
        winner_at = body.index('if winner.is_none() {')
        self.assertLess(winner_at, body.index('base += chunk.len();'))
        self.assertIn('the winner is {} (priority {}/{})', body)

    def test_the_accepted_names_are_kept_for_the_live_tunnel(self):
        body = race()
        self.assertIn('let mut accepted: Vec<usize> = Vec::new();', body)
        self.assertIn('accepted.push(index);', body)
        self.assertIn('crate::sni::proven_ring(&ring);', body)
        self.assertIn('"[+] accepted on {ip}:{port}, in priority order ({}): {}"', body)
        # The saved name no longer ends the pass by itself.
        self.assertNotIn('proved again on {}:{} and stays', PROBER)
        self.assertIn('all names still get tested', PROBER)

    # ---- the ring the live tunnel falls back through ----

    def test_the_ring_is_remembered_and_preferred(self):
        self.assertIn('static RING: Mutex<Option<Vec<String>>> = Mutex::new(None);', SNI)
        self.assertIn('pub(crate) fn proven_ring(names: &[String]) {', SNI)
        self.assertIn('fn ring() -> Option<Vec<String>> {', SNI)
        candidates = SNI.split('pub fn candidates()')[1].split('\npub(crate) fn trusted_cached')[0]
        self.assertIn('if let Some(ring) = ring() {', candidates)
        self.assertIn('names = front;', candidates)
        # A name the ring does not hold is not dropped: it follows the ring.
        self.assertIn('front.extend(names);', candidates)
        # A new session starts with no ring of its own.
        reset = SNI.split('pub(crate) fn reset_retries()')[1].split('\n}')[0]
        self.assertIn('*RING.lock()', reset)

    # ---- 3. a silent name hands over instead of dropping the tunnel ----

    def test_a_failed_name_is_deferred_and_the_race_rotates_the_next_one(self):
        # 3.5.54: every MASQUE shape races, so the scan loop and its in-place name
        # handover are gone. The race rotates the accepted names across the
        # admitted candidates (one attempt per candidate) and a tunnel that ends
        # defers the name that just failed, so the next connect starts on the
        # next accepted name instead of the dead one.
        body = MASQUE.split('mod tests')[0]
        self.assertNotIn('crate::sni::take_stalled()', body)
        self.assertIn('let name = names[next_name % names.len()].clone();', body)
        self.assertIn('crate::sni::defer_failed();', body)
        # The deferral runs on the way out of the tunnel, before the reconnect
        # sleep, so the next race's candidates() names the next name first.
        tail = MASQUE.split('match ended {')[1]
        self.assertLess(
            MASQUE.index('crate::sni::defer_failed();'),
            MASQUE.index('match ended {'),
        )
        self.assertIn('tokio::time::sleep(masque_reconnect_delay()).await;', tail)

    def test_the_core_keeps_retrying_instead_of_returning(self):
        # After a failed round the loop sleeps and dials again; nothing in it
        # returns because a name went quiet.
        tail = MASQUE.split('match ended {')[1]
        self.assertIn('tokio::time::sleep(masque_reconnect_delay()).await;', tail)

    # ---- 4. the family the row names is the family asked for ----

    def test_both_families_are_interleaved_so_both_get_asked(self):
        self.assertIn('fn interleave_families(list: Vec<(IpAddr, u16)>) -> Vec<(IpAddr, u16)>', PROBER)
        hunt = PROBER.split('pub async fn hunt_best_gateway_avoiding(')[1]
        self.assertIn('let candidates = if effective_ip == IpScan::Both {', hunt)
        self.assertIn('interleave_families(candidates)', hunt)
        self.assertIn('both families are being scanned: {} IPv6 candidate(s) and {} IPv4 candidate(s)', hunt)
        # IPv6 first in each pair.
        inter = PROBER.split('fn interleave_families(')[1].split('\n}')[0]
        self.assertLess(inter.index('out.extend(next_six);'), inter.index('out.extend(next_four);'))

    def test_ipv6_only_never_touches_an_ipv4_gateway(self):
        hunt = PROBER.split('pub async fn hunt_best_gateway_avoiding(')[1].split('pub async fn ')[0]
        # V6 alone with no route is an error, not a quiet IPv4 scan.
        self.assertIn('IPv6 scan needs native IPv6 connectivity', hunt)
        self.assertIn('return Err(AetherError::NoCleanEndpoint);', hunt)
        # The race takes the family from the stored row (marked as a choice) and
        # builds its policy from it before a single candidate is planned, so a
        # v6-only run never queues an IPv4 gateway. 3.5.54: no scan loop is left.
        self.assertIn('var("AETHER_IP_CHOSEN").trim() == "1"', MASQUE)
        self.assertIn('&var("AETHER_IP"),', MASQUE)
        self.assertLess(
            MASQUE.index('var("AETHER_IP_CHOSEN")'),
            MASQUE.index('shape.plans(choices, avoid, &mut draw)'),
        )
        settings = (CORE / 'masque_settings.rs').read_text()
        self.assertIn('self.family.family(),', settings)

    # ---- 5. the priority order is untouched ----

    def test_the_priority_order_is_the_same_and_nothing_is_dropped(self):
        self.assertIn(
            'pub(crate) const KNOWN_GOOD: &[&str] = &["grok.com", "chatgpt.com", "www.chess.com"];',
            ORDER,
        )
        order = SNI.split('pub fn order(')[1].split('\n}')[0]
        self.assertIn('crate::sni_order::scan_order(names, POOL)', order)
        self.assertIn('Setting::Names(names) => names.clone(),', order)
        # A single name is never reordered and never cached.
        self.assertIn('if !matches!(setting, Setting::Names(names) if names.len() > 1) {', SNI)
        # The official pool still leads the list, eight names of it.
        pool = SNI.split('pub const POOL: &[&str] = &[')[1].split('];')[0]
        # Eight names: the engine's default plus seven literals.
        self.assertIn('consts::DEFAULT_MASQUE_SNI', pool)
        self.assertEqual(pool.count('"'), 14, 'seven literals: two quotes each')

    # ---- 2. the keepalive can be dated on the wire ----

    def test_the_socket_counts_its_own_bytes(self):
        self.assertIn('pub struct WireStats {', FRAGMENT)
        self.assertIn('pub fn totals(&self) -> (u64, u64) {', FRAGMENT)
        self.assertIn('pub fn counting(inner: S, cfg: FragmentConfig, stats: std::sync::Arc<WireStats>) -> Self', FRAGMENT)
        # Every byte that reaches the socket and every byte it brings back.
        self.assertIn('stats.add_out(n);', FRAGMENT)
        self.assertIn('stats.add_down(buf.filled().len().saturating_sub(before));', FRAGMENT)
        # The connection carries the counter, so the keepalive can read it.
        self.assertIn('pub wire: Option<std::sync::Arc<crate::fragment::WireStats>>,', H2)
        self.assertIn('Some(stats) => FragmentingStream::counting(tcp, fragment, stats),', H2)
        self.assertIn('wire: Some(std::sync::Arc::new(crate::fragment::WireStats::default())),', PROBER)

    def test_both_keepalives_say_when_and_whether_on_the_wire(self):
        # Proof path.
        self.assertIn('"[h2] proof keepalive PING queued to {} — waiting {:?} for the edge\'s ACK"', H2)
        self.assertIn('"[h2] proof keepalive PONG from {} after {:?}: {} since the PING was queued"', H2)
        self.assertIn('"[h2] proof keepalive PING to {} went unanswered for {:?}: {} in that window"', H2)
        # The same phrase, built from the socket's own counts, in both paths.
        self.assertIn('fn wire_since(', H2)
        self.assertIn('"{} byte(s) left the socket and {} came back"', H2)
        # Live path, the same values and the same evidence.
        self.assertIn('"[h2] keepalive PING sent to {} — waiting {:?} for the edge\'s ACK"', H2)
        self.assertIn('"[h2] keepalive PONG from {} after {:?}: {} since the PING was queued — the edge read the PING"', H2)
        # One pair of numbers for both paths: nothing was widened to hide it.
        self.assertEqual(H2.count('.unwrap_or(15)'), 1)
        self.assertEqual(H2.count('.unwrap_or(20)'), 1)
        proof = H2.split('async fn survive_a_keepalive(')[1].split('\nasync fn ')[0]
        self.assertIn('let period = h2_keepalive_interval();', proof)
        self.assertIn('let answer_window = h2_keepalive_timeout();', proof)
        # The clock is tokio's, and the deadline is taken from the moment the PING
        # is queued in both paths.
        self.assertIn('tokio::time::Instant::from_std(Instant::now() + answer_window)', proof)

    def test_a_missing_ack_on_a_carrying_tunnel_still_does_not_kill_it(self):
        timeout = H2.split('if let Some(dl) = pong_deadline {')[1].split('tokio::select!')[0]
        self.assertIn('if capsules_since_ping > 0 {', timeout)
        carrying = timeout.split('if capsules_since_ping > 0 {')[1].split('} else {')[0]
        self.assertNotIn('return Err(', carrying)
        self.assertIn('no PONG, no payload', timeout.split('} else {')[1])

    def test_the_h3_keepalive_is_dated_too(self):
        self.assertIn('"[h3] keepalive PING (ack-eliciting) queued to {peer}; this tick\'s flush writes it"', QUIC)
        self.assertIn('"[h3] keepalive answered by payload from {peer} after {:?} — the edge is reading this connection"', QUIC)

    # ---- version ----

    def test_version(self):
        self.assertIn('versionCode = 671', GRADLE)
        self.assertIn('versionName = "3.5.69"', GRADLE)
        # Built at runtime so a bulk version bump cannot rewrite the needle into
        # the new value and make this check flag every file that is right.
        old_name = 'versionName = "3.5.' + '26"'
        old_code = 'versionCode = ' + '628'
        stale = [p.name for p in (ROOT / 'tests').glob('*.py')
                 if p.name != Path(__file__).name and
                 (old_name in p.read_text() or old_code in p.read_text())]
        self.assertEqual(stale, [], 'version pins left behind')


if __name__ == '__main__':
    unittest.main(verbosity=2)
