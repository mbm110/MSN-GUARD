"""What 3.5.26 has to prove, each promise tied to the line that keeps it.

Five things the field test of 3.5.25 asked for:

* The family the IP row names is the family the scan, the SAVED gateway and the
  live dial all use — and the log prints the family of the peer actually dialled,
  so "both" records the winner instead of hiding it.
* Every fingerprint mode changes the shape on the wire, and the log prints that
  shape, not the menu that set it.
* A MASQUE name is legible in the log: naming which name proved and which fell is
  the whole point of the name list. Nothing else in the redactor moves.
* Leaving the app or darkening the screen neither stops the connect nor leaves
  the screen behind: on return the dial shows the service's live state, and the
  log no longer carries a "replay" of a missed edge.
* The keepalive is visible: when the PING went, when the answer came, and what
  the session did in between. Silence on the PING while payload still crosses is
  not called a dead tunnel, and neither the interval nor the window is widened.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / 'core/aether/src'
APP = ROOT / 'app/src/main/java/com/msnguard/vpn'

LASTCONN = (CORE / 'lastconn.rs').read_text()
MASQUE = (CORE / 'modes/masque.rs').read_text()
WIREGUARD = (CORE / 'modes/wireguard.rs').read_text()
TLS = (CORE / 'tls.rs').read_text()
H2 = (CORE / 'masque_h2.rs').read_text()
QUIC = (CORE / 'quic.rs').read_text()
REDACTOR = (APP / 'LogRedactor.kt').read_text()
CONFIG = (APP / 'CoreConfig.kt').read_text()
PRINT = (APP / 'TlsFingerprint.kt').read_text()
MAIN = (APP / 'MainActivity.kt').read_text()
GRADLE = (ROOT / 'app/build.gradle.kts').read_text()


class FamilyNamesResumeKeepalive(unittest.TestCase):

    # ---- 1. the family the row names is the family used -------------------

    def test_the_saved_gateway_carries_the_family_it_was_proved_on(self):
        self.assertIn('pub ip: String,', LASTCONN)
        # Read off the address itself, never off a setting: this is what the
        # gateway was actually proved on.
        self.assertIn('pub fn family_label(addr: &SocketAddr) -> &\'static str {', LASTCONN)
        saved = LASTCONN.split('let conn = LastConnection {')[1].split('};')[0]
        self.assertIn('ip: peer', saved)
        self.assertIn('.map(|addr| family_label(&addr).to_string())', saved)

    def test_a_gateway_of_the_other_family_is_never_reused(self):
        fn = LASTCONN.split('pub fn usable_peers(')[1].split('\n}\n')[0]
        self.assertIn('want: &str', fn)
        self.assertIn('"ipv4" => Some(false),', fn)
        self.assertIn('"ipv6" => Some(true),', fn)
        # The whole ring is refused when it was proved on the other family...
        self.assertIn('the saved gateway {} was proved on {} while this run asks for {}; not reusing it',
                      fn)
        # ...and an older ring holding both families is filtered per peer.
        self.assertIn('if wanted.is_some_and(|v6| addr.is_ipv6() != v6) {', fn)

    def test_the_scan_cannot_skip_past_the_choice(self):
        # The family is read BEFORE the remembered gateway is looked at, so the
        # ring check can see it. Reading it only inside the scan branch is the
        # bug this line exists to prevent.
        # 3.5.54: the MASQUE race has no scan loop; it reads the family row itself
        # (marked as a choice) and builds its policy from it before any plan, so
        # the race cannot skip past the choice either.
        self.assertIn('var("AETHER_IP_CHOSEN").trim() == "1"', MASQUE)
        self.assertIn('&var("AETHER_IP"),', MASQUE)
        self.assertLess(
            MASQUE.index('var("AETHER_IP_CHOSEN")'),
            MASQUE.index('shape.plans(choices, avoid, &mut draw)'),
        )
        # The same rule on the WireGuard path.
        self.assertIn('lastconn::usable_peers(\n                &cached,\n                lastconn::CARRIER_WIREGUARD,\n                requested_ip.label(),\n            )',
                      WIREGUARD)

    def test_the_live_dial_names_its_family(self):
        # 3.5.54: the race's winner prints the family of the endpoint it actually
        # dialled, and the save records the same winner endpoint.
        self.assertIn('"[+] using cloudflare edge {} ({}) — live family {}"', MASQUE)
        live = MASQUE.split('"[+] using cloudflare edge {} ({}) — live family {}"')[1].split('let started = Instant::now();')[0]
        # The family printed is the address being dialled, not the setting.
        self.assertIn('lastconn::family_label(&win.endpoint)', live)
        # "both" records the winner: the winner's own family goes into the save.
        self.assertIn('lastconn::save_masque(', live)
        self.assertIn('&win.endpoint.to_string(),', live)

    # ---- 2. the fingerprint prints the shape it sends ---------------------

    def test_every_mode_changes_the_wire(self):
        apply = PRINT.split('fun apply(')[1].split('\n    }')[0]
        default = apply.split('DEFAULT -> Unit')[0]
        self.assertIn('DEFAULT -> Unit', apply)
        # Chrome is no longer a second name for the default: the engine's default
        # sends neither ALPS nor certificate compression.
        chrome = apply.split('CHROME -> {')[1].split('}')[0]
        self.assertIn('out[ALPS] = "new"', chrome)
        self.assertIn('out[CERT_COMPRESSION] = "brotli"', chrome)
        self.assertNotIn('out[', default)
        # Four shapes for random to draw from, and the default is not one of them.
        choices = PRINT.split('val RANDOM_CHOICES = listOf(')[1].split(')')[0]
        picked = [c.strip() for c in choices.split(',')]
        self.assertEqual(picked, ['CHROME', 'FIREFOX', 'SAFARI', 'ANDROID'])
        self.assertNotIn('DEFAULT', picked)
        # Each of the six modes writes something of its own or is the engine's own
        # shape, and no two write the same map.
        bodies = {
            'chrome': chrome,
            'firefox': apply.split('FIREFOX -> {')[1].split('}')[0],
            'safari': apply.split('SAFARI -> {')[1].split('}')[0],
            'android': apply.split('ANDROID -> {')[1].split('}')[0],
            'compatibility': apply.split('COMPATIBILITY -> {')[1].split('}')[0],
        }
        for a, body_a in bodies.items():
            for b, body_b in bodies.items():
                if a < b:
                    self.assertNotEqual(body_a.strip(), body_b.strip(),
                                        '%s and %s send the same shape' % (a, b))

    def test_the_shape_reaches_the_log(self):
        self.assertIn('fn note_shape(&self) {', TLS)
        self.assertIn('fingerprint.note_shape();', TLS)
        self.assertIn('"[*] TLS handshake shape on the wire: {shape}"', TLS)
        shape = TLS.split('fn note_shape(&self) {')[1].split('\n    }')[0]
        for field in ('self.groups', 'self.key_shares', 'self.grease',
                      'self.permute_extensions', 'self.session_ticket',
                      'self.alps', 'self.cert_compression'):
            self.assertIn(field, shape, field)
        # One line per change, not per handshake...
        self.assertIn('if last.as_deref() != Some(shape.as_str()) {', shape)
        # ...and every new session forgets the last one, so the first handshake of
        # a connect prints that connect's shape instead of a line from the previous.
        self.assertIn('static LAST_LOGGED_SHAPE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);',
                      TLS)
        self.assertIn('pub fn forget_logged_shape() {', TLS)
        self.assertIn('tls::forget_logged_shape();', MASQUE)
        self.assertIn('crate::tls::forget_logged_shape();', WIREGUARD)

    # ---- 3. names are legible, everything else is not ---------------------

    def test_a_raced_name_is_printed_plain(self):
        self.assertIn('private val KEEP_NAMES = java.util.concurrent.CopyOnWriteArraySet(\n        CoreConfig.MASQUE_SNI_PRESETS\n    )',
                      REDACTOR)
        self.assertIn('fun rememberName(name: String) {', REDACTOR)
        host = REDACTOR.split('out = HOST.replace(out) { m ->')[1].split('}', 1)[0]
        self.assertIn('KEEP_NAMES.contains(m.value) -> m.value', REDACTOR)
        self.assertIn('"h" + digest(m.value, 4)', REDACTOR)
        # A custom name is registered before any line about it is written.
        self.assertIn('LogRedactor.rememberName(selected)', CONFIG)
        self.assertIn('LogRedactor.rememberName(name)', MAIN)

    def test_no_other_redaction_moved(self):
        # The rest of the pass is exactly what it was: secrets, paths, addresses,
        # labels, handles, URLs, the engine banner, ports and the codebook.
        for marker in ('var pre = SECRET.replace(line)',
                       'out = PATH.replace(pre)',
                       'out = LABEL_RUN.replace(out)',
                       'out = HANDLE.replace(out)',
                       'out = URL.replace(out)',
                       'out = IPV4.replace(out)',
                       'out = ENGINE_BANNER.replace(out)',
                       'return CODE_RE.replace(out) { CODEBOOK[it.value] ?: it.value }'):
            self.assertIn(marker, REDACTOR, marker)
        # And the family of a name is the only addition to the keep set.
        self.assertIn('if (trimmed.isNotEmpty() && trimmed != CoreConfig.MASQUE_SNI_AUTO) KEEP_NAMES.add(trimmed)',
                      REDACTOR)

    # ---- 4. leaving the app: connect keeps going, screen tells the truth ---

    def test_the_resume_no_longer_replays_a_missed_edge(self):
        self.assertNotIn('ConnectionLog.record("UI resume: replaying the CONNECTED edge', MAIN)
        block = MAIN.split('if (!verifyInFlight &&')[1].split('\n        }')[0]
        self.assertIn('TunnelStatus.lastServiceStatus == MsnGuardVpnService.STATUS_CONNECTED', block)
        self.assertIn('TunnelStatus.isActive()', block)
        # The live state is painted from the service, and the health poller picks
        # it up; the gate is NOT re-run.
        self.assertIn('showConnected(restored = true)', block)
        self.assertIn('startAutoPing()', block)
        self.assertNotIn('beginVerification()', block)
        self.assertIn('showing that live state instead of re-running verification', block)

    def test_nothing_stops_a_connect_when_the_screen_goes(self):
        service = (APP / 'MsnGuardVpnService.kt').read_text()
        # No task-removal hook kills the session, and the activity's death only
        # releases its own UI flag.
        self.assertNotIn('override fun onTaskRemoved', service)
        destroy = MAIN.split('override fun onDestroy()')[1].split('\n    }\n')[0]
        self.assertNotIn('stopService', destroy)
        self.assertNotIn('stopTunnel', destroy)
        self.assertIn('VERIFY_PHASE_ABANDONED', destroy)

    # ---- 5. the keepalive is written, read and dated ----------------------

    def test_the_h2_keepalive_says_when_and_whether(self):
        self.assertIn('"[h2] keepalive PING sent to {} — waiting {:?} for the edge\'s ACK"', H2)
        # 3.5.27 put the socket's own counts on both lines, so "the edge read the
        # PING" is a measurement and not an inference.
        self.assertIn('"[h2] keepalive PONG from {} after {:?}: {} since the PING was queued — the edge read the PING"', H2)
        self.assertIn('let mut ping_sent_at: Option<Instant> = None;', H2)
        sent = H2.split('match ping_pong.send_ping(h2::Ping::opaque()) {')[1].split('Err(e)')[0]
        self.assertIn('ping_sent_at = Some(sent);', sent)
        self.assertIn('log::info!(', sent)
        pong = H2.split('Ok(_) => {')[1].split('Err(e) =>')[0]
        self.assertIn('let answered_after = ping_sent_at.take().map(|at| at.elapsed());', pong)
        self.assertIn('log::info!(', pong)
        # Nothing about the numbers is widened or switched off.
        self.assertEqual(H2.count('.unwrap_or(15)'), 1)
        self.assertEqual(H2.count('.unwrap_or(20)'), 1)

    def test_a_missing_pong_on_a_carrying_tunnel_is_not_a_stall(self):
        timeout = H2.split('if let Some(dl) = pong_deadline {')[1].split('tokio::select!')[0]
        self.assertIn('let waited = ping_sent_at', timeout)
        self.assertIn('if capsules_since_ping > 0 {', timeout)
        carrying = timeout.split('if capsules_since_ping > 0 {')[1].split('} else {')[0]
        # The honest middle case: the PING went, no ACK, and payload still crossed.
        self.assertIn('no PONG came back, but {} capsule(s) crossed the tunnel', carrying)
        self.assertNotIn('return Err(', carrying)
        dead = timeout.split('} else {')[1]
        self.assertIn('no PONG, no payload; {} since it was queued; the edge is silent, closing', dead)
        self.assertIn('return Err(AetherError::Masque("h2 keepalive timeout".into()))', dead)
        # The counter is fed by payload that really came back while the PING waited.
        data = H2.split('if got_data && awaiting_pong {')[1].split('}')[0]
        self.assertIn('capsules_since_ping += 1;', data)

    def test_the_h3_keepalive_is_visible_too(self):
        self.assertIn('"[h3] keepalive PING (ack-eliciting) queued to {peer}; this tick\'s flush writes it"',
                      QUIC)
        self.assertIn('"[h3] keepalive answered by payload from {peer} after {:?} — the edge is reading this connection"',
                      QUIC)
        self.assertIn('let mut keepalive_sent_at: Option<Instant> = None;', QUIC)
        self.assertIn('keepalive_sent_at = Some(Instant::now());', QUIC)
        self.assertIn('keepalive_sent_at.take()', QUIC)
        # The h3 idle window is untouched: the drop being chased is h2's.
        self.assertIn('config.set_max_idle_timeout(120_000);', TLS)

    # ---- the version the whole build is locked to ------------------------

    def test_version(self):
        self.assertIn('versionCode = 656', GRADLE)
        self.assertIn('versionName = "3.5.54"', GRADLE)
        # Every pin in the suite moved with it.
        stale = [p.name for p in (ROOT / 'tests').glob('*.py')
                 if p.name != Path(__file__).name and
                 ('versionName = "3.5.25"' in p.read_text() or 'versionCode = 627' in p.read_text())]
        self.assertEqual(stale, [], 'version pins left behind')


if __name__ == '__main__':
    unittest.main(verbosity=2)
