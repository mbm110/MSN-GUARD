"""The settings link (`aether://`) of the reader in AetherLink.kt.

Two things are checked here, and they check different things:

* the rules themselves, by running them: `mirror()` is a line-for-line copy of the
  decisions in AetherLink.kt, and it is fed the format's own example links and the
  degenerate forms those examples come with. A rule that is wrong shows up as a
  wrong parse, not as a missing string.
* that the Kotlin and this mirror have not drifted apart: the token sets, the key
  lists and the scheme are read out of AetherLink.kt and compared against the
  tables below, so changing one side without the other fails.

No third-party naming appears here on purpose: the file names the format, not the
project it was read from.
"""
import re
import unittest
from pathlib import Path
from urllib.parse import quote, unquote

ROOT = Path(__file__).resolve().parents[1]
LINK = (ROOT / 'app/src/main/java/com/msnguard/vpn/AetherLink.kt').read_text()

SCHEME = 'aether://'

PROTOCOLS = {'masque', 'wg', 'gool', 'mim', 'wg-over-masque'}
MASQUE = {'masque', 'mim', 'wg-over-masque'}
TWO_HOPS = {'gool', 'mim'}
TRANSPORTS = {'h3', 'h2'}
IPS = {'v4', 'v6', 'both'}
SCANS = {'turbo', 'balanced', 'thorough', 'verified', 'ironclad'}
PRINTS = {'chrome', 'firefox', 'semi-python', 'go', 'safari', 'android', 'random', 'default'}
OPENERS = {'auto', 'stun', 'quic-v2', 'off'}
KNOWN = {'protocol', 'transport', 'ip', 'scan', 'noize', 'sni', 'fingerprint', 'opener',
         'ech', 'ech_dns', 'ech_domain', 'fragment', 'fragment_size', 'fragment_delay',
         'dns', 'exit_loc', 'nat64', 'outer', 'inner',
         'masque_sni_mode', 'masque_sni'}
OPAQUE = {'psiphon', 'psiphon_mode', 'psiphon_tactics', 'psiphon_bundled', 'cdn_ips',
          'cdn_sni', 'cdn_sets', 'region', 'tor', 'tor_bridges', 'tor_relays', 'bridges',
          'handshake_via', 'fm', 'dialMode', 'tut'}


# ---------------------------------------------------------------- the mirror

def is_address(text):
    if ':' in text:
        if text.count(':') < 2:
            return False
        if not re.fullmatch(r'[0-9A-Fa-f:.]+', text):
            return False
        halves = text.split('::')
        if len(halves) > 2:
            return False
        groups = [g for half in halves for g in (half.split(':') if half else [])]
        if len(halves) == 1 and len(groups) != 8:
            return False
        if len(halves) == 2 and len(groups) > 7:
            return False
        return all(1 <= len(g) <= 4 for g in groups)
    parts = text.split('.')
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit() or len(part) > 3 or not 0 <= int(part) <= 255:
            return False
        if len(part) > 1 and part[0] == '0':
            return False
    return True


def endpoint(host, port):
    host = host.replace('[', '').replace(']', '')
    if not host or not isinstance(port, int) or not 1 <= port <= 65535:
        return None
    if not is_address(host):
        return None
    return ('[%s]:%d' % (host, port)) if ':' in host else '%s:%d' % (host, port)


def endpoint_of(text):
    value = (text or '').strip()
    if not value:
        return None
    at = value.rfind(':')
    if at <= 0 or at == len(value) - 1:
        return None
    try:
        port = int(value[at + 1:])
    except ValueError:
        return None
    return endpoint(value[:at], port)


def host_of(endpoint_text):
    at = endpoint_text.rfind(':')
    if at <= 0:
        return endpoint_text
    return endpoint_text[:at].replace('[', '').replace(']', '')


def range_of(text, low, high):
    value = (text or '').strip()
    if not value:
        return None
    parts = value.split('-')
    if len(parts) > 2:
        return None
    numbers = []
    for part in parts:
        if not part.strip().lstrip('-').isdigit():
            return None
        numbers.append(int(part.strip()))
    if any(n < low or n > high for n in numbers):
        return None
    if len(numbers) == 1:
        return str(numbers[0])
    return '%d-%d' % (min(numbers), max(numbers))


def sni_of(text):
    value = (text or '').strip()
    if not value:
        return None
    if value == 'auto':
        return 'auto'
    names = []
    for name in value.split(','):
        name = name.strip()
        if name.endswith('.'):
            name = name[:-1]
        if name and not is_address(name) and name not in names:
            names.append(name)
    return ','.join(names) if names else None


def canonical_list(text):
    value = (text or '').strip()
    if not value:
        return None
    parts = [p for p in re.split(r'[,;\s]+', value) if p]
    out = []
    for part in parts:
        if part not in out:
            out.append(part)
    return ','.join(out) if out else None


def mirror(link):
    """parse() from AetherLink.kt, decision for decision."""
    at = link.find(SCHEME)
    raw = (link[at:] if at >= 0 else link.strip())
    if not raw.startswith(SCHEME):
        return ('no', 'NOT_A_LINK')
    body = raw[len(SCHEME):].split('\n')[0].split('\r')[0].strip()
    body = body.replace(' ', '%20').replace('|', '%7C')
    authority, has_query, rest = body.partition('?')
    query_text = ''
    fragment = ''
    if not has_query:
        authority, _, fragment = authority.partition('#')
    else:
        query_text, _, fragment = rest.partition('#')
    pairs = {}
    for pair in query_text.split('&'):
        if '=' not in pair:
            continue
        key, _, value = pair.partition('=')
        if not key:
            continue
        pairs[key] = unquote(value.replace('+', '%2B'))
    if pairs.get('psiphon') == 'only':
        return ('no', 'PSIPHON_ONLY')
    if pairs.get('tor') == 'only':
        return ('no', 'TOR_ONLY')
    if not pairs and not authority and not fragment:
        return ('no', 'NO_SETTINGS')

    notes = []
    method = pairs.get('protocol') if pairs.get('protocol') in PROTOCOLS else 'wg'
    if 'protocol' in pairs and pairs['protocol'] not in PROTOCOLS:
        notes.append('VALUE_DROPPED')
    host, _, port_text = authority.rpartition(':')
    port = int(port_text) if port_text.isdigit() else -1
    gateway = endpoint(host, port) if host else None
    if gateway is None and host:
        notes.append('GATEWAY_DROPPED')

    outer = endpoint_of(pairs.get('outer'))
    inner = endpoint_of(pairs.get('inner'))
    if 'outer' in pairs and outer is None:
        notes.append('HOP_DROPPED')
    if 'inner' in pairs and inner is None:
        notes.append('HOP_DROPPED')
    if method in TWO_HOPS and inner and outer and host_of(inner) == host_of(outer):
        inner = None

    size = range_of(pairs.get('fragment_size'), 1, 4096)
    delay = range_of(pairs.get('fragment_delay'), 0, 1000)
    if 'fragment_size' in pairs and size is None:
        notes.append('VALUE_DROPPED')
    if 'fragment_delay' in pairs and delay is None:
        notes.append('VALUE_DROPPED')

    ech = pairs.get('ech') == '1'
    # 3.5.32: nat64 is kept whatever the method says; the preview reports it as
    # not applied unless the shape is wg-over-masque.
    nat64 = pairs.get('nat64') or None

    if 'masque_sni_mode' in pairs or 'masque_sni' in pairs:
        # 3.5.32: the mode/name pair maps onto the one server-name setting.
        mode = (pairs.get('masque_sni_mode') or '').strip().lower()
        name = (pairs.get('masque_sni') or '').strip()
        if mode == 'auto':
            sni = 'auto'
        elif not name:
            sni = None
            if mode in ('manual', 'list'):
                notes.append('VALUE_DROPPED')
        elif name.lower() == 'auto':
            sni = 'auto'
        else:
            sni = sni_of(name)
            if sni is None:
                notes.append('VALUE_DROPPED')
    else:
        sni = sni_of(pairs.get('sni'))

    extras = {k: v for k, v in pairs.items() if k not in KNOWN}
    # 3.5.32: handshake_via is kept raw; only a real two-letter country is a
    # country reference. "auto" alone turns nothing on.
    handshake_via = (extras.pop('handshake_via', None) or '').strip() or None
    if extras:
        notes.append('NOT_APPLIED')

    label = unquote(fragment) or 'Aether'
    settings = {
        'gateway': gateway if method not in TWO_HOPS else None,
        'method': method,
        'transport': pairs.get('transport') if pairs.get('transport') in TRANSPORTS else 'h3',
        'ip': pairs.get('ip') if pairs.get('ip') in IPS else 'v4',
        'scan': 'verified' if pairs.get('scan') == 'stealth'
                else (pairs.get('scan') if pairs.get('scan') in SCANS else 'balanced'),
        'sni': sni,
        'print': pairs.get('fingerprint') if pairs.get('fingerprint') in PRINTS else 'chrome',
        'opener': pairs.get('opener') if pairs.get('opener') in OPENERS else 'auto',
        'ech': ech,
        'echDns': (pairs.get('ech_dns') or None) if ech else None,
        'echDomain': (pairs.get('ech_domain') or None) if ech else None,
        'fragment': pairs.get('fragment') == '1',
        'fragmentSize': size,
        'fragmentDelay': delay,
        'dns': canonical_list(pairs.get('dns')),
        'exitLoc': re.sub(r'\s+', '', pairs.get('exit_loc') or '').upper() or None,
        'nat64': nat64,
        'outer': outer,
        'inner': inner,
        'noize': pairs.get('noize') or None,
        'label': label,
        'extras': extras,
        'handshakeVia': handshake_via,
        'foreign': is_country(handshake_via),
        'transportStated': 'transport' in pairs,
    }
    seen = []
    for note in notes:
        if note not in seen:
            seen.append(note)
    return ('ok', settings, seen)


def is_country(raw):
    v = (raw or '').strip()
    return len(v) == 2 and v.isalpha() and v.isascii()


def build(settings):
    """build() from AetherLink.kt, condition for condition."""
    query = {}
    query['protocol'] = settings['method']
    query['scan'] = settings['scan']
    if settings['method'] in MASQUE and (
            settings.get('transportStated') or settings['transport'] != 'h3'):
        query['transport'] = settings['transport']
    query['ip'] = settings['ip']
    if settings.get('noize') and settings['noize'] != 'auto':
        query['noize'] = settings['noize']
    for key, field in (('dns', 'dns'), ('exit_loc', 'exitLoc')):
        if settings.get(field):
            query[key] = settings[field]
    if settings['method'] in MASQUE:
        if settings.get('sni') and settings['sni'] != 'auto':
            query['sni'] = settings['sni']
        if settings['fragment']:
            query['fragment'] = '1'
            if settings.get('fragmentSize'):
                query['fragment_size'] = settings['fragmentSize']
            if settings.get('fragmentDelay'):
                query['fragment_delay'] = settings['fragmentDelay']
        if settings['print'] != 'chrome':
            query['fingerprint'] = settings['print']
        if settings['opener'] != 'auto':
            query['opener'] = settings['opener']
    if settings['ech']:
        query['ech'] = '1'
        if settings.get('echDns'):
            query['ech_dns'] = settings['echDns']
        if settings.get('echDomain'):
            query['ech_domain'] = settings['echDomain']
    if settings['method'] in TWO_HOPS:
        if settings.get('outer'):
            query['outer'] = settings['outer']
        if settings.get('inner'):
            query['inner'] = settings['inner']
    if settings.get('nat64'):
        query['nat64'] = settings['nat64']
    if settings.get('handshakeVia'):
        query['handshake_via'] = settings['handshakeVia']
    for key, value in settings['extras'].items():
        if key not in query:
            query[key] = value
    endpoint_text = settings['gateway'] or '' if settings['method'] not in TWO_HOPS else ''
    query_text = '&'.join('%s=%s' % (quote(k, safe=''), quote(v, safe='-_.~'))
                          for k, v in query.items())
    return SCHEME + endpoint_text + '?' + query_text + '#' + quote(settings['label'], safe='')


def ok(link):
    outcome = mirror(link)
    assert outcome[0] == 'ok', outcome
    return outcome[1]


# ---------------------------------------------------------------- the cases

class LinkRules(unittest.TestCase):

    def test_example_two_hop_takes_the_hops_and_no_gateway(self):
        settings = ok('aether://?protocol=gool&outer=162.159.192.1%3A2408'
                      '&inner=%5B2606%3A4700%3A0%3A0%3A0%3A0%3A0%3A1%5D%3A894#X')
        self.assertEqual(settings['method'], 'gool')
        self.assertEqual(settings['outer'], '162.159.192.1:2408')
        self.assertEqual(settings['inner'], '[2606:4700:0:0:0:0:0:1]:894')
        self.assertIsNone(settings['gateway'])
        self.assertEqual(settings['label'], 'X')

    def test_example_hostname_authority_is_dropped_not_dialled(self):
        outcome = mirror('aether://engage.cloudflareclient.com:2408?protocol=wg#X')
        self.assertEqual(outcome[0], 'ok')
        settings = outcome[1]
        self.assertIsNone(settings['gateway'])
        self.assertIn('GATEWAY_DROPPED', outcome[2])

    def test_example_broken_fragment_values_are_dropped(self):
        settings = ok('aether://?protocol=masque&transport=h2&fragment=1'
                      '&fragment_size=0&fragment_delay=x#X')
        self.assertEqual(settings['transport'], 'h2')
        self.assertTrue(settings['fragment'])
        self.assertIsNone(settings['fragmentSize'])
        self.assertIsNone(settings['fragmentDelay'])

    def test_example_authority_is_ignored_for_two_hops(self):
        settings = ok('aether://162.159.198.1:443?protocol=gool#X')
        self.assertIsNone(settings['gateway'])
        self.assertEqual(settings['method'], 'gool')

    def test_example_unknown_tokens_fall_back_to_defaults(self):
        settings = ok('aether://?protocol=quantum&scan=instant&ip=v9#X')
        self.assertEqual(settings['method'], 'wg')
        self.assertEqual(settings['scan'], 'balanced')
        self.assertEqual(settings['ip'], 'v4')

    def test_example_degenerate_forms(self):
        settings = ok('aether://#Shared')
        self.assertEqual(settings['label'], 'Shared')
        self.assertEqual(settings['method'], 'wg')
        settings = ok('aether://?protocol=wg')
        self.assertEqual(settings['label'], 'Aether')

    def test_example_malformed_hop_and_shared_hop(self):
        settings = ok('aether://?protocol=gool&outer=162.159.192.1&inner=example.com%3A894#X')
        self.assertIsNone(settings['outer'])
        self.assertIsNone(settings['inner'])
        settings = ok('aether://?protocol=gool&outer=162.159.192.1%3A2408'
                      '&inner=162.159.192.1%3A894#X')
        self.assertEqual(settings['outer'], '162.159.192.1:2408')
        self.assertIsNone(settings['inner'])

    def test_the_stealth_alias_is_verified(self):
        self.assertEqual(ok('aether://?protocol=masque&scan=stealth#X')['scan'], 'verified')

    def test_a_space_and_a_plus_are_not_the_same_character(self):
        # An encoded space comes back as a space even though the writer never
        # writes one; a plus in a name stays a plus.
        settings = ok('aether://?protocol=masque&sni=a%20b.com,c+d.com#X')
        self.assertEqual(settings['sni'], 'a b.com,c+d.com')
        self.assertIn('c%2Bd.com', build(settings))

    def test_names_are_deduplicated_and_a_trailing_dot_dropped(self):
        self.assertEqual(ok('aether://?protocol=masque&sni=www.chess.com.,www.chess.com#X')['sni'],
                         'www.chess.com')
        self.assertEqual(ok('aether://?protocol=masque&sni=auto#X')['sni'], 'auto')
        self.assertIsNone(ok('aether://?protocol=masque#X')['sni'])

    def test_a_link_that_turns_the_tunnel_off_is_refused(self):
        self.assertEqual(mirror('aether://?protocol=masque&psiphon=only#X'), ('no', 'PSIPHON_ONLY'))
        self.assertEqual(mirror('aether://?protocol=masque&tor=only#X'), ('no', 'TOR_ONLY'))

    def test_psiphon_and_tor_that_wrap_the_tunnel_are_kept_not_applied(self):
        outcome = mirror('aether://?protocol=masque&psiphon=reverse&region=NL&tor=chain#X')
        self.assertEqual(outcome[0], 'ok')
        self.assertEqual(outcome[1]['extras']['psiphon'], 'reverse')
        self.assertEqual(outcome[1]['extras']['region'], 'NL')
        self.assertEqual(outcome[1]['extras']['tor'], 'chain')
        self.assertIn('NOT_APPLIED', outcome[2])

    def test_the_unmapped_keys_survive_a_round_trip(self):
        link = ('aether://1.2.3.4:443?protocol=masque&ip=v6&scan=thorough'
                '&sni=a.com,b.com&fingerprint=firefox&opener=stun&dns=1.1.1.1,8.8.8.8'
                '&exit_loc=!IR&fm=%7B%22tcp%22%3A%5B%5D%7D&dialMode=ttl.10&tut=10000#Mine')
        first = ok(link)
        again = ok(build(first))
        self.assertEqual(again, first)
        self.assertEqual(again['extras']['fm'], '{"tcp":[]}')
        self.assertEqual(again['extras']['tut'], '10000')
        self.assertEqual(again['extras']['dialMode'], 'ttl.10')

    def test_what_equals_a_default_is_not_written(self):
        settings = ok('aether://?protocol=masque&fingerprint=chrome&opener=auto'
                      '&scan=balanced&ip=v4#Aether')
        self.assertFalse(settings['transportStated'])
        link = build(settings)
        self.assertEqual(link, 'aether://?protocol=masque&scan=balanced&ip=v4#Aether')
        # 3.5.32: an explicit h3 pick is a real pick and round-trips.
        picked = ok('aether://?protocol=masque&transport=h3&scan=balanced&ip=v4#Aether')
        self.assertTrue(picked['transportStated'])
        self.assertIn('transport=h3', build(picked))

    def test_a_foreign_link_is_not_read_as_this_one(self):
        self.assertEqual(mirror('AETHER://?protocol=wg'), ('no', 'NOT_A_LINK'))
        self.assertEqual(mirror('masque://key@1.2.3.4:443?alpn=h2'), ('no', 'NOT_A_LINK'))

    def test_nat64_belongs_to_one_shape_only(self):
        self.assertEqual(ok('aether://?protocol=wg-over-masque&nat64=NL#X')['nat64'], 'NL')
        # 3.5.32: the value is kept on any method; the preview, not the parser,
        # says it does not apply outside wg-over-masque.
        self.assertEqual(ok('aether://?protocol=masque&nat64=NL#X')['nat64'], 'NL')


class SourceMatchesMirror(unittest.TestCase):
    """The Kotlin is the shipped rule; these keep it the rule this mirror ran."""

    def test_scheme(self):
        self.assertIn('const val SCHEME = "aether://"', LINK)

    def tokens(self, enum):
        body = LINK.split('enum class %s(' % enum)[1].split('\n    }')[0]
        return set(re.findall(r'\("([a-z0-9.\-]+)"', body))

    def test_every_token_set_matches(self):
        self.assertEqual(self.tokens('Method'), PROTOCOLS)
        self.assertEqual(self.tokens('Transport'), TRANSPORTS)
        self.assertEqual(self.tokens('IpMode'), IPS)
        self.assertEqual(self.tokens('Scan'), SCANS)
        self.assertEqual(self.tokens('Print'), PRINTS)
        self.assertEqual(self.tokens('Opener'), OPENERS)

    def test_round_trip_of_an_edited_link(self):
        # What the editor saves must parse back to the same edited settings.
        link = ('aether://162.159.199.1:443?protocol=masque&transport=h3&ip=v6'
                '&scan=thorough&sni=www.example.com&fingerprint=go&opener=stun'
                '&fragment=1&fragment_size=1200&fragment_delay=25&dns=1.1.1.1,8.8.8.8'
                '&exit_loc=!IR,DE&ech=1&ech_dns=1.1.1.1&ech_domain=example.com'
                '&handshake_via=auto&region=DE#Aether')
        first = ok(link)
        again = ok(build(first))
        for key in ('method', 'transport', 'ip', 'scan', 'sni', 'print', 'opener', 'fragment',
                    'fragmentSize', 'fragmentDelay', 'dns', 'exitLoc', 'ech', 'echDns',
                    'echDomain', 'gateway', 'handshakeVia', 'transportStated', 'extras'):
            self.assertEqual(first[key], again[key], key)
        self.assertEqual(first['handshakeVia'], 'auto')
        self.assertEqual(again['handshakeVia'], 'auto')
        self.assertFalse(first['foreign'])
        self.assertNotIn('handshake_via', first['extras'])
        self.assertEqual(first['extras'].get('region'), 'DE')

    def test_country_handshake_means_foreign_and_is_never_pinned(self):
        outcome = mirror('aether://162.159.199.1:443?protocol=masque&handshake_via=DE#Aether')
        self.assertEqual(outcome[0], 'ok')
        self.assertTrue(outcome[1]['foreign'])
        self.assertEqual(outcome[1]['handshakeVia'], 'DE')
        self.assertNotIn('handshake_via', outcome[1]['extras'])
        self.assertNotIn('NOT_APPLIED', outcome[2])
        again = ok(build(outcome[1]))
        self.assertTrue(again['foreign'])
        self.assertIn('handshake_via=DE', build(outcome[1]))

    def test_auto_alone_is_not_a_country(self):
        outcome = mirror('aether://162.159.199.1:443?protocol=masque&handshake_via=auto#Aether')
        self.assertEqual(outcome[0], 'ok')
        self.assertFalse(outcome[1]['foreign'])
        self.assertEqual(outcome[1]['handshakeVia'], 'auto')

    def test_plain_masque_link_never_turns_the_helper_on(self):
        outcome = mirror('aether://162.159.199.1:443?protocol=masque&transport=h3#Aether')
        self.assertEqual(outcome[0], 'ok')
        self.assertFalse(outcome[1]['foreign'])
        self.assertIsNone(outcome[1]['handshakeVia'])
        self.assertNotIn('handshake_via', build(outcome[1]))

    def test_empty_handshake_value_is_no_handshake(self):
        settings = ok('aether://162.159.199.1:443?protocol=masque&handshake_via=#Aether')
        self.assertFalse(settings['foreign'])
        self.assertIsNone(settings['handshakeVia'])
        self.assertNotIn('handshake_via', settings['extras'])

    def test_sni_mode_pair_is_the_one_name_setting(self):
        settings = ok('aether://162.159.199.1:443?protocol=masque'
                      '&masque_sni_mode=manual&masque_sni=a.example.com#X')
        self.assertEqual(settings['sni'], 'a.example.com')
        settings = ok('aether://162.159.199.1:443?protocol=masque'
                      '&masque_sni_mode=list&masque_sni=a.example.com,b.example.com#X')
        self.assertEqual(settings['sni'], 'a.example.com,b.example.com')
        settings = ok('aether://162.159.199.1:443?protocol=masque'
                      '&masque_sni_mode=auto&masque_sni=a.example.com#X')
        self.assertEqual(settings['sni'], 'auto')

    def test_the_key_lists_match(self):
        known = LINK.split('private val KNOWN = setOf(')[1].split(')')[0]
        opaque = LINK.split('private val OPAQUE = setOf(')[1].split(')')[0]
        self.assertEqual(set(re.findall(r'"([A-Za-z0-9_]+)"', known)), KNOWN)
        self.assertEqual(set(re.findall(r'"([A-Za-z0-9_]+)"', opaque)), OPAQUE)

    def test_the_refusals_are_the_ones_tested(self):
        for reason in ('NOT_A_LINK', 'UNREADABLE', 'PSIPHON_ONLY', 'TOR_ONLY', 'NO_SETTINGS'):
            self.assertIn(reason, LINK)
        self.assertIn('"only" -> return Outcome.No(Reason.PSIPHON_ONLY)', LINK)
        self.assertIn('"only" -> return Outcome.No(Reason.TOR_ONLY)', LINK)

    def test_the_codec_holds_no_android_import(self):
        self.assertNotIn('import android', LINK)
        self.assertNotIn('Context', LINK)
        self.assertNotIn('preferences', LINK)
        # `idnHost` is the platform Uri's, not java.net.URI's; using it here is what
        # a build catches and a reading does not.
        self.assertNotIn('idnHost', LINK)

    def test_no_project_name_is_named_in_the_codec(self):
        lowered = LINK.lower()
        for name in ('v2ray', 'patterniha', 'pattng', 'whitedns', 'aesther'):
            self.assertNotIn(name, lowered)


if __name__ == '__main__':
    unittest.main(verbosity=2)
