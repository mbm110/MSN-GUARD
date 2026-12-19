"""Source contracts: SHARD's opt-in rejects QUIC, not DNS or other transports.

These do not replace a native build or a phone/browser test.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'app/src/main/java/com/msnguard/vpn'
HEV = ROOT / 'app/src/main/cpp/hev'
LWIP = HEV / 'third-part/lwip/src'


def read(path):
    return path.read_text(encoding='utf-8')


def code(text):
    return re.sub(r'//[^\n]*|/\*.*?\*/', '', text, flags=re.S)


class ShardImmediateQuicReject(unittest.TestCase):
    def test_manager_pins_only_shard_to_hev_without_reading_or_writing_preference(self):
        text = code(read(APP / 'TunEngine.kt'))
        self.assertIn('shard: Boolean = false', text)
        start = text.index('    fun start(ctx: Context,')
        preference_dispatch = text.index('val engine = if (forceLegacy) LegacyEngine else current(ctx)', start)
        pinned = text[start:preference_dispatch]
        self.assertIn('if (shard) {', pinned)
        self.assertIn('return try {', pinned)
        self.assertIn('HevEngine.startShard(fd, socksPort, mtu)', pinned)
        self.assertIn('catch (e: Throwable)', pinned)
        self.assertRegex(pinned, r'catch \(e: Throwable\)[\s\S]*false')
        self.assertNotIn('LegacyEngine.start', pinned)
        self.assertNotIn('ZeptunEngine', pinned)
        self.assertNotIn('current(ctx)', pinned)
        self.assertNotIn('.edit(', text)
        self.assertNotIn('putString(', text)
        ordinary = text[preference_dispatch:text.index('    fun stop(ctx: Context)', preference_dispatch)]
        self.assertNotIn('shard', ordinary)
        self.assertIn('!psiphon -> engine.start(fd, socksPort, mtu, dnsOnly)', ordinary)
        self.assertEqual(ordinary.count('LegacyEngine.start(fd, socksPort, mtu, dnsOnly)'), 3)
        service = code(read(APP / 'MsnGuardVpnService.kt'))
        # 3.5.41: a saved V2Ray-family config is the same xray + front-end +
        # HEV shape on one pinned node, so it pins HEV the same way.
        self.assertEqual(service.count('shard = true'), 2)
        shard_start = service.split('private fun startShardTunnel(', 1)[1].split('\n    private fun ', 1)[0]
        self.assertIn('shard = true', shard_start)
        v2_start = service.split('private fun startV2Tunnel(', 1)[1].split('\n    private fun ', 1)[0]
        self.assertIn('shard = true', v2_start)

    def test_hev_config_is_explicit_and_session_local(self):
        text = code(read(APP / 'HevEngine.kt'))
        self.assertIn('fun startShard(', text)
        self.assertIn('rejectUdp443 = true', text)
        self.assertIn('rejectUdp443: Boolean = false', text)
        self.assertIn('if (rejectUdp443) appendLine("  reject-udp443: true")', text)
        cfg = code(read(HEV / 'src/hev-config.c'))
        self.assertIn('reject_udp443 = 0;', cfg)
        self.assertIn('strcmp (key, "reject-udp443")', cfg)
        self.assertIn('reject_udp443 = !strcasecmp (value, "true")', cfg)
        self.assertIn('hev_config_get_tunnel_reject_udp443', read(HEV / 'src/hev-config.h'))
        tunnel = code(read(HEV / 'src/hev-socks5-tunnel.c'))
        self.assertIn('if (hev_config_get_tunnel_reject_udp443 ())', tunnel)
        self.assertIn('netif_set_flags (netif, NETIF_FLAG_REJECT_UDP443)', tunnel)
        self.assertIn('netif_clear_flags (netif, NETIF_FLAG_REJECT_UDP443)', tunnel)

    def test_hev_rejects_validated_udp_before_pcb_or_socks_allocation(self):
        udp = code(read(LWIP / 'core/udp.c'))
        start = udp.index('if (netif_is_flag_set(inp, NETIF_FLAG_REJECT_UDP443)')
        end = udp.index('if (for_us) {', start)
        reject = udp[start:end]
        self.assertIn('dest == 443', reject)
        self.assertIn('udphdr->len', reject)
        self.assertIn('ip_chksum_pseudo(p, IP_PROTO_UDP', reject)
        self.assertNotIn('ip_current_header_proto() == IP_PROTO_UDP', reject)
        self.assertIn('!broadcast', reject)
        self.assertIn('!ip_addr_ismulticast', reject)
        self.assertIn('pbuf_header_force(p, (s16_t)ip_current_header_tot_len())', reject)
        self.assertIn('icmp_port_unreach(ip_current_is_v6(), p)', reject)
        self.assertIn('pbuf_free(p);', reject)
        self.assertIn('goto end;', reject)
        self.assertLess(udp.index('ip_chksum_pseudo(p, IP_PROTO_UDP'), start)
        self.assertLess(start, udp.index('struct udp_pcb *npcb = udp_new_ip_type'))
        self.assertNotIn('sleep', reject)
        self.assertNotIn('timeout', reject)

    def test_icmp_uses_remote_not_loopback_source_only_when_opted_in(self):
        v4 = code(read(LWIP / 'core/ipv4/icmp.c'))
        v6 = code(read(LWIP / 'core/ipv6/icmp6.c'))
        self.assertIn('NETIF_FLAG_REJECT_UDP443', v4)
        self.assertIn('ip4_addr_copy(reply_src, iphdr->dest)', v4)
        self.assertIn('ip4_output_if(q, &reply_src, &iphdr_src', v4)
        self.assertIn('ip4_output_if(q, NULL, &iphdr_src', v4)
        self.assertIn('NETIF_FLAG_REJECT_UDP443', v6)
        self.assertIn('reply_src = ip6_current_dest_addr();', v6)
        self.assertIn('ip6_select_source_address(netif, reply_dest)', v6)
        # Calls remain inside udp_input: IPv6 current netif/header are valid.
        self.assertNotIn('icmp6_dest_unreach', code(read(HEV / 'src/hev-socks5-tunnel.c')))

    def test_legacy_badvpn_path_is_unchanged_and_has_no_shard_opt_in(self):
        kt = code(read(APP / 'Tun2SocksManager.kt'))
        self.assertNotIn('rejectUdp443', kt)
        self.assertIn('if (dnsOnlyUdpgw) 1 else 0,', kt)
        legacy = code(read(APP / 'LegacyEngine.kt'))
        self.assertNotIn('startShard', legacy)
        self.assertIn('Tun2SocksManager.start(fd, socksPort, dnsOnlyUdpgw = dnsOnly, mtu = mtu)', legacy)
        native = code(read(ROOT / 'app/src/main/cpp/badvpn/tun2socks/tun2socks.c'))
        self.assertIn('options.udpgw_dns_only = udpgw_dns_only;', native)
        self.assertNotIn('reject_udp443', native)
        self.assertNotIn('icmp_dest_unreach', native)
        self.assertNotIn('icmp6_dest_unreach', native)
        self.assertIn('int udpgw_dns_only;', native)
        self.assertIn('if (options.udpgw_dns_only && dest_port_net != hton16(53))', native)


if __name__ == '__main__':
    unittest.main()
