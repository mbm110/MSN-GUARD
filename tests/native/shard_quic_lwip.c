/* CI-only: exercise actual vendored lwIP input/output, not a rejection mock. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/udp.h"
#include "lwip/inet_chksum.h"
#include "lwip/prot/ip4.h"
#include "lwip/prot/ip6.h"

void *hev_malloc(size_t n) { return malloc(n); }
void *hev_calloc(size_t n, size_t s) { return calloc(n, s); }
void hev_free(void *p) { free(p); }
u32_t sys_now(void) { return 1; }
unsigned int lwip_port_rand(void) { return 1234; }
static unsigned char reply[2048];
static unsigned reply_len, outputs, delivered;
static err_t output(struct netif *n, struct pbuf *p, const ip4_addr_t *a) {
    (void)n; (void)a;
    assert(p->tot_len <= sizeof(reply));
    reply_len = pbuf_copy_partial(p, reply, p->tot_len, 0);
    ++outputs;
    return ERR_OK;
}
static err_t output6(struct netif *n, struct pbuf *p, const ip6_addr_t *a) {
    return output(n, p, NULL);
}
static err_t setup(struct netif *n) {
    n->output = output; n->output_ip6 = output6; n->mtu = 1500;
    return ERR_OK;
}
static void recv_udp(void *arg, struct udp_pcb *pcb, struct pbuf *p,
                     const ip_addr_t *addr, u16_t port) {
    (void)arg; (void)pcb; (void)addr; (void)port;
    ++delivered; pbuf_free(p);
}
/* Transparent listener's first callback assigns a per-flow receiver; lwIP
 * retries the same pbuf through 'again'. Ownership transfers on the second. */
static void accept_udp(void *arg, struct udp_pcb *pcb, struct pbuf *p,
                       const ip_addr_t *addr, u16_t port) {
    (void)arg; (void)p; (void)addr; (void)port;
    udp_recv(pcb, recv_udp, NULL);
}
static void put16(unsigned char *p, unsigned n) { p[0] = n >> 8; p[1] = n; }
static unsigned sum(const unsigned char *p, unsigned n, unsigned s) {
    for (; n > 1; n -= 2, p += 2) s += (p[0] << 8) | p[1];
    if (n) s += p[0] << 8;
    while (s >> 16) s = (s & 65535) + (s >> 16);
    return s;
}
static void inject(struct netif *n, int v6, int ext, unsigned port,
                   int corrupt, int enabled) {
    unsigned char pkt[96] = {0};
    unsigned h = v6 ? 40 : 20 + (ext ? 8 : 0);
    unsigned off = h + (v6 && ext ? 8 : 0), len = off + 12;
    if (v6) {
        pkt[0] = 0x60; put16(pkt + 4, len - 40);
        pkt[6] = ext ? 60 : 17; pkt[7] = 64;
        pkt[8] = 0x20; pkt[9] = 1; pkt[10] = 0x0d; pkt[11] = 0xb8; pkt[23] = 2;
        pkt[24] = 0x26; pkt[25] = 6; pkt[39] = 1;
        if (ext) pkt[40] = 17;
    } else {
        pkt[0] = 0x40 | (h / 4); put16(pkt + 2, len); pkt[8] = 64; pkt[9] = 17;
        pkt[12] = 10; pkt[15] = 2; pkt[16] = 1; pkt[17] = 1; pkt[18] = 1; pkt[19] = 1;
        /* Eight valid NOP options: the UDP header starts after the full IHL. */
        if (ext) memset(pkt + 20, 1, h - 20);
        put16(pkt + 10, (~sum(pkt, h, 0)) & 65535);
    }
    put16(pkt + off, 40000 + port % 1000); put16(pkt + off + 2, port);
    put16(pkt + off + 4, 12); memcpy(pkt + off + 8, "QUIC", 4);
    unsigned s = sum(pkt + (v6 ? 8 : 12), v6 ? 32 : 8, 17 + 12);
    put16(pkt + off + 6, (~sum(pkt + off, 12, s)) & 65535);
    if (corrupt) pkt[off + 8] ^= 1;
    if (enabled) netif_set_flags(n, NETIF_FLAG_REJECT_UDP443);
    else netif_clear_flags(n, NETIF_FLAG_REJECT_UDP443);
    unsigned old_out = outputs, old_delivered = delivered;
    struct pbuf *p = pbuf_alloc(PBUF_RAW, len, PBUF_RAM);
    assert(p && pbuf_take(p, pkt, len) == ERR_OK);
    assert(ip_input(p, n) == ERR_OK);
    if (enabled && port == 443 && !corrupt) {
        assert(outputs == old_out + 1 && delivered == old_delivered);
        unsigned rh = v6 ? 40 : 20;
        assert(reply[rh] == (v6 ? 1 : 3));
        assert(reply[rh + 1] == (v6 ? 4 : 3));
        assert(!memcmp(reply + (v6 ? 8 : 12), pkt + (v6 ? 24 : 16), v6 ? 16 : 4));
        assert(!memcmp(reply + (v6 ? 24 : 16), pkt + (v6 ? 8 : 12), v6 ? 16 : 4));
        unsigned quote_len = v6 ? len : h + 8;
        assert(reply_len == rh + 8 + quote_len);
        assert(!memcmp(reply + rh + 8, pkt, quote_len));
        unsigned pseudo = v6 ? sum(reply + 8, 32, 58 + reply_len - 40) : 0;
        assert(sum(reply + rh, reply_len - rh, pseudo) == 65535);
        if (!v6) assert(sum(reply, rh, 0) == 65535);
    } else if (corrupt && enabled && port == 443) {
        assert(outputs == old_out && delivered == old_delivered);
    } else {
        assert(outputs == old_out && delivered == old_delivered + 1);
    }
}
int main(void) {
    lwip_init();
    struct netif n = {0};
    assert(netif_add_noaddr(&n, NULL, setup, ip_input));
    ip4_addr_t a, mask, gw; IP4_ADDR(&a, 127,0,0,1); ip4_addr_set_zero(&mask); ip4_addr_set_zero(&gw);
    netif_set_addr(&n, &a, &mask, &gw);
    ip6_addr_t a6; ip6_addr_set_loopback(&a6); netif_add_ip6_address(&n, &a6, NULL);
    netif_set_up(&n); netif_set_link_up(&n); netif_set_default(&n);
    netif_set_flags(&n, NETIF_FLAG_PRETEND_UDP);
    struct udp_pcb *pcb = udp_new_ip_type(IPADDR_TYPE_ANY); assert(pcb);
    udp_bind_netif(pcb, &n); assert(udp_bind(pcb, NULL, 0) == ERR_OK);
    udp_recv(pcb, accept_udp, NULL);
    for (int v6 = 0; v6 < 2; ++v6) {
        inject(&n, v6, 0, 443, 0, 0);
        inject(&n, v6, 0, 443, 0, 1);
        inject(&n, v6, 0, 53, 0, 1);
        inject(&n, v6, 0, 123, 0, 1);
        inject(&n, v6, 0, 443, 1, 1);
        inject(&n, v6, 0, 443, 0, 0);
    }
    inject(&n, 0, 1, 443, 0, 0);
    inject(&n, 0, 1, 443, 0, 1);
    inject(&n, 0, 1, 53, 0, 1);
    inject(&n, 0, 1, 443, 1, 1);
    inject(&n, 0, 1, 443, 0, 0);
    inject(&n, 1, 1, 443, 0, 1);
    puts("SHARD real lwIP: IPv4/IPv6 ICMP full quote/checksum, IPv4 options, DNS, off/reset, corrupt UDP, IPv6 extension passed");
    return 0;
}
