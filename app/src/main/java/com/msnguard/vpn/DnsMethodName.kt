package com.msnguard.vpn

/**
 * 3.4.65: the name a DNS connection's notification shows.
 *
 * Every DNS method — StormDNS, CottenDNS and the eight SlipNet modes — dials
 * through one protocol marker, so the notification used to print that marker
 * ("MasterDns") for all of them and the user could not tell which method was
 * carrying the tunnel. The name now comes from the active config's engine.
 *
 * Pure decision over inputs, so the mapping is pinned by a JVM unit test
 * instead of being read off a phone's notification shade.
 */
object DnsMethodName {

    /** The protocol marker every DNS connection shares, as [com.msnguard.vpn.MsnGuardVpnService] upper-cases it. */
    const val PROTOCOL_MARKER = "MASTERDNS"

    /** True when [protocol] — the upper-cased raw protocol text — is a DNS connection. */
    fun isDns(protocol: String): Boolean = protocol.contains(PROTOCOL_MARKER)

    /**
     * What the notification's second line says for a DNS connection.
     *
     * [engine] is the active config's engine id ([MasterDnsConfigs.Config.engine]).
     * It is answered through [MasterDnsConfigs.engineLabelFor], which already
     * returns the translated name — StormDNS, CottenDNS, DNSTT, DNSTT+SSH,
     * NoizDNS(+SSH), VayDNS(+SSH), Soar(+SSH) — so it is passed on as it is
     * and never translated a second time.
     *
     * [fallback] is used when no config could be read: the marker itself, so
     * the line is never blank.
     */
    fun displayName(engine: String?, fallback: String): String =
        if (engine.isNullOrBlank()) fallback else MasterDnsConfigs.engineLabelFor(engine)
}
