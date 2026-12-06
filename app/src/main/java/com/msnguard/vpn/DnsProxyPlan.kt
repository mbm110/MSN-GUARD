package com.msnguard.vpn

/**
 * 3.4.59: the fixed numbers a DNS transport's published SOCKS proxy needs.
 *
 * The engines listen where they always have — [MasterDnsEngine.PORT] for
 * MasterDNS, StormDNS and CottenDNS, [SlipNetEngine.BRIDGE_PORT] for the eight
 * SlipNet modes — and the proxy path republishes that listener on the user's
 * chosen port. This object exists so the mapping and the handshake check can be
 * tested without a running service: everything here is a pure value.
 */
internal object DnsProxyPlan {

    /**
     * Where the engine actually listens.
     *
     * SlipNet reaches its SOCKS face through the bridge, not ENGINE_PORT: the
     * engine's own port speaks the tunnel protocol and the bridge is what turns
     * it into SOCKS5. MasterDNS-family engines listen as SOCKS themselves.
     */
    fun upstreamPort(slipnet: Boolean): Int =
        if (slipnet) SlipNetEngine.BRIDGE_PORT else MasterDnsEngine.PORT

    /** The SOCKS5 greeting: version 5, one method, "no authentication". */
    fun greeting(): ByteArray = byteArrayOf(0x05, 0x01, 0x00)

    /**
     * True when the listener answered the greeting the way a SOCKS5 server
     * must: version 5 and the "no authentication" method. Anything else — a
     * bare TCP accept, a version-4 server, a refusal — is not a usable proxy
     * and must not be reported as Connected.
     */
    fun accepted(reply: ByteArray, read: Int): Boolean =
        read == 2 && reply[0] == 0x05.toByte() && reply[1] == 0x00.toByte()
}
