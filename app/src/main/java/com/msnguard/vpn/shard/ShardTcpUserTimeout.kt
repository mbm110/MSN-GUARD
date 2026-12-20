package com.msnguard.vpn.shard

import java.util.Locale

/**
 * Where a profile's tcpUserTimeout counts. Ported rule for our profile model.
 *
 * Xray sets it on TCP sockets alone (the fork adds the per-OS TCP_USER_TIMEOUT
 * equivalents), so a value counts only where the outbound's connection is TCP:
 * never for Hysteria2 or WireGuard (UDP), always for SOCKS; VLESS, VMess,
 * Shadowsocks and Trojan unless over mKCP, or over XHTTP with TLS and alpn h3
 * alone (which the fork dials over QUIC). The link's `tut` value is parsed as a
 * whole number of milliseconds above 0, else null.
 */
internal object ShardTcpUserTimeout {

    fun parse(text: String?): Int? = text?.trim()?.toIntOrNull()?.takeIf { it > 0 }

    fun applies(type: ShardType, network: String?, security: String?, alpn: String?): Boolean = when (type) {
        ShardType.SOCKS -> true
        // 3.5.42: as the reference's TcpUserTimeoutRule — MASQUE over HTTP/2
        // alone runs over TCP, and xdrive shares XHTTP's dialer.
        ShardType.MASQUE -> alpn?.trim() == "h2"
        ShardType.VMESS, ShardType.VLESS, ShardType.SHADOWSOCKS, ShardType.TROJAN -> {
            val net = network?.trim()?.lowercase(Locale.US).orEmpty()
            when (net) {
                "kcp" -> false
                "xhttp", "xdrive" -> !(security == "tls" && alpnProtocols(alpn) == listOf("h3"))
                else -> true
            }
        }
        else -> false
    }

    /** The tcpUserTimeout the outbound takes: the profile's value where it counts, else null. */
    fun valueOf(p: ShardProfile): Int? =
        p.tcpUserTimeout?.takeIf { it > 0 && applies(p.configType, p.network, p.security, p.alpn) }

    private fun alpnProtocols(alpn: String?): List<String> =
        alpn?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
}
