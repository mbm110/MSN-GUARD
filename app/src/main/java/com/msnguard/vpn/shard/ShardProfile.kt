package com.msnguard.vpn.shard

import java.util.Locale

/** Minimal profile for SHARD pool — only fields SHARD actually uses. */
data class ShardProfile(
    var configType: ShardType,
    var remarks: String = "",
    var server: String? = null,
    var serverPort: String? = null,
    var password: String? = null,
    var method: String? = null,
    var flow: String? = null,
    var username: String? = null,
    // 3.5.52: the reference's per-profile mux (PattNG ProfileItem.kt:24-29).
    // Mux is OFF unless the config says so — CoreOutboundBuilder.kt:131 reads
    // `muxEnabled == true` and the default is null/false.
    var muxEnabled: Boolean? = null,
    var muxMaxInnerConns: Int? = null,
    var muxXudpMaxInnerConns: Int? = null,
    var muxXudpProxyUDP443: String? = null,
    var muxMaxReuseTimes: Int? = null,
    var muxXudpMaxReuseTimes: Int? = null,
    var network: String? = null,
    var headerType: String? = null,
    var host: String? = null,
    var path: String? = null,
    var seed: String? = null,
    var kcpMtu: Int? = null,
    var kcpTti: Int? = null,
    var quicSecurity: String? = null,
    var quicKey: String? = null,
    /** `packetEncoding` — kept so ShardOutboundBuilder.notes can name it. The pinned core has no such field. */
    var packetEncoding: String? = null,
    var mode: String? = null,
    var serviceName: String? = null,
    var authority: String? = null,
    var xhttpMode: String? = null,
    var xhttpExtra: String? = null,
    var finalMask: String? = null,
    var dialMode: String? = null,
    var tcpUserTimeout: Int? = null,
    var targetStrategy: String? = null,
    var security: String? = null,
    var sni: String? = null,
    var alpn: String? = null,
    var fingerPrint: String? = null,
    var cipherSuites: String? = null,
    var curvePreferences: String? = null,
    var enableSessionResumption: Boolean? = null,
    var insecure: Boolean? = null,
    var echConfigList: String? = null,
    var echOutbound: String? = null,
    var verifyPeerCertByName: String? = null,
    var pinnedCA256: String? = null,
    var publicKey: String? = null,
    var shortId: String? = null,
    var spiderX: String? = null,
    var mldsa65Verify: String? = null,
    var obfs: String? = null,            // hysteria2: salamander | gecko
    var obfsPassword: String? = null,
    var minPacketSize: String? = null,   // hysteria2 gecko
    var maxPacketSize: String? = null,
    var portHopping: String? = null,
    var portHoppingInterval: String? = null,
    var bandwidthDown: String? = null,
    var bandwidthUp: String? = null,
    var alterId: Int? = null,       // vmess only
    // 3.5.42: the reference editor's own fields. Each is a parameter the
    // reference profile carries; the link the editor writes carries them in the
    // same query keys the reference reads (see V2Configs.toLink).
    var headers: String? = null,            // MASQUE request headers JSON
    var preSharedKey: String? = null,       // WireGuard
    var reserved: String? = null,           // WireGuard
    var localAddress: String? = null,       // WireGuard/MASQUE `address`
    var remoteDNS: String? = null,          // WireGuard/MASQUE `dns`
    var mtu: String? = null,                // WireGuard local MTU
    var xdriveService: String? = null,      // xdrive transport: service
    var xdriveSecrets: String? = null,      // xdrive transport: comma-separated secrets
    var xdriveExtra: String? = null,        // xdrive transport: extra JSON
    var browserDialerMode: String? = null,  // Disable / OkHttp / WebView
    // 3.5.49 item 21: what the link carried that the parser overrides or does
    // not read — the Shadowsocks plugin, a socks4:// scheme, forced MASQUE
    // values, duplicate or valueless query keys. notes() names them in the log.
    var ssPlugin: String? = null,
    var socksVersion: Int? = null,
    var parseNotes: String? = null,
    // 3.5.58: the editor's NetworkFieldMemory for the networks that are NOT the
    // active one — host and path per network, a small JSON object. The link is
    // the store, so the other networks' pairs travel with it instead of dying
    // with the open editor and taking the previous network's edit along.
    var netMemo: String? = null,
    // 3.5.56: a number box whose text is not a number, as "key=text". The
    // profile cannot hold the text itself (the field is Int?), so the fact
    // is kept here and sizeTextProblem() refuses it by name at import, save
    // and connect — the value is never emptied in silence.
    var badSizes: List<String> = emptyList(),
) {
    companion object {
        fun create(type: ShardType) = ShardProfile(configType = type)
    }
}

enum class ShardType(val value: Int, val scheme: String) {
    VLESS(5, "vless://"),
    TROJAN(6, "trojan://"),
    SHADOWSOCKS(3, "ss://"),
    SOCKS(4, "socks://"),
    HYSTERIA2(9, "hysteria2://"),
    VMESS(1, "vmess://"),
    WIREGUARD(7, "wireguard://"),
    MASQUE(8, "masque://"),
}

object ShardNetwork {
    const val TCP = "tcp"
    const val WS = "ws"
    const val HTTP_UPGRADE = "httpupgrade"
    const val XHTTP = "xhttp"
    const val GRPC = "grpc"
    const val HYSTERIA = "hysteria"
    const val H2 = "h2"
    const val KCP = "kcp"
    fun fromString(t: String?): String = when (t?.lowercase(Locale.US)) {
        "ws" -> WS
        "httpupgrade" -> HTTP_UPGRADE
        // 3.5.44: the aliases links in the wild carry — xray's old name for
        // xhttp, and its new name for tcp — map to the transport they mean.
        "xhttp", "splithttp" -> XHTTP
        "grpc" -> GRPC
        "h2", "http2" -> H2
        "hysteria" -> HYSTERIA
        "kcp", "mkcp" -> KCP
        "tcp", "raw" -> TCP
        else -> t?.lowercase(Locale.US) ?: TCP
    }
}
