package com.msnguard.vpn.shard

import java.net.URI

/**
 * 3.5.56: a number box read from a link or a VMess JSON body. Text that is not
 * a number is named on the profile ("key=text") instead of becoming null in
 * silence, so the import, the save and the connect refuse it by name
 * (ShardOutboundBuilder.sizeTextProblem).
 */
internal fun shardNumber(raw: String?, key: String, config: ShardProfile): Int? {
    val v = raw?.trim().orEmpty()
    if (v.isEmpty()) return null
    val n = v.toIntOrNull()
    if (n == null) config.badSizes = config.badSizes + "$key=$v"
    return n
}

internal open class ShardFmtBase {
    /**
     * 3.5.46: every query key [getItemFormQuery] reads. A parser adds the keys
     * of its own scheme through [queryKeys]; V2Configs.unkeptKeys names, in the
     * log, any key a link carries that its parser never reads (the link is the
     * store, so such a key would otherwise vanish without a word).
     */
    open val queryKeys: Set<String> get() = BASE_QUERY_KEYS

    fun getQueryParam(uri: URI): Map<String, String> {
        val q = uri.rawQuery ?: return emptyMap()
        if (q.isEmpty()) return emptyMap()
        return q.split("&").mapNotNull { part ->
            val idx = part.indexOf('=')
            if (idx < 0) null else part.substring(0, idx) to ShardUtils.decodeURIComponent(part.substring(idx + 1))
        }.toMap()
    }

    /** 3.5.49 item 21: the spellings a link uses for a boolean flag. */
    fun boolOf(value: String?): Boolean? = ShardUtils.boolOf(value)

    fun getItemFormQuery(config: ShardProfile, qp: Map<String, String>) {
        // 3.5.44: the link's type may be an alias (splithttp, raw); the profile
        // stores the transport it means, so the builder and the editor see one name.
        config.network = ShardNetwork.fromString(qp["type"] ?: ShardNetwork.TCP)
        config.headerType = qp["headerType"]
        config.host = qp["host"]
        config.path = qp["path"]
        config.seed = qp["seed"]
        config.kcpMtu = shardNumber(qp["mtu"], "mtu", config)
        config.kcpTti = shardNumber(qp["tti"], "tti", config)
        config.quicSecurity = qp["quicSecurity"]
        config.quicKey = qp["key"]
        config.packetEncoding = qp["packetEncoding"]
        // 3.5.46: `mode` is ONE link key that two networks read with different
        // meanings — gRPC's multiMode and XHTTP's mode — so the parser used to
        // fill both profile fields from it and a save wrote whichever came
        // first back into the same key, losing the other network's value.
        // Read it for the network the link names, and read the other one from
        // its own key (V2Configs.toLink writes grpcMode / xhttpMode).
        config.mode = if (config.network == ShardNetwork.XHTTP) qp["grpcMode"] else qp["mode"]
        config.serviceName = qp["serviceName"]
        config.authority = qp["authority"]
        config.xhttpMode = if (config.network == ShardNetwork.XHTTP) qp["mode"] else qp["xhttpMode"]
        config.xhttpExtra = qp["extra"]
        config.finalMask = qp["fm"]
        config.dialMode = qp["dialMode"]
        config.targetStrategy = qp["targetStrategy"] ?: qp["ts"]
        config.tcpUserTimeout = shardNumber(qp["tut"], "tut", config)?.takeIf { it > 0 }
        // 3.5.50 item 10: "none" is no security; an unknown word is kept as it
        // came so connect can refuse it by name instead of silently dropping it.
        val rawSecurity = qp["security"]?.trim()?.takeIf { it.isNotEmpty() }
        config.security = when {
            rawSecurity == null -> null
            rawSecurity.equals("none", true) -> null
            rawSecurity.equals("tls", true) -> "tls"
            rawSecurity.equals("reality", true) -> "reality"
            else -> rawSecurity
        }
        val allowKeys = arrayOf("insecure", "allowInsecure", "allow_insecure")
        config.insecure = when {
            allowKeys.any { boolOf(qp[it]) == true } -> true
            allowKeys.any { boolOf(qp[it]) == false } -> false
            else -> false
        }
        config.sni = qp["sni"]
        config.fingerPrint = qp["fp"]
        config.alpn = qp["alpn"]
        config.cipherSuites = qp["cs"]
        config.curvePreferences = qp["cp"]
        config.enableSessionResumption = boolOf(qp["esr"]) == true
        config.echConfigList = qp["ech"]
        config.echOutbound = qp["echOutbound"]
        config.verifyPeerCertByName = qp["vcn"]
        config.pinnedCA256 = qp["pcs"]
        config.publicKey = qp["pbk"]
        config.shortId = qp["sid"]
        config.spiderX = qp["spx"]
        config.mldsa65Verify = qp["pqv"]
        config.flow = qp["flow"]
        // 3.5.42: the reference editor's own fields (the reference keeps them in
        // its profile store; our store is the link, so they travel as their own
        // query keys — the same names the profile uses).
        config.browserDialerMode = qp["browserDialer"]?.takeIf { it.isNotBlank() }
        // 3.5.58 item 1: the editor's memory for the networks that are not the
        // active one (V2Configs.toLink writes netMemo).
        config.netMemo = qp["netMemo"]?.takeIf { it.isNotBlank() }
        config.xdriveService = qp["xdriveService"]?.takeIf { it.isNotBlank() }
        config.xdriveSecrets = qp["xdriveSecrets"]?.takeIf { it.isNotBlank() }
        config.xdriveExtra = qp["xdriveExtra"]?.takeIf { it.isNotBlank() }
        // 3.5.52: mux — the reference keeps these six on the profile
        // (PattNG ProfileItem.kt:24-29) and its links carry none; our store is
        // the link, so they travel as their own query keys under the profile's
        // own field names (the same rule the xdrive fields above follow).
        config.muxEnabled = boolOf(qp["mux"])
        config.muxMaxInnerConns = shardNumber(qp["muxMaxInnerConns"], "muxMaxInnerConns", config)
        config.muxXudpMaxInnerConns = shardNumber(qp["muxXudpMaxInnerConns"], "muxXudpMaxInnerConns", config)
        config.muxXudpProxyUDP443 = qp["muxXudpProxyUDP443"]?.takeIf { it.isNotBlank() }
        config.muxMaxReuseTimes = shardNumber(qp["muxMaxReuseTimes"], "muxMaxReuseTimes", config)
        config.muxXudpMaxReuseTimes = shardNumber(qp["muxXudpMaxReuseTimes"], "muxXudpMaxReuseTimes", config)
    }

    companion object {
        val BASE_QUERY_KEYS: Set<String> = setOf(
            "type", "headerType", "host", "path", "seed", "mtu", "tti", "quicSecurity", "key",
            "packetEncoding", "mode", "grpcMode", "serviceName", "authority", "xhttpMode", "extra",
            "fm", "dialMode", "tut", "targetStrategy", "ts", "security", "sni", "fp", "alpn", "cs",
            "cp", "esr", "ech", "echOutbound", "vcn", "pcs", "pbk", "sid", "spx", "pqv", "flow",
            "browserDialer", "xdriveService", "xdriveSecrets", "xdriveExtra",
            // 3.5.58 item 1: the editor's memory for the other networks.
            "netMemo",
            "mux", "muxMaxInnerConns", "muxXudpMaxInnerConns", "muxXudpProxyUDP443",
            "muxMaxReuseTimes", "muxXudpMaxReuseTimes",
            "insecure", "allowInsecure", "allow_insecure",
        )
    }
}
