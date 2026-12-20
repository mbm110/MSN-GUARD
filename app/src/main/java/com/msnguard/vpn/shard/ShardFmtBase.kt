package com.msnguard.vpn.shard

import java.net.URI

internal open class ShardFmtBase {
    fun getQueryParam(uri: URI): Map<String, String> {
        val q = uri.rawQuery ?: return emptyMap()
        if (q.isEmpty()) return emptyMap()
        return q.split("&").mapNotNull { part ->
            val idx = part.indexOf('=')
            if (idx < 0) null else part.substring(0, idx) to ShardUtils.decodeURIComponent(part.substring(idx + 1))
        }.toMap()
    }

    fun getItemFormQuery(config: ShardProfile, qp: Map<String, String>) {
        // 3.5.44: the link's type may be an alias (splithttp, raw); the profile
        // stores the transport it means, so the builder and the editor see one name.
        config.network = ShardNetwork.fromString(qp["type"] ?: ShardNetwork.TCP)
        config.headerType = qp["headerType"]
        config.host = qp["host"]
        config.path = qp["path"]
        config.seed = qp["seed"]
        config.kcpMtu = qp["mtu"]?.toIntOrNull()
        config.kcpTti = qp["tti"]?.toIntOrNull()
        config.quicSecurity = qp["quicSecurity"]
        config.quicKey = qp["key"]
        config.packetEncoding = qp["packetEncoding"]
        config.mode = qp["mode"]
        config.serviceName = qp["serviceName"]
        config.authority = qp["authority"]
        config.xhttpMode = qp["mode"]
        config.xhttpExtra = qp["extra"]
        config.finalMask = qp["fm"]
        config.dialMode = qp["dialMode"]
        config.targetStrategy = qp["targetStrategy"] ?: qp["ts"]
        config.tcpUserTimeout = ShardTcpUserTimeout.parse(qp["tut"])
        config.security = qp["security"]
        if (config.security != "tls" && config.security != "reality") config.security = null
        val allowKeys = arrayOf("insecure", "allowInsecure", "allow_insecure")
        config.insecure = when {
            allowKeys.any { qp[it] == "1" } -> true
            allowKeys.any { qp[it] == "0" } -> false
            else -> false
        }
        config.sni = qp["sni"]
        config.fingerPrint = qp["fp"]
        config.alpn = qp["alpn"]
        config.cipherSuites = qp["cs"]
        config.curvePreferences = qp["cp"]
        config.enableSessionResumption = qp["esr"] == "1"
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
        config.xdriveService = qp["xdriveService"]?.takeIf { it.isNotBlank() }
        config.xdriveSecrets = qp["xdriveSecrets"]?.takeIf { it.isNotBlank() }
        config.xdriveExtra = qp["xdriveExtra"]?.takeIf { it.isNotBlank() }
    }
}
