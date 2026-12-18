package com.msnguard.vpn.shard

import org.json.JSONArray
import org.json.JSONObject

/**
 * Renders the xray outbound for one profile, in the shape the pinned core
 * (flat settings, per-outbound multiplex) accepts.
 *
 * The core refuses a legacy `settings.vnext` / `settings.servers` envelope with
 * "… has been removed", and one rejected outbound takes the whole batch down
 * with it, so every protocol here is written flat: `address`, `port` and the
 * credential directly in `settings`.
 */
internal object ShardOutboundBuilder {

    /** Keys the pinned core rejects outright, with the reason it gives. */
    class Unsupported(message: String) : Exception(message)

    fun outbound(profile: ShardProfile, tag: String): JSONObject {
        val settings = flatSettings(profile)
        val stream = JSONObject()
        val sni = populateTransportSettings(stream, profile)
        populateTlsSettings(stream, profile, sni)
        applySockopt(stream, profile)
        val out = JSONObject().apply {
            put("tag", tag)
            put("protocol", protoName(profile))
            put("settings", settings)
            put("streamSettings", stream)
        }
        profile.targetStrategy?.trim()?.takeIf { it.isNotEmpty() }?.let { out.put("targetStrategy", it) }
        return out
    }

    /**
     * What could not be carried into the outbound for this profile, in words.
     *
     * Every entry is a parameter the link asked for that the pinned core has no
     * equivalent for. Callers log these per node so a dropped parameter is never
     * silent.
     */
    fun notes(p: ShardProfile): List<String> {
        val out = ArrayList<String>()
        if (p.insecure == true && p.pinnedCA256.isNullOrBlank()) {
            out.add("insecure: the core removed allowInsecure; verification stays on (use pcs/vcn)")
        }
        if (p.configType == ShardType.VMESS && (p.alterId ?: 0) != 0) {
            out.add("aid=${p.alterId}: the core's VMess has no alterId; ignored")
        }
        val net = p.network?.lowercase().orEmpty()
        if (net == "h2" || net == "http" || net == "quic") {
            out.add("network=$net: the core removed the HTTP/QUIC transports")
        }
        if (!p.quicSecurity.isNullOrBlank() || !p.quicKey.isNullOrBlank()) {
            out.add("quicSecurity/quicKey: belong to the QUIC transport, which the core removed; ignored")
        }
        if (!p.packetEncoding.isNullOrBlank()) {
            // The pinned core (be084ade) has no packetEncoding field — its
            // outbound configs are `settings` only, and UDP framing is chosen
            // by settings.multiplex.xudpMaxInnerConns, which we write as 16 for
            // vless/vmess (ShardConfigs.muxFor). So the link's value cannot be
            // carried and changes nothing; say so instead of dropping it.
            out.add(
                "packetEncoding=${p.packetEncoding}: the pinned core has no such field; " +
                    "UDP is carried by settings.multiplex (xudpMaxInnerConns=16), so the link's value is ignored"
            )
        }
        return out
    }

    // ---- settings (flat) ----

    private fun flatSettings(p: ShardProfile): JSONObject = JSONObject().apply {
        put("address", p.server.orEmpty())
        when (p.configType) {
            ShardType.VLESS -> {
                put("port", port(p, 443))
                put("id", p.password.orEmpty())
                put("encryption", p.method?.takeIf { it.isNotBlank() } ?: "none")
                if (!p.flow.isNullOrBlank()) put("flow", p.flow)
            }
            ShardType.VMESS -> {
                put("port", port(p, 443))
                put("id", p.password.orEmpty())
                put("security", p.method?.takeIf { it.isNotBlank() } ?: "auto")
            }
            ShardType.TROJAN -> {
                put("port", port(p, 443))
                put("password", p.password.orEmpty())
                if (!p.flow.isNullOrBlank()) put("flow", p.flow)
            }
            ShardType.SHADOWSOCKS -> {
                put("port", port(p, 443))
                put("method", p.method.orEmpty())
                put("password", p.password.orEmpty())
            }
            ShardType.SOCKS -> {
                put("port", port(p, 1080))
                if (!p.username.isNullOrEmpty()) {
                    put("user", p.username)
                    put("pass", p.password.orEmpty())
                }
            }
            ShardType.HYSTERIA2 -> {
                put("port", port(p, 443))
                put("version", 2)
            }
            else -> put("port", port(p, 443))
        }
    }

    private fun port(p: ShardProfile, default: Int): Int = p.serverPort?.toIntOrNull() ?: default

    private fun protoName(p: ShardProfile): String = when (p.configType) {
        ShardType.VLESS -> "vless"; ShardType.VMESS -> "vmess"; ShardType.TROJAN -> "trojan"
        ShardType.SHADOWSOCKS -> "shadowsocks"
        ShardType.SOCKS -> "socks"; ShardType.HYSTERIA2 -> "hysteria"; else -> p.configType.name.lowercase()
    }

    // ---- transport ----

    fun populateTransportSettings(stream: JSONObject, p: ShardProfile): String? {
        val net = p.network?.lowercase().orEmpty().ifEmpty { ShardNetwork.TCP }
        if (net == "h2" || net == "http" || net == "quic") {
            throw Unsupported("network=$net: the core removed the HTTP/QUIC transports")
        }
        stream.put("network", net)
        var sni: String? = null
        when (net) {
            ShardNetwork.TCP -> {
                val tcp = JSONObject()
                val header = JSONObject()
                if (p.headerType == "http") {
                    header.put("type", "http")
                    val req = JSONObject()
                    req.put("version", "1.1"); req.put("method", "GET")
                    val headers = JSONObject()
                    headers.put("User-Agent", JSONArray().put("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36"))
                    headers.put("Accept-Encoding", JSONArray().put("gzip, deflate"))
                    headers.put("Connection", JSONArray().put("keep-alive"))
                    headers.put("Pragma", "no-cache")
                    val hosts = p.host.orEmpty().split(",").map { it.trim() }.filter { it.isNotEmpty() }
                    if (hosts.isNotEmpty()) headers.put("Host", JSONArray().apply { hosts.forEach { put(it) } })
                    req.put("headers", headers)
                    val paths = p.path.orEmpty().split(",").map { it.trim() }.filter { it.isNotEmpty() }.ifEmpty { listOf("/") }
                    req.put("path", JSONArray().apply { paths.forEach { put(it) } })
                    header.put("request", req)
                    sni = hosts.firstOrNull()
                } else {
                    header.put("type", "none"); sni = p.host
                }
                tcp.put("header", header)
                stream.put("tcpSettings", tcp)
            }
            ShardNetwork.WS -> {
                stream.put("wsSettings", JSONObject().apply { put("host", p.host.orEmpty()); put("path", p.path ?: "/") })
                sni = p.host
            }
            ShardNetwork.HTTP_UPGRADE -> {
                stream.put("httpupgradeSettings", JSONObject().apply { put("host", p.host.orEmpty()); put("path", p.path ?: "/") })
                sni = p.host
            }
            ShardNetwork.XHTTP -> {
                val x = JSONObject().apply {
                    put("host", p.host.orEmpty()); put("path", p.path ?: "/")
                    if (!p.xhttpMode.isNullOrBlank()) put("mode", p.xhttpMode)
                    if (!p.xhttpExtra.isNullOrBlank()) try { put("extra", JSONObject(p.xhttpExtra)) } catch (_: Exception) {}
                }
                stream.put("xhttpSettings", x); sni = p.host
            }
            ShardNetwork.GRPC -> {
                stream.put("grpcSettings", JSONObject().apply {
                    put("multiMode", p.mode == "multi")
                    put("serviceName", p.serviceName.orEmpty())
                    put("authority", p.authority.orEmpty())
                    put("idle_timeout", 60); put("health_check_timeout", 20)
                })
                sni = p.authority
            }
            ShardNetwork.KCP -> {
                val k = JSONObject().apply {
                    p.kcpMtu?.let { put("mtu", it) }
                    p.kcpTti?.let { put("tti", it) }
                    if (!p.seed.isNullOrBlank()) put("seed", p.seed)
                    val header = JSONObject().put("type", p.headerType ?: "none")
                    if (p.headerType == "dns") {
                        header.put("domain", p.host.orEmpty())
                        p.path?.takeIf { it.isNotBlank() }?.let { header.put("path", it) }
                    }
                    put("header", header)
                }
                stream.put("kcpSettings", k)
            }
            ShardNetwork.HYSTERIA -> {
                stream.put("hysteriaSettings", JSONObject().apply { put("version", 2); put("auth", p.password.orEmpty()) })
            }
        }
        // finalmask is copied verbatim: the publisher's masks are numerically
        // interlocked with cipherSuites and fingerprint (see ShardConfigs doc).
        p.finalMask?.takeIf { it.isNotBlank() }?.let { fm ->
            try { stream.put("finalmask", JSONObject(fm)) } catch (_: Exception) {}
        }
        return sni
    }

    private fun alpnProtocols(alpn: String?): List<String> =
        alpn?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()

    // ---- sockopt (dialMode, tcpUserTimeout) ----

    private fun applySockopt(stream: JSONObject, p: ShardProfile) {
        val sock = JSONObject()
        p.dialMode?.trim()?.takeIf { it.isNotEmpty() }?.let { sock.put("dialMode", it) }
        ShardTcpUserTimeout.valueOf(p)?.let { sock.put("tcpUserTimeout", it) }
        if (sock.length() > 0) stream.put("sockopt", sock)
    }

    // ---- TLS / Reality ----

    fun populateTlsSettings(stream: JSONObject, p: ShardProfile, sniExt: String?) {
        val sec = p.security.orEmpty()
        val sni = if (p.sni.isNullOrEmpty()) {
            when {
                !sniExt.isNullOrEmpty() && ShardUtils.isDomainName(sniExt) -> sniExt
                !p.server.isNullOrEmpty() && ShardUtils.isDomainName(p.server) -> p.server
                else -> sniExt
            }
        } else p.sni

        stream.put("security", sec.ifEmpty { null } ?: return)
        if (sec != "tls" && sec != "reality") return

        val tls = JSONObject().apply {
            // allowInsecure is gone from the core (it refuses the config); the
            // replacement it names is pinnedPeerCertSha256 / verifyPeerCertByName.
            if (!sni.isNullOrBlank()) put("serverName", sni)
            if (!p.fingerPrint.isNullOrBlank()) put("fingerprint", p.fingerPrint)
            val alpnList = alpnProtocols(p.alpn)
            if (alpnList.isNotEmpty()) put("alpn", JSONArray().apply { alpnList.forEach { put(it) } })
            if (!p.cipherSuites.isNullOrBlank()) put("cipherSuites", p.cipherSuites)
            val curves = alpnProtocols(p.curvePreferences)
            if (curves.isNotEmpty()) put("curvePreferences", JSONArray().apply { curves.forEach { put(it) } })
            if (p.enableSessionResumption == true) put("enableSessionResumption", true)
            if (!p.echConfigList.isNullOrBlank()) put("echConfigList", p.echConfigList)
            if (!p.verifyPeerCertByName.isNullOrBlank()) put("verifyPeerCertByName", p.verifyPeerCertByName)
            if (!p.pinnedCA256.isNullOrBlank()) put("pinnedPeerCertSha256", p.pinnedCA256)
            if (!p.publicKey.isNullOrBlank()) put("publicKey", p.publicKey)
            if (!p.shortId.isNullOrBlank()) put("shortId", p.shortId)
            if (!p.spiderX.isNullOrBlank()) put("spiderX", p.spiderX)
            if (!p.mldsa65Verify.isNullOrBlank()) put("mldsa65Verify", p.mldsa65Verify)
        }
        if (sec == "tls") {
            if (!p.echOutbound.isNullOrBlank()) tls.put("echOutbound", p.echOutbound)
            stream.put("tlsSettings", tls)
        } else {
            stream.put("realitySettings", tls)
        }
    }

    /**
     * Per-outbound multiplex in the shape the pinned core reads
     * (`settings.multiplex`); the outbound-level `mux` object is ignored.
     *
     * @param maxInnerConns streams per inner connection (plain TCP flows)
     * @param xudpMaxInnerConns the same for XUDP flows (UDP needs its own pool,
     *   or DNS over the node does not resolve — see ShardConfigs.muxFor)
     * @param xudpProxyUDP443 "skip" sends UDP/443 down the plain path instead of
     *   dropping it; the core's default is "reject".
     */
    fun multiplex(maxInnerConns: Int, xudpMaxInnerConns: Int, xudpProxyUDP443: String): JSONObject =
        JSONObject().apply {
            put("maxInnerConns", maxInnerConns)
            put("xudpMaxInnerConns", xudpMaxInnerConns)
            put("xudpProxyUDP443", xudpProxyUDP443)
        }
}
