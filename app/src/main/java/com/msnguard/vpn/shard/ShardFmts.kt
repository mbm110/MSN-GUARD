package com.msnguard.vpn.shard

import java.net.URI

internal object VlessFmt : ShardFmtBase() {
    override val queryKeys: Set<String> get() = BASE_QUERY_KEYS + "encryption"

    fun parse(str: String): ShardProfile? = try {
        val config = ShardProfile.create(ShardType.VLESS)
        val uri = URI(ShardUtils.fixIllegalUrl(str))
        // A VLESS link may omit the optional query (encryption defaults to none).
        // Still require a dialable authority rather than importing an empty node.
        if (ShardUtils.idnHost(uri).isEmpty() || uri.port !in 1..65535) return null
        val qp = getQueryParam(uri)
        config.remarks = ShardUtils.decodeURIComponent(uri.fragment.orEmpty()).let { if (it.isEmpty()) "none" else it }
        config.server = ShardUtils.idnHost(uri)
        config.serverPort = uri.port.toString()
        config.password = uri.userInfo
        config.method = qp["encryption"] ?: "none"
        getItemFormQuery(config, qp)
        config
    } catch (_: Exception) { null }
}

internal object TrojanFmt : ShardFmtBase() {
    override val queryKeys: Set<String> get() = BASE_QUERY_KEYS

    // 3.5.44: nullable, like the other parsers, so a port outside 1..65535 is
    // refused at import instead of reaching the outbound.
    fun parse(str: String): ShardProfile? = try {
        val uri = URI(ShardUtils.fixIllegalUrl(str))
        if (ShardUtils.idnHost(uri).isEmpty() || uri.port !in 1..65535) return null
        ShardProfile.create(ShardType.TROJAN).apply {
            remarks = ShardUtils.decodeURIComponent(uri.fragment.orEmpty()).let { if (it.isEmpty()) "none" else it }
            server = ShardUtils.idnHost(uri)
            serverPort = uri.port.toString()
            password = uri.userInfo
            // 3.5.49 item 15: a link with no query parses through the same
            // query defaults, so the first save writes back the very profile
            // the link imported (tcp, tls, insecure=false, esr=false) instead
            // of adding fields the link never carried.
            val qp = getQueryParam(uri)
            getItemFormQuery(this, qp)
            security = qp["security"] ?: "tls"
        }
    } catch (_: Exception) { null }
}

internal object ShadowsocksFmt : ShardFmtBase() {
    override val queryKeys: Set<String> get() = BASE_QUERY_KEYS + "plugin"

    fun parse(str: String): ShardProfile? = parseSip002(str) ?: parseLegacy(str)

    private fun parseSip002(str: String): ShardProfile? = try {
        val uri = URI(ShardUtils.fixIllegalUrl(str))
        if (ShardUtils.idnHost(uri).isEmpty() || uri.port !in 1..65535 || uri.userInfo.isNullOrEmpty()) return null
        val config = ShardProfile.create(ShardType.SHADOWSOCKS)
        config.remarks = ShardUtils.decodeURIComponent(uri.fragment.orEmpty()).let { if (it.isEmpty()) "none" else it }
        config.server = ShardUtils.idnHost(uri)
        config.serverPort = uri.port.toString()
        val parts = if (uri.userInfo.contains(":")) uri.userInfo.split(":", limit = 2)
                    else ShardUtils.decode(uri.userInfo).split(":", limit = 2)
        if (parts.size == 2) { config.method = parts[0]; config.password = parts[1] }
        // 3.5.49 item 15: the shared query defaults apply with or without a
        // query, so a simple link cannot change on its first save (and its
        // saved form stays the same duplicate identity).
        val qp = getQueryParam(uri)
        // 3.5.44: the link is this app's store, so the shared query
        // (type, security, fm, dialMode, tut, targetStrategy…) is read back
        // before the plugin's obfs=http shape is laid over it, as the
        // reference lays its editor values over the same fields.
        getItemFormQuery(config, qp)
        // 3.5.49 item 21: the plugin travels with the profile so notes() can name
        // a form this build does not read (only the reference's obfs=http is).
        config.ssPlugin = qp["plugin"]?.takeIf { it.isNotBlank() }
        if (qp["plugin"]?.contains("obfs=http") == true) {
            val pairs = HashMap<String, String>()
            for (p in qp["plugin"]?.split(";") ?: emptyList()) {
                val kv = p.split("=", limit = 2); if (kv.size == 2) pairs[kv[0]] = kv[1]
            }
            config.network = ShardNetwork.TCP
            config.headerType = "http"
            config.host = pairs["obfs-host"]
            config.path = pairs["path"]
        }
        config
    } catch (_: Exception) { null }

    private fun parseLegacy(str: String): ShardProfile? = try {
        val config = ShardProfile.create(ShardType.SHADOWSOCKS)
        var r = str.removePrefix(ShardType.SHADOWSOCKS.scheme)
        val hi = r.indexOf("#")
        if (hi > 0) { try { config.remarks = ShardUtils.decodeURIComponent(r.substring(hi + 1)) } catch (_: Exception) {}; r = r.substring(0, hi) }
        val atIdx = r.indexOf("@")
        r = if (atIdx > 0) ShardUtils.decode(r.substring(0, atIdx)) + r.substring(atIdx) else ShardUtils.decode(r)
        val m = Regex("^(.+?):(.*)@(.+?):(\\d+)/?$").matchEntire(r) ?: return null
        config.server = m.groupValues[3].removeSurrounding("[", "]")
        config.serverPort = m.groupValues[4]
        config.password = m.groupValues[2]
        config.method = m.groupValues[1].lowercase()
        // 3.5.49 item 15: the query defaults apply to the legacy form too — it
        // carries no query, and the saved SIP002 link always spells them out.
        getItemFormQuery(config, emptyMap())
        config
    } catch (_: Exception) { null }
}

internal object SocksFmt : ShardFmtBase() {
    override val queryKeys: Set<String> get() = BASE_QUERY_KEYS

    fun parse(str: String): ShardProfile? = try {
        val uri = URI(ShardUtils.fixIllegalUrl(str))
        if (ShardUtils.idnHost(uri).isEmpty() || uri.port !in 1..65535) return null
        val c = ShardProfile.create(ShardType.SOCKS)
        // 3.5.49 item 21: keep the scheme's version (socks4:// vs socks5://) so a
        // save writes the same scheme back; the builder names the core's limit.
        c.socksVersion = if (str.trim().startsWith("socks4://", true)) 4 else 5
        c.remarks = ShardUtils.decodeURIComponent(uri.fragment.orEmpty()).let { if (it.isEmpty()) "none" else it }
        c.server = ShardUtils.idnHost(uri)
        c.serverPort = uri.port.toString()
        if (!uri.userInfo.isNullOrEmpty()) {
            val parts = if (uri.userInfo.contains(":")) uri.userInfo.split(":", limit = 2)
                        else ShardUtils.decode(uri.userInfo).split(":", limit = 2)
            // 3.5.44: ":password" (a password without a username, as toLink
            // writes it) keeps the password instead of being dropped.
            if (parts.size == 2) { c.username = parts[0]; c.password = parts[1] }
        }
        // 3.5.44: the reference's SocksFmt.parse reads no query because its
        // profile lives in its store; here the link IS the store, so the shared
        // query (dialMode, fm, tut, targetStrategy, the rest) must be read back.
        // 3.5.49 item 15: defaults apply with or without a query.
        getItemFormQuery(c, getQueryParam(uri))
        c
    } catch (_: Exception) { null }
}

/**
 * hysteria2:// and hy2:// links — the two the reference reads.
 *
 * The authority may carry the official multi-port form (`host:443,5000-6000`);
 * java.net.URI answers host=null / port=-1 for that, so the host and the port
 * list are split out here and the URI is rebuilt around the first port.
 *
 * Every parameter the reference reads from such a link is carried: obfs,
 * obfs-password, minPacketSize/maxPacketSize (gecko), mport, hop-interval and
 * up/down. ShardOutboundBuilder writes them as the finalmask udp masks
 * (salamander / udphop) and the quicParams brutal fields.
 */
internal object Hysteria2Fmt : ShardFmtBase() {
    override val queryKeys: Set<String> get() = BASE_QUERY_KEYS + setOf(
        "obfs", "obfs-password", "minPacketSize", "maxPacketSize", "mport", "hop-interval",
        "up", "down", "upmbps", "downmbps", "pinSHA256",
    )

    private val PORT_SPEC = Regex("^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$")

    private data class HostPorts(val host: String, val mainPort: Int, val hopPorts: String?) {
        val hostUri: String get() = if (host.contains(":")) "[$host]" else host
    }

    fun parse(str: String): ShardProfile? = try {
        val fixed = ShardUtils.fixIllegalUrl(str)
        val scheme = fixed.substringBefore("://") + "://"
        val body = fixed.substringAfter("://")
        val cut = body.indexOfFirst { it == '/' || it == '?' || it == '#' }
        val authority = if (cut < 0) body else body.substring(0, cut)
        val tail = if (cut < 0) "" else body.substring(cut)
        val at = authority.lastIndexOf('@')
        val userinfo = if (at >= 0) authority.substring(0, at + 1) else ""
        val hp = splitHostPorts(if (at >= 0) authority.substring(at + 1) else authority) ?: return null
        val uri = URI(scheme + userinfo + hp.hostUri + ":" + hp.mainPort + tail)
        ShardProfile.create(ShardType.HYSTERIA2).apply {
            remarks = ShardUtils.decodeURIComponent(uri.fragment.orEmpty()).let { if (it.isEmpty()) "none" else it }
            server = hp.host
            serverPort = hp.mainPort.toString()
            password = uri.userInfo
            security = "tls"
            network = ShardNetwork.HYSTERIA
            portHopping = hp.hopPorts
            // 3.5.49 item 15: parse the query defaults even when the link has
            // none, so the first save keeps the imported profile.
            val qp = getQueryParam(uri)
            getItemFormQuery(this, qp)
            // getItemFormQuery sets network from `type` (default tcp); a
            // hysteria2 link is always the hysteria transport.
            network = ShardNetwork.HYSTERIA
            security = qp["security"] ?: "tls"
            if (qp.isNotEmpty()) {
                val rawObfs = qp["obfs"]?.trim()?.nullIfBlank()
                // 3.5.51 piece two, fix 2 (the user's decision): an explicit
                // negation is kept as written, with its password — so the link
                // reads back the way it was saved, and the next connect says what
                // became of them. (The reference drops both here,
                // Hysteria2Fmt.kt:37; this app keeps them on purpose.)
                obfs = rawObfs
                obfsPassword = qp["obfs-password"]?.trim()?.nullIfBlank()
                minPacketSize = qp["minPacketSize"]?.trim()?.nullIfBlank()
                maxPacketSize = qp["maxPacketSize"]?.trim()?.nullIfBlank()
                if (obfs.equals("gecko", ignoreCase = true)) {
                    // the reference fills these in when the link leaves them out
                    if (minPacketSize.isNullOrBlank()) minPacketSize = "512"
                    if (maxPacketSize.isNullOrBlank()) maxPacketSize = "1200"
                }
                portHopping = qp["mport"]?.trim()?.nullIfBlank() ?: hp.hopPorts
                portHoppingInterval = qp["hop-interval"]?.trim()?.nullIfBlank()
                bandwidthUp = (qp["up"] ?: qp["upmbps"])?.trim()?.nullIfBlank()
                bandwidthDown = (qp["down"] ?: qp["downmbps"])?.trim()?.nullIfBlank()
                // 3.5.44: pinSHA256 is the reference's key; pcs (set by
                // getItemFormQuery) stays accepted for links saved before it.
                pinnedCA256 = qp["pinSHA256"]?.trim()?.nullIfBlank() ?: pinnedCA256
            }
        }
    } catch (_: Exception) { null }

    private fun splitHostPorts(hostPort: String): HostPorts? {
        var host: String
        var portSpec: String? = null
        if (hostPort.startsWith("[")) {
            val close = hostPort.indexOf(']')
            if (close < 0) return null
            host = hostPort.substring(1, close)
            val rest = hostPort.substring(close + 1)
            if (rest.startsWith(":")) portSpec = rest.substring(1) else if (rest.isNotEmpty()) return null
        } else {
            val colon = hostPort.lastIndexOf(':')
            if (colon < 0) {
                host = hostPort
            } else if (hostPort.indexOf(':') == colon) {
                host = hostPort.substring(0, colon)
                portSpec = hostPort.substring(colon + 1)
            } else {
                host = hostPort // bare IPv6 literal, no port
            }
        }
        if (host.isEmpty()) return null
        if (portSpec.isNullOrEmpty()) return HostPorts(host, 443, null)
        if (!PORT_SPEC.matches(portSpec)) return null
        val main = portSpec.substringBefore(',').substringBefore('-').toIntOrNull() ?: return null
        if (main !in 1..65535) return null
        val hop = if (portSpec.contains(',') || portSpec.contains('-')) portSpec else null
        return HostPorts(host, main, hop)
    }
}

/** vmess://base64(JSON) — the classic V2RayN share link. Query-style vmess
 *  (uuid@host:port?...) is rare and rejected rather than half-parsed. */
internal object VmessFmt {
    fun parse(str: String): ShardProfile? = try {
        val payload = str.trim().removePrefix("vmess://").substringBefore('#')
        val jsonText = ShardUtils.decode(payload)
        if (!jsonText.startsWith("{")) return null  // not base64-JSON → unsupported
        val j = org.json.JSONObject(jsonText)
        val srv = j.optString("add").trim()
        val portNum = j.optString("port").trim().toIntOrNull() ?: return null
        if (srv.isEmpty() || j.optString("id").isBlank()) return null
        val net = ShardNetwork.fromString(j.optString("net").ifEmpty { "tcp" })
        val tlsFlag = j.optString("tls").trim().lowercase()
        fun s(k: String): String? = j.optString(k).takeIf { it.isNotBlank() }
        ShardProfile.create(ShardType.VMESS).apply {
            remarks = j.optString("ps").ifEmpty { "none" }
            server = srv
            serverPort = portNum.toString()
            password = j.optString("id")
            alterId = j.optString("aid").toIntOrNull() ?: 0
            method = j.optString("scy").ifEmpty { "auto" }
            network = net
            // 3.5.46: the classic JSON's host/path carry the ACTIVE network's
            // values. They are read into that network's own field, not copied
            // into the generic host/path: a gRPC authority or a KCP seed used to
            // land in host/path too, so switching the network in the editor
            // showed (and saved) the other network's value there. gRPC has no
            // generic host/path and KCP keeps only its host (its path is the
            // seed), as the builder reads neither of the others.
            when (net) {
                ShardNetwork.KCP -> {
                    headerType = s("type")
                    seed = s("path")
                    host = s("host")
                }
                ShardNetwork.GRPC -> {
                    mode = s("type")
                    serviceName = s("path")
                    authority = s("host")
                }
                else -> {
                    headerType = s("type")
                    host = s("host")
                    path = s("path")
                }
            }
            // 3.5.43: the keys this build writes beyond the classic JSON
            // (V2Configs.vmessJson), so a saved config reopens whole.
            if (mode == null) mode = s("mode")
            xhttpMode = s("xhttpMode")
            if (serviceName == null) serviceName = s("serviceName")
            if (authority == null) authority = s("authority")
            if (seed == null) seed = s("seed")
            kcpMtu = shardNumber(s("mtu"), "mtu", this)
            kcpTti = shardNumber(s("tti"), "tti", this)
            xhttpExtra = s("extra")
            xdriveService = s("xdriveService")
            xdriveSecrets = s("xdriveSecrets")
            xdriveExtra = s("xdriveExtra")
            browserDialerMode = s("browserDialer")
            // 3.5.58 item 1: the editor's memory for the other networks.
            netMemo = s("netMemo")
            targetStrategy = s("targetStrategy")
            quicSecurity = s("quicSecurity")
            quicKey = s("key")
            packetEncoding = s("packetEncoding")
            security = when (tlsFlag) {
                "tls" -> "tls"
                "reality" -> "reality"
                else -> ""
            }
            sni = s("sni")
            fingerPrint = s("fp")
            alpn = s("alpn")
            cipherSuites = s("cs")
            curvePreferences = s("cp")
            // 3.5.49 item 21: a JSON boolean (true/false) and the common
            // spellings read like "1"/"0".
            enableSessionResumption = ShardUtils.boolOf(j.optString("esr")) == true
            insecure = when (ShardUtils.boolOf(j.optString("insecure"))) {
                true -> true
                // 3.5.46: absent reads false — the reference's own default
                // (ProfileItem.insecure: Boolean = false) and what every other
                // parser's getItemFormQuery stores; the editor's switch off then
                // writes the same false back, so the first save keeps the value.
                else -> false
            }
            verifyPeerCertByName = s("vcn")
            pinnedCA256 = s("pcs")
            echConfigList = s("ech")
            echOutbound = s("echOutbound")
            finalMask = s("fm")
            dialMode = s("dialMode")
            tcpUserTimeout = shardNumber(j.optString("tut"), "tut", this)?.takeIf { it > 0 }
            publicKey = s("pbk")
            shortId = s("sid")
            spiderX = s("spx")
            mldsa65Verify = s("pqv")
            // 3.5.52: mux — the reference keeps it on the profile only
            // (PattNG ProfileItem.kt:24-29); our store is the link, so the
            // same six fields travel under their own names.
            muxEnabled = ShardUtils.boolOf(j.optString("mux"))
            muxMaxInnerConns = shardNumber(s("muxMaxInnerConns"), "muxMaxInnerConns", this)
            muxXudpMaxInnerConns = shardNumber(s("muxXudpMaxInnerConns"), "muxXudpMaxInnerConns", this)
            muxXudpProxyUDP443 = s("muxXudpProxyUDP443")
            muxMaxReuseTimes = shardNumber(s("muxMaxReuseTimes"), "muxMaxReuseTimes", this)
            muxXudpMaxReuseTimes = shardNumber(s("muxXudpMaxReuseTimes"), "muxXudpMaxReuseTimes", this)
        }
    } catch (_: Exception) { null }

    /** 3.5.46: every top-level JSON key [parse] reads (V2Configs.unkeptKeys). */
    val JSON_KEYS: Set<String> = setOf(
        "v", "ps", "add", "port", "id", "aid", "scy", "net", "type", "host", "path", "tls", "sni",
        "alpn", "fp", "cs", "cp", "esr", "insecure", "vcn", "pcs", "dialMode", "tut", "fm", "ech",
        "echOutbound", "mode", "xhttpMode", "serviceName", "authority", "seed", "mtu", "tti",
        "extra", "xdriveService", "xdriveSecrets", "xdriveExtra", "browserDialer", "targetStrategy",
        "quicSecurity", "key", "packetEncoding", "pbk", "sid", "spx", "pqv",
        // 3.5.58 item 1: the editor's memory for the other networks.
        "netMemo",
        "mux", "muxMaxInnerConns", "muxXudpMaxInnerConns", "muxXudpProxyUDP443",
        "muxMaxReuseTimes", "muxXudpMaxReuseTimes",
    )
}

/**
 * wireguard:// — the reference's own schema (WireguardFmt.parse): the userinfo
 * is the secret key, the query carries address, publickey, presharedkey, mtu,
 * dns, reserved, fm and dialMode. SHARD has no wireguard outbound, so the node
 * is kept verbatim and its refusal is stated at connect time instead of the
 * link being dropped at import.
 */
internal object WireguardFmt : ShardFmtBase() {
    // 3.5.48: only the keys this parser actually reads. The base query keys
    // (type/host/path/security/sni/…) are never read by WireguardFmt, so a
    // WireGuard link carrying them used to drop them silently on the first
    // save; with them out of this list unkeptKeys names each in the log.
    override val queryKeys: Set<String> get() = setOf(
        "publickey", "presharedkey", "address", "mtu", "dns", "reserved", "fm", "finalmask", "finalMask",
        "dialMode", "targetStrategy",
    )

    fun parse(str: String): ShardProfile? = try {
        val uri = URI(ShardUtils.fixIllegalUrl(str))
        if (uri.rawQuery.isNullOrEmpty() || ShardUtils.idnHost(uri).isEmpty() || uri.port !in 1..65535) return null
        val qp = getQueryParam(uri)
        ShardProfile.create(ShardType.WIREGUARD).apply {
            remarks = ShardUtils.decodeURIComponent(uri.fragment.orEmpty()).let { if (it.isEmpty()) "none" else it }
            server = ShardUtils.idnHost(uri)
            serverPort = uri.port.toString()
            // The reference: SecretKey = userinfo, and each key of the query in
            // its own profile field (defaults included, as WireguardFmt sets them).
            password = uri.userInfo.orEmpty()
            localAddress = qp["address"] ?: ""
            publicKey = qp["publickey"].orEmpty()
            preSharedKey = qp["presharedkey"]?.takeIf { it.isNotBlank() }
            mtu = qp["mtu"]?.takeIf { it.isNotBlank() } ?: "1420"
            remoteDNS = qp["dns"] ?: ""
            reserved = qp["reserved"] ?: "0,0,0"
            finalMask = (qp["fm"] ?: qp["finalmask"] ?: qp["finalMask"])?.takeIf { it.isNotBlank() }
            dialMode = qp["dialMode"]
            // 3.5.44: the editor offers targetStrategy for WireGuard, so the
            // link's value is read back instead of being dropped on import.
            targetStrategy = qp["targetStrategy"]?.trim()?.takeIf { it.isNotBlank() }
        }
    } catch (_: Exception) { null }
}

/**
 * masque:// — the reference's own schema (MasqueFmt.parse): the userinfo is the
 * secret key, `publickey` the peer key, `address`/`dns`/`headers` the local
 * settings; alpn defaults to h3 and only h2/h3 are accepted. The pinned core has
 * a masque outbound (proxy/masque) that this build does not build a config for,
 * so the profile is kept and its refusal is stated at connect.
 */
internal object MasqueFmt : ShardFmtBase() {
    override val queryKeys: Set<String> get() = BASE_QUERY_KEYS + setOf(
        "publickey", "address", "dns", "headers",
    )

    fun parse(str: String): ShardProfile? = try {
        val uri = URI(ShardUtils.fixIllegalUrl(str))
        if (uri.rawQuery.isNullOrEmpty() || ShardUtils.idnHost(uri).isEmpty() || uri.port !in 1..65535) return null
        val qp = getQueryParam(uri)
        val alpnValue = (qp["alpn"]?.trim()?.takeIf { it.isNotEmpty() } ?: "h3")
        if (alpnValue != "h2" && alpnValue != "h3") return null
        ShardProfile.create(ShardType.MASQUE).apply {
            // The reference parses the shared query first (host, path, fm,
            // dialMode, tut…), then forces the masque shape below.
            getItemFormQuery(this, qp)
            remarks = ShardUtils.decodeURIComponent(uri.fragment.orEmpty()).let { if (it.isEmpty()) "none" else it }
            server = ShardUtils.idnHost(uri)
            serverPort = uri.port.toString()
            password = uri.userInfo.orEmpty()
            publicKey = qp["publickey"].orEmpty()
            security = "tls"
            network = "masque"
            insecure = false
            alpn = alpnValue
            host = qp["host"]
            path = qp["path"]
            localAddress = qp["address"] ?: ""
            remoteDNS = qp["dns"] ?: ""
            headers = qp["headers"]?.takeIf { it.isNotBlank() }
            // 3.5.49 item 21: the reference forces the masque shape over whatever
            // the link said; name each value that was overridden so the log says so.
            val forced = ArrayList<String>()
            if (!qp["security"].isNullOrBlank() && qp["security"] != "tls")
                forced.add("masque: security=${qp["security"]} forced to tls")
            if (!qp["type"].isNullOrBlank() && !qp["type"].equals("masque", true))
                forced.add("masque: type=${qp["type"]} forced to masque")
            if (boolOf(qp["insecure"]) == true || boolOf(qp["allowInsecure"]) == true)
                forced.add("masque: insecure=1 forced off (MASQUE runs over TLS)")
            if (forced.isNotEmpty()) parseNotes = forced.joinToString("\n")
        }
    } catch (_: Exception) { null }
}
