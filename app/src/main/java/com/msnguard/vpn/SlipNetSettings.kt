package com.msnguard.vpn

import org.json.JSONObject

/**
 * 3.4.51: the settings block of the SlipNet DNS engines.
 *
 * One block is stored per config, exactly like [CottenDnsSettings], so
 * switching engines never discards the other engines' choices. All four
 * engines therefore keep their own fields here, even though only the
 * selected one is shown in the editor.
 *
 * No encryption-method selector exists for any of these engines by design:
 * DNSTT / NoizDNS / VayDNS are fixed Noise + KCP, and Soar is fixed
 * X25519 + ChaCha20-Poly1305. The server's public key is the only key
 * material the user supplies, and it is NOT a secret, so it lives in the
 * profile JSON next to the domain instead of SecureStore.
 */
data class SlipNetSettings(
    // ---- shared by all eight modes ----
    /** Noise public key (64 hex) or Soar's Ed25519 key (base64 or hex). */
    val publicKey: String = "",
    /** udp | tcp | dot | doh. Ignored by Soar, which has [soarTcpMode]. */
    val dnsTransport: String = TRANSPORT_UDP,
    /** DoH endpoint; blank means [DEFAULT_DOH_URL]. */
    val dohUrl: String = "",
    /** fanout | roundrobin — the Go engine's own default is fanout. */
    val resolverMode: String = MODE_FANOUT,
    /** Redundant resolvers per query in roundrobin mode (1 + N-1). */
    val rrSpreadCount: Int = 3,
    /** Probe real DNS queries and adopt the measured ceilings (stage 2). */
    val dnsAutoTune: Boolean = false,
    /** SOCKS5 auth for the server-side Dante proxy. */
    val socksUsername: String = "",
    val socksPassword: String = "",
    /** Authoritative mode: aggressive query rate for your own server. */
    val dnsttAuthoritative: Boolean = false,
    /** KCP MTU ceiling per query; 0 means full capacity. */
    val dnsPayloadSize: Int = 0,
    /** Interface MTU of the TUN this transport builds. */
    val tunMtu: Int = DEFAULT_TUN_MTU,

    // ---- NoizDNS ----
    val noizdnsStealth: Boolean = false,

    // ---- VayDNS ----
    val vaydnsDnsttCompat: Boolean = false,
    val vaydnsRecordType: String = RECORD_TXT,
    /** Wire length of the QNAME; 0 means the engine's own default. */
    val vaydnsMaxQnameLen: Int = DEFAULT_VAYDNS_MAX_QNAME,
    /** Outgoing queries per second; 0 means unlimited. */
    val vaydnsRps: Int = 0,
    /** smux session idle timeout in SECONDS; 0 means default. */
    val vaydnsIdleTimeout: Int = 0,
    /** smux keepalive interval in SECONDS; 0 means default. */
    val vaydnsKeepalive: Int = 0,
    /** Per-query UDP response timeout in MILLISECONDS; 0 means default. */
    val vaydnsUdpTimeout: Int = 0,
    /** Maximum data labels in the query name; 0 means unlimited. */
    val vaydnsMaxNumLabels: Int = 0,
    /** ClientID size in bytes; 0 means the engine's default of 2. */
    val vaydnsClientIdSize: Int = 0,

    // ---- Soar ----
    val soarDiscovery: Boolean = false,
    /** "" | IR | RU | CN — Soar's own per-country resolver lists. */
    val soarCountry: String = "",
    /** soar | app | custom. */
    val soarDiscoveryList: String = LIST_SOAR,
    /** ip or ip:port only (hostnames are refused before Go sees them). */
    val soarDiscoveryCustom: String = "",
    /** auto | on | only | off. */
    val soarTcpMode: String = TCP_AUTO,
    /** setSafeQName — Soar's single manual query-size handle. */
    val soarQuerySize: Int = DEFAULT_SOAR_QUERY,

    // ---- SSH (only the *_ssh modes use these; the rest are stored) ----
    val sshUsername: String = "",
    val sshPassword: String = "",
    val sshPort: Int = 22,
    /** Host as seen FROM the DNS server; 127.0.0.1 means same box. */
    val sshHost: String = DEFAULT_SSH_HOST,
    /** password | key. */
    val sshAuthType: String = AUTH_PASSWORD,
    /** PEM text. */
    val sshPrivateKey: String = "",
    val sshKeyPassphrase: String = "",
    /**
     * TLS / WebSocket / HTTP-proxy and raw payload fields: stored so a link
     * from SlipNet imports losslessly, but the 3.4.51 connect path is plain
     * SSH over the engine. Wiring them is out of scope for this version.
     */
    val sshTlsEnabled: Boolean = false,
    val sshTlsSni: String = "",
    val sshHttpProxyHost: String = "",
    val sshHttpProxyPort: Int = 8080,
    val sshHttpProxyCustomHost: String = "",
    val sshWsEnabled: Boolean = false,
    val sshWsPath: String = "/",
    val sshWsUseTls: Boolean = true,
    val sshWsCustomHost: String = "",
    val sshPayload: String = "",
    val sshMaxChannels: Int = 8,
) {

    /** Everything clamped to the ranges the engines actually accept. */
    fun normalized(): SlipNetSettings = copy(
        dnsTransport = if (dnsTransport in TRANSPORTS) dnsTransport else TRANSPORT_UDP,
        dohUrl = dohUrl.trim(),
        resolverMode = if (resolverMode in RESOLVER_MODES) resolverMode else MODE_FANOUT,
        rrSpreadCount = rrSpreadCount.coerceIn(1, 64),
        dnsPayloadSize = if (dnsPayloadSize in 0..1500) dnsPayloadSize else 0,
        tunMtu = tunMtu.coerceIn(MIN_TUN_MTU, MAX_TUN_MTU),
        vaydnsRecordType = if (vaydnsRecordType.lowercase() in RECORD_TYPES) {
            vaydnsRecordType.lowercase()
        } else {
            RECORD_TXT
        },
        vaydnsMaxQnameLen = if (vaydnsMaxQnameLen in 0..255) vaydnsMaxQnameLen else DEFAULT_VAYDNS_MAX_QNAME,
        vaydnsRps = vaydnsRps.coerceIn(0, 100_000),
        vaydnsIdleTimeout = vaydnsIdleTimeout.coerceIn(0, 86_400),
        vaydnsKeepalive = vaydnsKeepalive.coerceIn(0, 86_400),
        vaydnsUdpTimeout = vaydnsUdpTimeout.coerceIn(0, 60_000),
        vaydnsMaxNumLabels = vaydnsMaxNumLabels.coerceIn(0, 64),
        vaydnsClientIdSize = vaydnsClientIdSize.coerceIn(0, 8),
        soarCountry = if (soarCountry in SOAR_COUNTRIES) soarCountry else "",
        soarDiscoveryList = if (soarDiscoveryList in DISCOVERY_LISTS) soarDiscoveryList else LIST_SOAR,
        soarTcpMode = if (soarTcpMode in TCP_MODES) soarTcpMode else TCP_AUTO,
        soarQuerySize = soarQuerySize.coerceIn(MIN_SOAR_QUERY, MAX_SOAR_QUERY),
        sshPort = if (sshPort in 1..65535) sshPort else 22,
        sshHost = sshHost.trim().ifBlank { DEFAULT_SSH_HOST },
        sshAuthType = if (sshAuthType in AUTH_TYPES) sshAuthType else AUTH_PASSWORD,
        sshHttpProxyPort = if (sshHttpProxyPort in 1..65535) sshHttpProxyPort else 8080,
        sshMaxChannels = sshMaxChannels.coerceIn(1, 64),
    )

    fun toJson(): JSONObject = JSONObject().apply {
        put("publicKey", publicKey)
        put("dnsTransport", dnsTransport)
        put("dohUrl", dohUrl)
        put("resolverMode", resolverMode)
        put("rrSpreadCount", rrSpreadCount)
        put("dnsAutoTune", dnsAutoTune)
        put("socksUsername", socksUsername)
        put("socksPassword", socksPassword)
        put("dnsttAuthoritative", dnsttAuthoritative)
        put("dnsPayloadSize", dnsPayloadSize)
        put("tunMtu", tunMtu)
        put("noizdnsStealth", noizdnsStealth)
        put("vaydnsDnsttCompat", vaydnsDnsttCompat)
        put("vaydnsRecordType", vaydnsRecordType)
        put("vaydnsMaxQnameLen", vaydnsMaxQnameLen)
        put("vaydnsRps", vaydnsRps)
        put("vaydnsIdleTimeout", vaydnsIdleTimeout)
        put("vaydnsKeepalive", vaydnsKeepalive)
        put("vaydnsUdpTimeout", vaydnsUdpTimeout)
        put("vaydnsMaxNumLabels", vaydnsMaxNumLabels)
        put("vaydnsClientIdSize", vaydnsClientIdSize)
        put("soarDiscovery", soarDiscovery)
        put("soarCountry", soarCountry)
        put("soarDiscoveryList", soarDiscoveryList)
        put("soarDiscoveryCustom", soarDiscoveryCustom)
        put("soarTcpMode", soarTcpMode)
        put("soarQuerySize", soarQuerySize)
        put("sshUsername", sshUsername)
        put("sshPassword", sshPassword)
        put("sshPort", sshPort)
        put("sshHost", sshHost)
        put("sshAuthType", sshAuthType)
        put("sshPrivateKey", sshPrivateKey)
        put("sshKeyPassphrase", sshKeyPassphrase)
        put("sshTlsEnabled", sshTlsEnabled)
        put("sshTlsSni", sshTlsSni)
        put("sshHttpProxyHost", sshHttpProxyHost)
        put("sshHttpProxyPort", sshHttpProxyPort)
        put("sshHttpProxyCustomHost", sshHttpProxyCustomHost)
        put("sshWsEnabled", sshWsEnabled)
        put("sshWsPath", sshWsPath)
        put("sshWsUseTls", sshWsUseTls)
        put("sshWsCustomHost", sshWsCustomHost)
        put("sshPayload", sshPayload)
        put("sshMaxChannels", sshMaxChannels)
    }

    companion object {

        val DEFAULTS = SlipNetSettings()

        const val TRANSPORT_UDP = "udp"
        const val TRANSPORT_TCP = "tcp"
        const val TRANSPORT_DOT = "dot"
        const val TRANSPORT_DOH = "doh"
        val TRANSPORTS = listOf(TRANSPORT_UDP, TRANSPORT_TCP, TRANSPORT_DOT, TRANSPORT_DOH)

        const val DEFAULT_DOH_URL = "https://dns.google/dns-query"

        /**
         * 3.4.51: the DoH presets SlipNet's own editor offers, copied name for
         * name and URL for URL from `DOH_SERVERS` in SlipNet's
         * app/slipnet/tunnel/DohBridge.kt (the pinned sidecar commit
         * 2ed00fd). The editor shows these in a dropdown above the free-text
         * DoH URL field; picking one just writes [dohUrl], so no new field
         * and no new link column exist. Order is SlipNet's order — the list
         * is recognisable to anyone who saw their editor.
         */
        val DOH_PRESETS: List<Pair<String, String>> = listOf(
            "Google" to "https://dns.google/dns-query",
            "Cloudflare" to "https://cloudflare-dns.com/dns-query",
            "Quad9" to "https://dns.quad9.net/dns-query",
            "OpenDNS" to "https://doh.opendns.com/dns-query",
            "CleanBrowsing" to "https://doh.cleanbrowsing.org/doh/security-filter/",
            "Canadian Shield" to "https://private.canadianshield.cira.ca/dns-query",
            "Mullvad" to "https://base.dns.mullvad.net/dns-query",
            "Applied Privacy" to "https://doh.applied-privacy.net/query",
            "Digitale Gesellschaft" to "https://dns.digitale-gesellschaft.ch/dns-query",
            "DNS.SB" to "https://doh.dns.sb/dns-query",
            "42l Association" to "https://doh.42l.fr/dns-query",
            "Andrews & Arnold" to "https://dns.aa.net.uk/dns-query",
            "IIJ Japan" to "https://public.dns.iij.jp/dns-query",
            "DNS for Family" to "https://dns-doh.dnsforfamily.com/dns-query",
            "Rethink DNS" to "https://sky.rethinkdns.com/dns-query",
            "JoinDNS4EU" to "https://unfiltered.joindns4.eu/dns-query",
            "AdGuard DNS" to "https://dns.adguard.com/dns-query",
            "AdGuard Unfiltered" to "https://unfiltered.adguard-dns.com/dns-query",
            "Cloudflare Security" to "https://security.cloudflare-dns.com/dns-query",
            "Cloudflare Family" to "https://family.cloudflare-dns.com/dns-query",
            "CleanBrowsing Family" to "https://doh.cleanbrowsing.org/doh/family-filter/",
            "DNS4EU Protective" to "https://protective.joindns4.eu/dns-query",
            "Cisco Umbrella" to "https://doh.umbrella.com/dns-query",
            "Mozilla DNS" to "https://mozilla.cloudflare-dns.com/dns-query",
            "Mullvad DoH" to "https://doh.mullvad.net/dns-query",
            "AliDNS" to "https://dns.alidns.com/dns-query",
            "Control D" to "https://freedns.controld.com/p0",
            "UncensoredDNS" to "https://unicast.uncensoreddns.org/dns-query",
            "ComSS" to "https://dns.comss.one/dns-query",
        )

        /**
         * Index of the preset a stored [dohUrl] matches, or -1 for a URL the
         * user typed themselves. Blank means the engine's own default, which
         * IS the first preset (Google), so a new profile opens on it.
         */
        fun dohPresetIndex(dohUrl: String): Int {
            val url = dohUrl.trim().ifBlank { DEFAULT_DOH_URL }
            return DOH_PRESETS.indexOfFirst { it.second == url }
        }

        const val MODE_FANOUT = "fanout"
        const val MODE_ROUND_ROBIN = "roundrobin"
        val RESOLVER_MODES = listOf(MODE_FANOUT, MODE_ROUND_ROBIN)

        /** SlipNet's editor presets for the per-query payload ceiling. */
        val PAYLOAD_PRESETS = listOf(0, 100, 80, 60, 50)

        const val RECORD_TXT = "txt"
        val RECORD_TYPES = listOf("txt", "cname", "a", "aaaa", "mx", "ns", "srv", "null", "caa")
        const val DEFAULT_VAYDNS_MAX_QNAME = 101

        const val LIST_SOAR = "soar"
        const val LIST_APP = "app"
        const val LIST_CUSTOM = "custom"
        val DISCOVERY_LISTS = listOf(LIST_SOAR, LIST_APP, LIST_CUSTOM)

        val SOAR_COUNTRIES = listOf("", "IR", "RU", "CN")

        const val TCP_AUTO = "auto"
        const val TCP_ON = "on"
        const val TCP_ONLY = "only"
        const val TCP_OFF = "off"
        val TCP_MODES = listOf(TCP_AUTO, TCP_ON, TCP_ONLY, TCP_OFF)

        const val MIN_SOAR_QUERY = 64
        const val MAX_SOAR_QUERY = 253
        const val DEFAULT_SOAR_QUERY = 101

        const val MIN_TUN_MTU = 512
        const val MAX_TUN_MTU = 1500
        const val DEFAULT_TUN_MTU = 1280

        const val AUTH_PASSWORD = "password"
        const val AUTH_KEY = "key"
        val AUTH_TYPES = listOf(AUTH_PASSWORD, AUTH_KEY)

        const val DEFAULT_SSH_HOST = "127.0.0.1"

        /** Hostnames are not resolved by Go on Android — the tokenizer must. */
        private val HOST_PORT_AUTH = Regex("^(.+?)(?::(\\d{1,5}))?(?::([^:]*))?$")

        fun fromJson(o: JSONObject?): SlipNetSettings {
            if (o == null) return DEFAULTS
            return SlipNetSettings(
                publicKey = o.optString("publicKey", ""),
                dnsTransport = o.optString("dnsTransport", TRANSPORT_UDP),
                dohUrl = o.optString("dohUrl", ""),
                resolverMode = o.optString("resolverMode", MODE_FANOUT),
                rrSpreadCount = o.optInt("rrSpreadCount", 3),
                dnsAutoTune = o.optBoolean("dnsAutoTune", false),
                socksUsername = o.optString("socksUsername", ""),
                socksPassword = o.optString("socksPassword", ""),
                dnsttAuthoritative = o.optBoolean("dnsttAuthoritative", false),
                dnsPayloadSize = o.optInt("dnsPayloadSize", 0),
                tunMtu = o.optInt("tunMtu", DEFAULT_TUN_MTU),
                noizdnsStealth = o.optBoolean("noizdnsStealth", false),
                vaydnsDnsttCompat = o.optBoolean("vaydnsDnsttCompat", false),
                vaydnsRecordType = o.optString("vaydnsRecordType", RECORD_TXT),
                vaydnsMaxQnameLen = o.optInt("vaydnsMaxQnameLen", DEFAULT_VAYDNS_MAX_QNAME),
                vaydnsRps = o.optInt("vaydnsRps", 0),
                vaydnsIdleTimeout = o.optInt("vaydnsIdleTimeout", 0),
                vaydnsKeepalive = o.optInt("vaydnsKeepalive", 0),
                vaydnsUdpTimeout = o.optInt("vaydnsUdpTimeout", 0),
                vaydnsMaxNumLabels = o.optInt("vaydnsMaxNumLabels", 0),
                vaydnsClientIdSize = o.optInt("vaydnsClientIdSize", 0),
                soarDiscovery = o.optBoolean("soarDiscovery", false),
                soarCountry = o.optString("soarCountry", ""),
                soarDiscoveryList = o.optString("soarDiscoveryList", LIST_SOAR),
                soarDiscoveryCustom = o.optString("soarDiscoveryCustom", ""),
                soarTcpMode = o.optString("soarTcpMode", TCP_AUTO),
                soarQuerySize = o.optInt("soarQuerySize", DEFAULT_SOAR_QUERY),
                sshUsername = o.optString("sshUsername", ""),
                sshPassword = o.optString("sshPassword", ""),
                sshPort = o.optInt("sshPort", 22),
                sshHost = o.optString("sshHost", DEFAULT_SSH_HOST),
                sshAuthType = o.optString("sshAuthType", AUTH_PASSWORD),
                sshPrivateKey = o.optString("sshPrivateKey", ""),
                sshKeyPassphrase = o.optString("sshKeyPassphrase", ""),
                sshTlsEnabled = o.optBoolean("sshTlsEnabled", false),
                sshTlsSni = o.optString("sshTlsSni", ""),
                sshHttpProxyHost = o.optString("sshHttpProxyHost", ""),
                sshHttpProxyPort = o.optInt("sshHttpProxyPort", 8080),
                sshHttpProxyCustomHost = o.optString("sshHttpProxyCustomHost", ""),
                sshWsEnabled = o.optBoolean("sshWsEnabled", false),
                sshWsPath = o.optString("sshWsPath", "/"),
                sshWsUseTls = o.optBoolean("sshWsUseTls", true),
                sshWsCustomHost = o.optString("sshWsCustomHost", ""),
                sshPayload = o.optString("sshPayload", ""),
                sshMaxChannels = o.optInt("sshMaxChannels", 8),
            ).normalized()
        }

        /**
         * Key format per engine family: the DNSTT family needs exactly 64 hex
         * characters (a 32-byte Noise key); Soar takes a 32-byte Ed25519 key as
         * standard or URL-safe base64, with or without padding, or as hex.
         */
        fun isValidPublicKey(engine: String, key: String): Boolean {
            val k = key.trim()
            if (k.isEmpty()) return false
            return if (MasterDnsConfigs.isSoar(engine)) {
                hexBytes(k)?.size == 32 || base64Bytes(k)?.size == 32
            } else {
                hexBytes(k)?.size == 32
            }
        }

        /** Strict hex: even length, hex digits only. Null when it is not hex. */
        fun hexBytes(text: String): ByteArray? {
            val t = text.trim()
            if (t.isEmpty() || t.length % 2 != 0) return null
            val out = ByteArray(t.length / 2)
            for (i in out.indices) {
                val hi = Character.digit(t[i * 2], 16)
                val lo = Character.digit(t[i * 2 + 1], 16)
                if (hi < 0 || lo < 0) return null
                out[i] = ((hi shl 4) or lo).toByte()
            }
            return out
        }

        /** Base64, standard or URL-safe, padding optional. Null when invalid. */
        fun base64Bytes(text: String): ByteArray? {
            val t = text.trim().replace("\n", "").replace("\r", "").replace(" ", "")
            if (t.isEmpty()) return null
            val normalized = t.replace('-', '+').replace('_', '/')
            val padded = when (normalized.length % 4) {
                2 -> "$normalized=="
                3 -> "$normalized="
                0 -> normalized
                else -> return null
            }
            return try {
                android.util.Base64.decode(padded, android.util.Base64.NO_WRAP)
            } catch (_: Exception) {
                null
            }
        }

        /**
         * Split a resolver box into tokens.
         *
         * The app's own lists are one bare IP per line; SlipNet links carry
         * `host:port:auth` comma-separated. Both shapes are accepted, and the
         * token keeps its original spelling — hostname→IP conversion happens
         * in [SlipNetEngine] right before Go, where a resolver is available.
         */
        fun resolverTokens(text: String): List<String> =
            text.split('\n', ',', ';', ' ', '\t')
                .map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
                .distinct()

        /** True when a discovery-candidate token is a literal IP (v4 or [v6]). */
        fun isIpLiteral(token: String): Boolean {
            val host = when {
                token.startsWith("[") -> token.substringAfter('[').substringBefore(']')
                token.count { it == ':' } > 1 -> token.substringBefore(':')
                else -> token.substringBefore(':')
            }
            return host.isNotEmpty() && (host.contains(':') || host.all { it.isDigit() || it == '.' })
        }

        /** Expand \r, \n and the engine-side [host]/[port] placeholders. */
        fun sshPayloadBytes(raw: String, host: String, port: Int): ByteArray =
            raw.replace("\\r", "\r")
                .replace("\\n", "\n")
                .replace("[host]", host)
                .replace("[port]", port.toString())
                .toByteArray(Charsets.ISO_8859_1)
    }
}
