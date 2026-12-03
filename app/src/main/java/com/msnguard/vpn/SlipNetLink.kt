package com.msnguard.vpn

import java.util.UUID

/**
 * 3.4.51: SlipNet's own share link, `slipnet://<base64>`.
 *
 * The payload is NOT JSON. SlipNet exports a pipe-delimited record whose first
 * field is a version number, so this codec reproduces that exact layout
 * (v30, 84 fields) — a profile exported here imports into SlipNet, and a link
 * exported there imports here. Field order and meaning were taken from
 * SlipNet's ConfigExporter.buildProfileData; anything this app does not use
 * (VLESS, Tor bridges, NaiveProxy, SNI fragmentation) is written as an empty or
 * zero placeholder so the positions stay aligned.
 *
 * Only the eight engines this app implements are importable. SlipNet links for
 * ss / slipstream_ssh / ssh / doh / snowflake / naive / naive_ssh / socks5 /
 * vless are refused with a log line instead of a broken profile.
 *
 * NOTE: SlipNet does not export a Soar query size, so [SlipNetSettings.soarQuerySize]
 * is not carried by a link; it keeps its default on import.
 */
object SlipNetLink {

    const val SCHEME = "slipnet://"

    /** SlipNet's current export version; the layout below is v30. */
    private const val VERSION = "30"
    private const val DELIM = "|"
    private const val FIELD_COUNT = 84

    private const val DEFAULT_KEEPALIVE = 5000
    private const val DEFAULT_CONGESTION = "bbr"
    private const val DEFAULT_TCP_PORT = 1080
    private const val DEFAULT_TCP_HOST = "127.0.0.1"

    /**
     * 3.4.51: our own export — an UNLOCKED profile, shared the way it always was.
     *
     * Byte-identical to what 3.4.51 shipped except for fields 31..37, which now
     * carry the record's real lock values instead of a hardcoded "0"/"" — a
     * profile that is not locked still writes "0" and "" there, so a link's
     * shape does not change for anyone who never locks anything.
     */
    fun encode(config: MasterDnsConfigs.Config): String {
        val fields = buildFields(config, Lock.of(config))
        return SCHEME + android.util.Base64.encodeToString(
            fields.joinToString(DELIM).toByteArray(Charsets.UTF_8),
            android.util.Base64.NO_WRAP,
        )
    }

    /**
     * 3.4.51: lock a profile and hand back a `slipnet-enc://` link.
     *
     * This is the Export Profile dialog's locked branch, and the only way to
     * WRITE a lock: the password becomes field 32 as a salted hash (never the
     * password itself), the toggles pick the resolver field, and the whole
     * record is AES-256-GCM sealed with SlipNet's key — the same key, so SlipNet
     * opens what this writes and the reverse holds.
     *
     * [expirationDays] <= 0 means "no expiry" (field 33 stays 0).
     */
    fun encodeLocked(
        config: MasterDnsConfigs.Config,
        password: String,
        hideResolvers: Boolean,
        expirationDays: Int,
        allowResharing: Boolean,
        boundDeviceId: String,
    ): String? {
        if (password.isEmpty()) return null
        val expiry = if (expirationDays > 0) {
            System.currentTimeMillis() + expirationDays * 86_400_000L
        } else {
            0L
        }
        val lock = Lock(
            isLocked = true,
            passwordHash = SlipNetLock.hashPassword(password),
            expirationDate = expiry,
            allowSharing = allowResharing,
            boundDeviceId = boundDeviceId.trim(),
            resolversHidden = hideResolvers,
            hiddenResolvers = if (hideResolvers) resolverField(customResolversOf(config)) else "",
        )
        val record = buildFields(config, lock).joinToString(DELIM)
        return SlipNetCrypto.makeSingleLink(record)
    }

    /**
     * 3.4.51: re-share a profile that is ALREADY locked.
     *
     * Refused unless the record allows it (`allowSharing`), and then the output
     * is `slipnet-enc://` — its lock fields travel intact, so the recipient
     * cannot strip the lock by editing a plaintext link. A plain `slipnet://`
     * is never produced for a locked profile.
     */
    fun encodeReshare(config: MasterDnsConfigs.Config): String? {
        if (!config.isLocked) return null
        if (!config.allowSharing) return null
        val record = buildFields(config, Lock.of(config)).joinToString(DELIM)
        return SlipNetCrypto.makeSingleLink(record)
    }

    /** The 31..37 values a record carries. [of] reads them off a stored config. */
    private data class Lock(
        val isLocked: Boolean,
        val passwordHash: String,
        val expirationDate: Long,
        val allowSharing: Boolean,
        val boundDeviceId: String,
        val resolversHidden: Boolean,
        val hiddenResolvers: String,
    ) {
        companion object {
            fun of(config: MasterDnsConfigs.Config) = Lock(
                isLocked = config.isLocked,
                passwordHash = config.lockPasswordHash,
                expirationDate = config.expirationDate,
                allowSharing = config.allowSharing,
                boundDeviceId = config.boundDeviceId,
                resolversHidden = config.resolversHidden,
                hiddenResolvers = if (config.resolversHidden) SlipNetLink.resolverField(SlipNetLink.customResolversOf(config)) else "",
            )
        }
    }

    private fun customResolversOf(config: MasterDnsConfigs.Config): String =
        if (config.resolverSource == MasterDnsResolvers.SOURCE_CUSTOM) config.resolvers else ""

    /** The one place the v30 field list lives; both writers go through it. */
    private fun buildFields(config: MasterDnsConfigs.Config, lock: Lock): List<String> {
        val s = config.slipnet.normalized()
        val engine = config.engine
        val ssh = MasterDnsConfigs.isSshMode(engine)
        val customResolvers = customResolversOf(config)
        val fields = listOf(
            VERSION,                                        // 0
            engine,                                         // 1
            clean(config.remark),                           // 2
            clean(config.domain),                           // 3
            // 4: left empty when the exporters hides the resolvers; they then
            // ride field 37, which the parser still reads for the ENGINE.
            if (lock.resolversHidden) "" else resolverField(customResolvers),  // 4
            bool(s.dnsttAuthoritative),                     // 5 authoritativeMode
            DEFAULT_KEEPALIVE.toString(),                   // 6
            DEFAULT_CONGESTION,                             // 7
            DEFAULT_TCP_PORT.toString(),                    // 8
            DEFAULT_TCP_HOST,                               // 9
            "0",                                            // 10 gso
            clean(s.publicKey),                             // 11
            clean(s.socksUsername),                         // 12
            clean(s.socksPassword),                         // 13
            bool(ssh),                                      // 14 sshEnabled
            clean(s.sshUsername),                           // 15
            clean(s.sshPassword),                           // 16
            s.sshPort.toString(),                           // 17
            "0",                                            // 18 forwardDnsThroughSsh (removed)
            clean(s.sshHost),                               // 19
            "0",                                            // 20 useServerDns (removed)
            clean(s.dohUrl),                                // 21
            s.dnsTransport,                                 // 22
            s.sshAuthType,                                  // 23
            b64(s.sshPrivateKey),                           // 24
            b64(s.sshKeyPassphrase),                        // 25
            b64(""),                                        // 26 torBridgeLines
            bool(s.dnsttAuthoritative),                     // 27
            "443",                                          // 28 naivePort
            "",                                             // 29 naiveUsername
            b64(""),                                        // 30 naivePassword
            bool(lock.isLocked),                            // 31 isLocked
            clean(lock.passwordHash),                       // 32 lockPasswordHash
            lock.expirationDate.toString(),                 // 33 expirationDate
            bool(lock.allowSharing),                        // 34 allowSharing
            clean(lock.boundDeviceId),                      // 35 boundDeviceId
            bool(lock.resolversHidden),                     // 36 resolversHidden
            clean(lock.hiddenResolvers),                    // 37 hiddenResolvers
            bool(s.noizdnsStealth),                         // 38
            s.dnsPayloadSize.toString(),                    // 39
            "0",                                            // 40 socks5ServerPort (unused here)
            bool(s.vaydnsDnsttCompat),                      // 41
            s.vaydnsRecordType,                             // 42
            s.vaydnsMaxQnameLen.toString(),                 // 43
            s.vaydnsRps.toString(),                         // 44
            s.vaydnsIdleTimeout.toString(),                 // 45
            s.vaydnsKeepalive.toString(),                   // 46
            s.vaydnsUdpTimeout.toString(),                  // 47
            s.vaydnsMaxNumLabels.toString(),                // 48
            s.vaydnsClientIdSize.toString(),                // 49
            bool(s.sshTlsEnabled),                          // 50
            clean(s.sshTlsSni),                             // 51
            clean(s.sshHttpProxyHost),                      // 52
            s.sshHttpProxyPort.toString(),                  // 53
            clean(s.sshHttpProxyCustomHost),                // 54
            bool(s.sshWsEnabled),                           // 55
            clean(s.sshWsPath),                             // 56
            bool(s.sshWsUseTls),                            // 57
            clean(s.sshWsCustomHost),                       // 58
            b64(s.sshPayload),                              // 59
            s.resolverMode,                                 // 60
            s.rrSpreadCount.toString(),                     // 61
            "",                                             // 62 vlessUuid
            "",                                             // 63 vlessSecurity
            "",                                             // 64 vlessTransport
            "",                                             // 65 vlessWsPath
            "",                                             // 66 cdnIp
            "0",                                            // 67 cdnPort
            "0",                                            // 68 sniFragmentEnabled
            "",                                             // 69 sniFragmentStrategy
            "0",                                            // 70 sniFragmentDelayMs
            "",                                             // 71 reserved empty (v27 SNI slot)
            "0",                                            // 72 chPaddingEnabled
            "0",                                            // 73 wsHeaderObfuscation
            "0",                                            // 74 wsPaddingEnabled
            "0",                                            // 75 sniSpoofTtl
            "",                                             // 76 fakeDecoyHost
            "0",                                            // 77 tcpMaxSeg
            "",                                             // 78 vlessSni
            bool(s.soarDiscovery),                          // 79
            s.soarCountry,                                  // 80
            s.soarTcpMode,                                  // 81
            s.soarDiscoveryList,                            // 82
            clean(s.soarDiscoveryCustom),                   // 83
        )
        check(fields.size == FIELD_COUNT) { "slipnet link layout drifted: ${fields.size}" }
        return fields
    }

    /**
     * 3.4.51: one entry point per scheme.
     *
     * `slipnet-enc://` is decrypted and then parsed by the SAME [decodeRecord] a
     * plaintext link uses, so the two paths can never drift. A
     * `slipnet-bundle-enc://` link holds several records behind a password and
     * is NOT decoded here: the importer asks for the password and calls
     * [decodeRecord] per line.
     */
    fun decode(text: String): MasterDnsConfigs.Config? {
        val raw = text.trim()
        if (SlipNetCrypto.isBundle(raw)) return null
        if (SlipNetCrypto.isSingle(raw)) {
            if (!SlipNetCrypto.keyPresent()) {
                ConnectionLog.record(SlipNetCrypto.NO_KEY_MESSAGE)
                return null
            }
            val record = SlipNetCrypto.openSingle(raw)
            if (record == null) {
                // No payload, no content: a wrong key must not spill anything.
                ConnectionLog.record("SlipNet link: encrypted payload could not be opened")
                return null
            }
            return decodeRecord(record)
        }
        if (!raw.startsWith(SCHEME, ignoreCase = true)) return null
        val payload = raw.substring(SCHEME.length).trim()
        val bytes = try {
            android.util.Base64.decode(payload, android.util.Base64.DEFAULT or android.util.Base64.URL_SAFE)
        } catch (_: Exception) {
            try {
                android.util.Base64.decode(payload, android.util.Base64.NO_WRAP)
            } catch (_: Exception) {
                ConnectionLog.record("SlipNet link: payload is not base64")
                return null
            }
        }
        return decodeRecord(String(bytes, Charsets.UTF_8))
    }

    /**
     * 3.4.51: the v30 record parser, shared by all three schemes.
     *
     * Lock fields 31..37 are part of the record and stay part of the MODEL: the
     * domain, resolvers, public key and credentials are parsed exactly as
     * before — a locked profile must connect with its real data — while the
     * fields saying "do not show this" are kept beside them, so nothing
     * downstream has to guess.
     */
    fun decodeRecord(record: String): MasterDnsConfigs.Config? {
        val fields = record.split(DELIM)
        if (fields.size < 4) {
            ConnectionLog.record("SlipNet link: not a profile record")
            return null
        }
        val engine = fields[1].trim().lowercase()
        if (!MasterDnsConfigs.isSlipNet(engine)) {
            ConnectionLog.record("SlipNet link: engine '$engine' is not supported by this build")
            return null
        }
        fun f(i: Int): String = if (i < fields.size) fields[i].trim() else ""
        fun i(i: Int, dflt: Int): Int = f(i).toIntOrNull() ?: dflt
        fun b(i: Int): Boolean = f(i) == "1"

        // 31 isLocked / 32 lockPasswordHash / 33 expirationDate / 34 allowSharing
        // 35 boundDeviceId / 36 resolversHidden / 37 hiddenResolvers
        val isLocked = b(31)
        val lockPasswordHash = f(32)
        val expirationDate = f(33)
        val allowSharing = b(34)
        val boundDeviceId = f(35)
        val resolversHidden = b(36)
        val hiddenResolvers = f(37)

        // 3.4.51 fix: a record may hide its resolvers in field 37. They still
        // reach the ENGINE through [resolvers] — that is what makes the profile
        // connect — but the flag now says "do not render them", which is what
        // the editor's resolver box checks before painting anything.
        val hiddenOnly = resolverLines(hiddenResolvers)
        val shownResolvers = resolverLines(f(4))
        val resolverText = shownResolvers.ifBlank { hiddenOnly }
        val hiddenFlag = resolversHidden || (isLocked && shownResolvers.isBlank() && hiddenOnly.isNotBlank())

        val name = f(2).ifBlank { MasterDnsConfigs.engineLabelFor(engine) }
        val settings = SlipNetSettings(
            publicKey = f(11),
            dnsTransport = f(22).ifBlank { SlipNetSettings.TRANSPORT_UDP },
            dohUrl = f(21),
            resolverMode = f(60).ifBlank { SlipNetSettings.MODE_FANOUT },
            rrSpreadCount = i(61, 3),
            socksUsername = f(12),
            socksPassword = f(13),
            dnsttAuthoritative = b(5) || b(27),
            dnsPayloadSize = i(39, 0),
            noizdnsStealth = b(38),
            vaydnsDnsttCompat = b(41),
            vaydnsRecordType = f(42).ifBlank { SlipNetSettings.RECORD_TXT },
            vaydnsMaxQnameLen = i(43, SlipNetSettings.DEFAULT_VAYDNS_MAX_QNAME),
            vaydnsRps = i(44, 0),
            vaydnsIdleTimeout = i(45, 0),
            vaydnsKeepalive = i(46, 0),
            vaydnsUdpTimeout = i(47, 0),
            vaydnsMaxNumLabels = i(48, 0),
            vaydnsClientIdSize = i(49, 0),
            soarDiscovery = b(79),
            soarCountry = f(80),
            soarTcpMode = f(81).ifBlank { SlipNetSettings.TCP_AUTO },
            soarDiscoveryList = f(82).ifBlank { SlipNetSettings.LIST_SOAR },
            soarDiscoveryCustom = f(83),
            sshUsername = f(15),
            sshPassword = f(16),
            sshPort = i(17, 22),
            sshHost = f(19).ifBlank { SlipNetSettings.DEFAULT_SSH_HOST },
            sshAuthType = f(23).ifBlank { SlipNetSettings.AUTH_PASSWORD },
            sshPrivateKey = unb64(f(24)),
            sshKeyPassphrase = unb64(f(25)),
            sshTlsEnabled = b(50),
            sshTlsSni = f(51),
            sshHttpProxyHost = f(52),
            sshHttpProxyPort = i(53, 8080),
            sshHttpProxyCustomHost = f(54),
            sshWsEnabled = b(55),
            sshWsPath = f(56).ifBlank { "/" },
            sshWsUseTls = if (fields.size > 57) b(57) else true,
            sshWsCustomHost = f(58),
            sshPayload = unb64(f(59)),
        ).normalized()

        return MasterDnsConfigs.Config(
            id = UUID.randomUUID().toString(),
            remark = name,
            domain = f(3),
            method = 0, // the SlipNet engines fix their own crypto
            resolvers = resolverText,
            resolverSource = if (resolverText.isNotBlank()) {
                MasterDnsResolvers.SOURCE_CUSTOM
            } else {
                MasterDnsResolvers.DEFAULT_SOURCE
            },
            advanced = "",
            fastMode = false,
            engine = engine,
            slipnet = settings,
            isLocked = isLocked,
            lockPasswordHash = lockPasswordHash,
            expirationDate = expirationDate.toLongOrNull() ?: 0L,
            allowSharing = allowSharing,
            boundDeviceId = boundDeviceId,
            resolversHidden = hiddenFlag,
        )
    }

    // ---- helpers ----

    /** The exporter strips the delimiter; anything else would corrupt a field. */
    private fun clean(value: String): String =
        value.replace(DELIM, "").replace("\n", " ").replace("\r", " ").trim()

    private fun bool(value: Boolean): String = if (value) "1" else "0"

    private fun b64(value: String): String =
        if (value.isEmpty()) {
            ""
        } else {
            android.util.Base64.encodeToString(value.toByteArray(Charsets.UTF_8), android.util.Base64.NO_WRAP)
        }

    private fun unb64(value: String): String {
        if (value.isEmpty()) return ""
        return try {
            String(android.util.Base64.decode(value, android.util.Base64.DEFAULT), Charsets.UTF_8)
        } catch (_: Exception) {
            ""
        }
    }

    /** Our resolver box is one-per-line; SlipNet's is `host:port:auth` comma-list. */
    private fun resolverField(text: String): String =
        SlipNetSettings.resolverTokens(text).joinToString(",") { token ->
            val (host, port) = splitHostPort(token)
            "$host:${port ?: 53}:0"
        }

    private fun resolverLines(field: String): String =
        SlipNetSettings.resolverTokens(field).joinToString("\n") { token ->
            val (host, port) = splitHostPort(token)
            if (port == null || port == 53) host else "$host:$port"
        }

    private fun splitHostPort(token: String): Pair<String, Int?> {
        if (token.startsWith("[")) {
            val close = token.indexOf(']')
            if (close < 0) return token to null
            val host = token.substring(1, close)
            val rest = token.substring(close + 1).trimStart(':')
            return host to rest.substringBefore(':').toIntOrNull()
        }
        val parts = token.split(':')
        return when {
            parts.size == 2 -> parts[0] to parts[1].toIntOrNull()
            // SlipNet's resolver list is `host:port:auth`, and auth is NUMERIC
            // (0 or 1). Requiring a non-numeric third field here left
            // "8.8.8.8:53:0" whole, which then went to the engine as
            // "[8.8.8.8:53:0]:53" — an address no engine can dial. The auth
            // flag is per-resolver in SlipNet and carried globally here in
            // socksUsername/socksPassword, so it is dropped, not parsed.
            parts.size == 3 -> parts[0] to parts[1].toIntOrNull()
            parts.size > 1 -> token to null // bare IPv6
            else -> token to null
        }
    }
}
