package com.msnguard.vpn

import org.json.JSONObject

/**
 * CottenDNS settings (3.4.46).
 *
 * The second DNS engine next to StormDNS. One profile model carries both: the
 * engine field on [MasterDnsConfigs.Config] decides which settings block is
 * rendered into the TOML and which binary is launched, and switching the engine
 * never clears the other block.
 *
 * Defaults and allowed values are taken from WhiteDNS's `CottenDnsProfileSettings`
 * (`model/WhiteDnsModels.kt`) and `CottenMaxOptions.kt`, not invented here. Two
 * deliberate divergences, both because this app talks to the engine in
 * [com.msnguard.vpn.CottenDnsSettings]'s own TOML dialect rather than to
 * WhiteDNS's UI:
 *
 *  - `CONFIG_PRESET` never carries `master-storm`. That value is a UI-level
 *    compatibility mode; the engine's client preset set is
 *    `default / speed / survival / tcp-survival` only and rejects anything else,
 *    so compatibility is expressed by emitting `default` plus the forced keys.
 *  - COTTENMAX keys use the engine's real names (`COTTENMAX_QNAME_LOSS_GUARD`,
 *    `RESOLVER_DISCOVERY_*`), not the short names WhiteDNS's renderer emitted.
 *
 * [normalized] coerces every field into the range the engine validates, so a
 * stored profile can never render a TOML the engine rejects.
 */
data class CottenMaxOptions(
    /** `full` / `low` — see [trafficProfileAllowed]. */
    val trafficProfile: String = TRAFFIC_FULL,
    /** 10..90 — the share of the window kept when `trafficProfile` is `low`. */
    val lowReductionPercent: Int = 35,
    /** Extra tunnel domains, comma or newline separated, at most 7. */
    val standbyDomains: String = "",
    /** 100..60000 ms before an idle path fails over. */
    val failoverAfterMs: Int = 3000,
    /** 64..253 — the QNAME length that never needs a loss proof. */
    val safeQName: Int = 101,
    /** 253 — hard ceiling on a single QNAME. */
    val maxQName: Int = 253,
    /** 512..1232 — largest DNS answer the engine will consume. */
    val maxAnswer: Int = 1232,
    /** 1..1024 — path window in packets. */
    val maxPathWindow: Int = 256,
    /** 1..4096 — packets the path may hold in flight. */
    val maxInflight: Int = 256,
    val fecDownloadEnabled: Boolean = false,
    /** 2..16 data shards. */
    val fecDataShards: Int = 4,
    /** 1..4 parity shards. */
    val fecParityShards: Int = 1,
    /** 1000..90000 ms of silence before the session is dropped. */
    val sessionIdleMs: Int = 90000,
    /** 0..1500 ms in 100 ms steps — the tail hold after the last packet. */
    val holdMs: Int = 500,
    val discoveryEnabled: Boolean = false,
    /** Two-letter country code, or empty. */
    val discoveryCountry: String = "",
    /** 0..4096 — candidate ranges sampled when discovery is on. */
    val discoverySampleRanges: Int = 0,
    val discoveryCacheEnabled: Boolean = false,
    val discoveryNetworkId: String = "",
    val discoveryCandidates: String = "",
    /** 1..4096. */
    val discoveryWant: Int = 16,
    /** 1..64. */
    val discoveryConcurrency: Int = 16,
    /** 1..60000 ms between discovery probes. */
    val discoveryPaceMs: Int = 20,
    /** 0 (off) or 16..4096 — needs an encrypted resolver transport. */
    val dnsPaddingBlockSize: Int = 0,
    val labelCountJitter: Boolean = false,
    val qnameLossGuard: Boolean = false,
    val doh3FallbackToDoh: Boolean = false,
) {

    /**
     * The last line of defence before the engine: every value clamped to what
     * the client validates at load time. A profile saved by an older build, a
     * hand-edited share link or a stale JSON can all carry an out-of-range
     * number, and the engine treats an out-of-range value as a fatal config
     * error — the tunnel would simply refuse to start.
     */
    fun normalized(): CottenMaxOptions = copy(
        trafficProfile = trafficProfile.takeIf { it in trafficProfileAllowed } ?: TRAFFIC_FULL,
        lowReductionPercent = lowReductionPercent.coerceIn(10, 90),
        standbyDomains = standbyDomains,
        failoverAfterMs = failoverAfterMs.coerceIn(100, 60000),
        safeQName = safeQName.coerceIn(64, 253),
        // The engine requires safe <= max <= 253 as one relation, not two
        // independent bounds.
        maxQName = maxQName.coerceIn(64, 253).coerceAtLeast(safeQName.coerceIn(64, 253)),
        maxAnswer = maxAnswer.coerceIn(512, 1232),
        maxPathWindow = maxPathWindow.coerceIn(1, 1024),
        maxInflight = maxInflight.coerceIn(1, 4096),
        fecDataShards = fecDataShards.coerceIn(2, 16),
        fecParityShards = fecParityShards.coerceIn(1, 4),
        sessionIdleMs = sessionIdleMs.coerceIn(1000, 90000),
        // 100 ms steps are part of the engine's contract, not a UI nicety.
        holdMs = (holdMs.coerceIn(0, 1500) / 100) * 100,
        discoveryCountry = discoveryCountry.trim().lowercase().takeIf { it.length == 2 } ?: "",
        discoverySampleRanges = discoverySampleRanges.coerceIn(0, 4096),
        discoveryWant = discoveryWant.coerceIn(1, 4096),
        discoveryConcurrency = discoveryConcurrency.coerceIn(1, 64),
        discoveryPaceMs = discoveryPaceMs.coerceIn(1, 60000),
        dnsPaddingBlockSize = dnsPaddingBlockSize.takeIf { it == 0 || it in 16..4096 } ?: 0,
    )

    /** Standby domains, split the way the engine expects a TOML array. */
    fun standbyList(): List<String> = standbyDomains
        .split(',', '\n', '\r')
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .distinct()
        .take(MAX_STANDBY_DOMAINS)

    fun discoveryCandidateList(): List<String> = discoveryCandidates
        .split(',', '\n', '\r')
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .distinct()
        .take(MAX_DISCOVERY_CANDIDATES)

    fun toJson(): JSONObject = JSONObject().apply {
        put("trafficProfile", trafficProfile)
        put("lowReductionPercent", lowReductionPercent)
        put("standbyDomains", standbyDomains)
        put("failoverAfterMs", failoverAfterMs)
        put("safeQName", safeQName)
        put("maxQName", maxQName)
        put("maxAnswer", maxAnswer)
        put("maxPathWindow", maxPathWindow)
        put("maxInflight", maxInflight)
        put("fecDownloadEnabled", fecDownloadEnabled)
        put("fecDataShards", fecDataShards)
        put("fecParityShards", fecParityShards)
        put("sessionIdleMs", sessionIdleMs)
        put("holdMs", holdMs)
        put("discoveryEnabled", discoveryEnabled)
        put("discoveryCountry", discoveryCountry)
        put("discoverySampleRanges", discoverySampleRanges)
        put("discoveryCacheEnabled", discoveryCacheEnabled)
        put("discoveryNetworkId", discoveryNetworkId)
        put("discoveryCandidates", discoveryCandidates)
        put("discoveryWant", discoveryWant)
        put("discoveryConcurrency", discoveryConcurrency)
        put("discoveryPaceMs", discoveryPaceMs)
        put("dnsPaddingBlockSize", dnsPaddingBlockSize)
        put("labelCountJitter", labelCountJitter)
        put("qnameLossGuard", qnameLossGuard)
        put("doh3FallbackToDoh", doh3FallbackToDoh)
    }

    companion object {
        const val TRAFFIC_FULL = "full"
        const val TRAFFIC_LOW = "low"
        val trafficProfileAllowed = listOf(TRAFFIC_FULL, TRAFFIC_LOW)

        /** The engine builds one active + standby set of at most 8 domains. */
        const val MAX_STANDBY_DOMAINS = 7
        const val MAX_DISCOVERY_CANDIDATES = 256

        val DEFAULTS = CottenMaxOptions()

        fun fromJson(o: JSONObject?): CottenMaxOptions {
            if (o == null) return DEFAULTS
            val d = DEFAULTS
            return CottenMaxOptions(
                trafficProfile = o.optString("trafficProfile", d.trafficProfile),
                lowReductionPercent = o.optInt("lowReductionPercent", d.lowReductionPercent),
                standbyDomains = o.optString("standbyDomains", d.standbyDomains),
                failoverAfterMs = o.optInt("failoverAfterMs", d.failoverAfterMs),
                safeQName = o.optInt("safeQName", d.safeQName),
                maxQName = o.optInt("maxQName", d.maxQName),
                maxAnswer = o.optInt("maxAnswer", d.maxAnswer),
                maxPathWindow = o.optInt("maxPathWindow", d.maxPathWindow),
                maxInflight = o.optInt("maxInflight", d.maxInflight),
                fecDownloadEnabled = o.optBoolean("fecDownloadEnabled", d.fecDownloadEnabled),
                fecDataShards = o.optInt("fecDataShards", d.fecDataShards),
                fecParityShards = o.optInt("fecParityShards", d.fecParityShards),
                sessionIdleMs = o.optInt("sessionIdleMs", d.sessionIdleMs),
                holdMs = o.optInt("holdMs", d.holdMs),
                discoveryEnabled = o.optBoolean("discoveryEnabled", d.discoveryEnabled),
                discoveryCountry = o.optString("discoveryCountry", d.discoveryCountry),
                discoverySampleRanges = o.optInt("discoverySampleRanges", d.discoverySampleRanges),
                discoveryCacheEnabled = o.optBoolean("discoveryCacheEnabled", d.discoveryCacheEnabled),
                discoveryNetworkId = o.optString("discoveryNetworkId", d.discoveryNetworkId),
                discoveryCandidates = o.optString("discoveryCandidates", d.discoveryCandidates),
                discoveryWant = o.optInt("discoveryWant", d.discoveryWant),
                discoveryConcurrency = o.optInt("discoveryConcurrency", d.discoveryConcurrency),
                discoveryPaceMs = o.optInt("discoveryPaceMs", d.discoveryPaceMs),
                dnsPaddingBlockSize = o.optInt("dnsPaddingBlockSize", d.dnsPaddingBlockSize),
                labelCountJitter = o.optBoolean("labelCountJitter", d.labelCountJitter),
                qnameLossGuard = o.optBoolean("qnameLossGuard", d.qnameLossGuard),
                doh3FallbackToDoh = o.optBoolean("doh3FallbackToDoh", d.doh3FallbackToDoh),
            ).normalized()
        }
    }
}

/**
 * Everything the Cotten block of the client TOML needs. Immutable; the editor
 * builds a new instance on save.
 */
data class CottenDnsSettings(
    val tunnelMode: String = TUNNEL_LEGACY,
    val configPreset: String = PRESET_DEFAULT,
    val transportMode: String = MODE_PRESET,
    val deliveryMode: String = MODE_PRESET,
    val qnameMode: String = MODE_PRESET,
    val ipMode: String = MODE_PRESET,
    val queryRateLimit: String = RATE_OFF,
    val queryRateScope: String = SCOPE_TOTAL,
    val timingMask: String = MASK_OFF,
    /** 1..100 — resolver scans the engine runs in the background. */
    val backgroundScanParallelism: Int = 1,
    val resolverTlsServerName: String = "",
    val resolverTlsPin: String = "",
    val resolverDoTPort: Int = 853,
    val resolverDoHPort: Int = 443,
    val resolverDoHPath: String = "/dns-query",
    val max: CottenMaxOptions = CottenMaxOptions(),
) {

    /**
     * `master-storm` is compatibility with pre-Cotten Max/Storm servers, and it
     * forces the transport, IP mode and MTU behaviour back to what those servers
     * understand. It is a preset the UI offers, never a value the engine sees.
     */
    val isCompatibility: Boolean get() = configPreset == PRESET_MASTER_STORM

    val isCottenMax: Boolean get() = tunnelMode == TUNNEL_COTTENMAX

    /** The COTTENMAX_* block only exists for a real CottenMax session. */
    val showsMaxOptions: Boolean get() = isCottenMax && !isCompatibility

    /**
     * WhiteDNS's `hasUnsupportedMaxRateBudget`: CottenMax has no hard rate-limit
     * budget yet, and the engine fails the load with
     * "experimental cottenmax does not yet support hard QUERY_RATE_LIMIT_*".
     * The editor blocks Save instead of letting connect fail.
     */
    val hasUnsupportedMaxRateBudget: Boolean
        get() = isCottenMax && !isCompatibility && queryRateLimit != RATE_OFF

    /** The transport that will actually be used, after compatibility forcing. */
    fun effectiveTransport(): String = when {
        isCompatibility -> "udp"
        transportMode == MODE_PRESET -> "auto"
        else -> transportMode
    }

    fun usesEncryptedTransport(): Boolean {
        val t = effectiveTransport()
        return t == "dot" || t == "doh" || t == "doh3" || t == "doq"
    }

    fun normalized(): CottenDnsSettings = copy(
        tunnelMode = tunnelMode.takeIf { it in tunnelModes } ?: TUNNEL_LEGACY,
        configPreset = configPreset.takeIf { it in configPresets } ?: PRESET_DEFAULT,
        transportMode = transportMode.takeIf { it in transportModes } ?: MODE_PRESET,
        deliveryMode = deliveryMode.takeIf { it in deliveryModes } ?: MODE_PRESET,
        qnameMode = qnameMode.takeIf { it in qnameModes } ?: MODE_PRESET,
        ipMode = ipMode.takeIf { it in ipModes } ?: MODE_PRESET,
        queryRateLimit = queryRateLimit.takeIf { it in rateLimits } ?: RATE_OFF,
        queryRateScope = queryRateScope.takeIf { it in rateScopes } ?: SCOPE_TOTAL,
        timingMask = timingMask.takeIf { it in timingMasks } ?: MASK_OFF,
        backgroundScanParallelism = backgroundScanParallelism.coerceIn(1, 100),
        resolverDoTPort = resolverDoTPort.coerceIn(1, 65535),
        resolverDoHPort = resolverDoHPort.coerceIn(1, 65535),
        resolverDoHPath = resolverDoHPath.trim().ifEmpty { "/dns-query" },
        max = max.normalized(),
    )

    fun toJson(): JSONObject = JSONObject().apply {
        put("tunnelMode", tunnelMode)
        put("configPreset", configPreset)
        put("transportMode", transportMode)
        put("deliveryMode", deliveryMode)
        put("qnameMode", qnameMode)
        put("ipMode", ipMode)
        put("queryRateLimit", queryRateLimit)
        put("queryRateScope", queryRateScope)
        put("timingMask", timingMask)
        put("backgroundScanParallelism", backgroundScanParallelism)
        put("resolverTlsServerName", resolverTlsServerName)
        put("resolverTlsPin", resolverTlsPin)
        put("resolverDoTPort", resolverDoTPort)
        put("resolverDoHPort", resolverDoHPort)
        put("resolverDoHPath", resolverDoHPath)
        put("max", max.toJson())
    }

    companion object {
        const val TUNNEL_LEGACY = "legacy"
        const val TUNNEL_COTTENMAX = "cottenmax"

        const val PRESET_DEFAULT = "default"
        const val PRESET_SPEED = "speed"
        const val PRESET_SURVIVAL = "survival"
        const val PRESET_TCP_SURVIVAL = "tcp-survival"
        /** UI-only: compatibility with old Master/Storm servers. */
        const val PRESET_MASTER_STORM = "master-storm"

        const val MODE_PRESET = "preset"
        const val RATE_OFF = "off"
        const val SCOPE_TOTAL = "total"
        const val SCOPE_RESOLVER = "resolver"
        const val SCOPE_DOMAIN = "domain"
        const val MASK_OFF = "off"

        val tunnelModes = listOf(TUNNEL_LEGACY, TUNNEL_COTTENMAX)
        val configPresets = listOf(
            PRESET_DEFAULT, PRESET_SPEED, PRESET_SURVIVAL, PRESET_TCP_SURVIVAL, PRESET_MASTER_STORM,
        )
        val transportModes = listOf(
            MODE_PRESET, "auto", "udp", "tcp", "dot", "doh", "doh3", "doq",
        )
        val deliveryModes = listOf(
            MODE_PRESET, "txt", "txt-cname", "txt-https", "txt-aaaa", "all",
        )
        val qnameModes = listOf(MODE_PRESET, "off", "moderate", "aggressive")
        val ipModes = listOf(MODE_PRESET, "auto", "dual", "ipv4", "ipv6")
        /** `off` plus the rates WhiteDNS offers; the engine takes any integer. */
        val rateLimits = listOf(RATE_OFF, "2", "3", "5", "8", "10")
        val rateScopes = listOf(SCOPE_TOTAL, SCOPE_RESOLVER, SCOPE_DOMAIN)
        val timingMasks = listOf(MASK_OFF, "light", "strong")

        val DEFAULTS = CottenDnsSettings()

        fun fromJson(o: JSONObject?): CottenDnsSettings {
            if (o == null) return DEFAULTS
            val d = DEFAULTS
            return CottenDnsSettings(
                tunnelMode = o.optString("tunnelMode", d.tunnelMode),
                configPreset = o.optString("configPreset", d.configPreset),
                transportMode = o.optString("transportMode", d.transportMode),
                deliveryMode = o.optString("deliveryMode", d.deliveryMode),
                qnameMode = o.optString("qnameMode", d.qnameMode),
                ipMode = o.optString("ipMode", d.ipMode),
                queryRateLimit = o.optString("queryRateLimit", d.queryRateLimit),
                queryRateScope = o.optString("queryRateScope", d.queryRateScope),
                timingMask = o.optString("timingMask", d.timingMask),
                backgroundScanParallelism = o.optInt("backgroundScanParallelism", d.backgroundScanParallelism),
                resolverTlsServerName = o.optString("resolverTlsServerName", d.resolverTlsServerName),
                resolverTlsPin = o.optString("resolverTlsPin", d.resolverTlsPin),
                resolverDoTPort = o.optInt("resolverDoTPort", d.resolverDoTPort),
                resolverDoHPort = o.optInt("resolverDoHPort", d.resolverDoHPort),
                resolverDoHPath = o.optString("resolverDoHPath", d.resolverDoHPath),
                max = CottenMaxOptions.fromJson(o.optJSONObject("max")),
            ).normalized()
        }
    }

    // ---- TOML ----

    /**
     * The active domain set, primary first, as the engine builds it: one active
     * domain plus at most seven standbys, standby entries that repeat a primary
     * dropped. Used for the handshake-capacity check as well as STANDBY_DOMAINS,
     * so the two can never disagree.
     */
    private fun activeDomains(primaryDomain: String): Pair<List<String>, List<String>> {
        val primary = primaryDomain.split(',')
            .map { it.trim().trimEnd('.').lowercase() }
            .filter { it.isNotEmpty() }
            .distinct()
        val standbys = max.standbyList()
            .map { it.trim().trimEnd('.').lowercase() }
            .filter { it.isNotEmpty() }
            .filterNot { it in primary }
            .distinct()
            .take((8 - primary.size).coerceAtLeast(0))
        return primary to standbys
    }

    /**
     * Longest QNAME the initial CottenMax handshake needs.
     *
     * Max's HELLO uses 55 base32 characters under a `cottenmax-v1.` subtree plus
     * its shaping separators. A panel account domain can be long enough that the
     * handshake no longer fits a 101-character budget, so the safe QNAME floor
     * has to rise with it — and if even 253 cannot hold it, the domain cannot
     * carry a CottenMax session at all.
     */
    fun handshakeLength(primaryDomain: String): Int {
        val label = qnameLabelLength()
        val (primary, standbys) = activeDomains(primaryDomain)
        val all = primary + standbys
        if (all.isEmpty()) return 101
        return all.maxOf { domain ->
            "cottenmax-v1.$domain".length + 1 + 55 + 54 / label + if (max.labelCountJitter) 3 else 0
        }
    }

    /** True when no legal QNAME can carry this domain set's CottenMax handshake. */
    fun handshakeOverflows(primaryDomain: String): Boolean = handshakeLength(primaryDomain) > 253

    /**
     * The Cotten block appended to the Storm TOML.
     *
     * Key order and the conditions around each key follow WhiteDNS's
     * `CottenDnsSettingsRenderer`, because that file is the known-good shape for
     * these binaries. Keys the engine does not know are ignored by its TOML
     * decoder, so an omitted key means "engine default".
     */
    fun tomlBlock(primaryDomain: String = ""): String = buildString {
        val m = max.normalized()
        val compat = isCompatibility
        val (primary, standbys) = activeDomains(primaryDomain)

        // master-storm is compatibility, not a kernel preset: the engine's client
        // preset set stops at tcp-survival and rejects anything else, so the
        // app-level value expands to "default" plus the explicit forced keys.
        appendLine("CONFIG_PRESET = \"${configPresetForToml()}\"")
        appendLine("LEGACY_SESSION_ID = $compat")
        if (!compat) {
            appendLine("TUNNEL_MODE = \"$tunnelMode\"")
            appendCottenOptionsToml(m, primary, standbys)
        }
        appendLine("TERMINAL_UI = \"plain\"")
        appendLine("RESOLVER_IP_MODE = \"${resolverIpModeForToml()}\"")

        // Client-side only, so compatibility keeps them: a rate-limited network
        // throttles a legacy server just the same. All three are always present;
        // the unused scopes are 0.
        val rate = queryRateLimit.toIntOrNull() ?: 0
        appendLine("QUERY_RATE_LIMIT_PER_SECOND = ${if (queryRateScope == SCOPE_TOTAL) rate else 0}")
        appendLine("QUERY_RATE_LIMIT_PER_RESOLVER_PER_SECOND = ${if (queryRateScope == SCOPE_RESOLVER) rate else 0}")
        appendLine("QUERY_RATE_LIMIT_PER_DOMAIN_PER_SECOND = ${if (queryRateScope == SCOPE_DOMAIN) rate else 0}")
        appendLine("QUERY_TIMING_JITTER = ${when (timingMask) {
            "light" -> "0.3"
            "strong" -> "0.6"
            else -> "0.0"
        }}")

        val transport = transportForToml()
        appendLine("RESOLVER_TRANSPORT = \"$transport\"")
        appendEncryptedResolverToml(transport)
        appendLine("QUERY_TYPES = ${queryTypes().joinToString(prefix = "[", postfix = "]") { "\"$it\"" }}")

        // QNAME reshaping is reassembled correctly by CottenDNS and StormDNS, but
        // older MasterDNS variants are unverified, so compatibility pins the
        // classic 63-character labels.
        appendLine("QNAME_LABEL_LENGTH = ${qnameLabelLength()}")

        // Client-side startup behaviour, independent of the server generation.
        appendLine("FAST_CONNECT = true")
        // Only the sweep that continues behind a live tunnel; the initial scan
        // stays on the shared MTU_TEST_PARALLELISM_RESOLVERS.
        appendLine("MTU_BACKGROUND_PARALLELISM = ${backgroundScanParallelism.coerceIn(1, 100)}")

        // Resolver-hop hardening: no wire change, so both server generations keep it.
        appendLine("RESOLVER_RATE_LIMIT_ENABLED = true")
        appendLine("DNS_RANDOMIZE_QUERY_ID = true")
        appendLine("DNS_QNAME_CASE_RANDOMIZATION = false")
        appendLine("RESOLVER_IGNORE_INJECTED_NXDOMAIN = true")

        // CottenDNS-only optimisation suite, on every non-compatibility profile.
        // Adaptive duplication amplifies query volume and EDNS cookies change the
        // wire shape, so neither may leak into a legacy profile.
        if (!compat) {
            appendLine("ADAPTIVE_DUPLICATION = true")
            appendLine("DUPLICATION_PREFER_DISTINCT_DOMAINS = true")
            appendLine("ADAPTIVE_DUPLICATION_TARGET_DELIVERY = ${if (configPreset == PRESET_SURVIVAL) "0.97" else "0.95"}")
            appendLine("DNS_EDNS_COOKIE = true")
            appendLine("EDNS_UDP_SIZE = ${if (configPreset == PRESET_SURVIVAL) 1232 else 4096}")
            appendLine("MTU_PROBE_SAMPLES = ${if (configPreset == PRESET_SURVIVAL) 5 else 1}")
            appendLine("MTU_MAX_LOSS = ${if (configPreset == PRESET_SURVIVAL) "0.5" else "0.0"}")
            appendLine("MTU_ADAPTIVE_GROUPING = true")
            appendLine("MTU_GROUP_GAP_RATIO = 0.25")
        } else {
            // Classic single global MTU scan. Emitted explicitly so the two scan
            // styles cannot conflict when a profile switches type.
            appendLine("ADAPTIVE_DUPLICATION = false")
            appendLine("DUPLICATION_PREFER_DISTINCT_DOMAINS = false")
            appendLine("DNS_EDNS_COOKIE = false")
            appendLine("MTU_ADAPTIVE_GROUPING = false")
            appendLine("MTU_PROBE_SAMPLES = 1")
            appendLine("MTU_MAX_LOSS = 0.0")
        }
    }

    /** Everything the CottenMax block carries, gated on a real Max session. */
    private fun StringBuilder.appendCottenOptionsToml(
        m: CottenMaxOptions,
        primary: List<String>,
        standbys: List<String>,
    ) {
        val transport = transportForToml()
        // Padding and HTTP/3 fallback are not Max-only: they ride whatever
        // resolver hop the profile chose.
        if (transport in setOf("dot", "doh", "doh3", "doq") && m.dnsPaddingBlockSize > 0) {
            appendLine("DNS_PADDING_BLOCK_SIZE = ${m.dnsPaddingBlockSize}")
        }
        if (transport == "doh3" && m.doh3FallbackToDoh) {
            appendLine("RESOLVER_HTTP3_FALLBACK = true")
        }
        if (!isCottenMax) return

        appendLine("COTTENMAX_TRAFFIC_PROFILE = \"${m.trafficProfile}\"")
        appendLine("COTTENMAX_LOW_REDUCTION_PERCENT = ${m.lowReductionPercent}")
        if (standbys.isNotEmpty()) {
            appendLine("STANDBY_DOMAINS = ${standbys.joinToString(prefix = "[", postfix = "]") { tomlString(it) }}")
        }
        appendLine("COTTENMAX_FAILOVER_AFTER_MILLISECONDS = ${m.failoverAfterMs}")

        // The handshake floor wins over the user's number: a smaller SAFE_QNAME
        // than the HELLO needs would strand the session on a domain that cannot
        // carry it.
        val safeQName = maxOf(m.safeQName, handshakeLength(primary.joinToString(",")))
        appendLine("COTTENMAX_SAFE_QNAME = $safeQName")
        appendLine("COTTENMAX_MAX_QNAME = ${maxOf(m.maxQName, safeQName)}")
        appendLine("COTTENMAX_MAX_ANSWER = ${m.maxAnswer}")
        appendLine("COTTENMAX_MAX_PATH_WINDOW = ${m.maxPathWindow}")
        appendLine("COTTENMAX_MAX_INFLIGHT = ${m.maxInflight}")
        appendLine("COTTENMAX_FEC_DOWNLOAD_ENABLED = ${m.fecDownloadEnabled}")
        appendLine("COTTENMAX_FEC_DATA_SHARDS = ${m.fecDataShards}")
        appendLine("COTTENMAX_FEC_PARITY_SHARDS = ${m.fecParityShards}")
        appendLine("COTTENMAX_SESSION_IDLE_MILLISECONDS = ${m.sessionIdleMs}")
        appendLine("COTTENMAX_HOLD_MILLISECONDS = ${m.holdMs}")
        appendLine("QNAME_LABEL_COUNT_JITTER = ${m.labelCountJitter}")
        if (m.qnameLossGuard) appendLine("COTTENMAX_QNAME_LOSS_GUARD = true")

        appendLine("RESOLVER_DISCOVERY_ENABLED = ${m.discoveryEnabled}")
        if (m.discoveryEnabled) {
            appendLine("RESOLVER_DISCOVERY_COUNTRY = ${tomlString(m.discoveryCountry)}")
            appendLine("RESOLVER_DISCOVERY_SAMPLE_RANGES = ${m.discoverySampleRanges}")
            appendLine("RESOLVER_DISCOVERY_WANT = ${m.discoveryWant}")
            appendLine("RESOLVER_DISCOVERY_CONCURRENCY = ${m.discoveryConcurrency}")
            appendLine("RESOLVER_DISCOVERY_PACE_MILLISECONDS = ${m.discoveryPaceMs}")
            val candidates = m.discoveryCandidateList()
            if (candidates.isNotEmpty()) {
                appendLine("RESOLVER_DISCOVERY_CANDIDATES = ${candidates.joinToString(prefix = "[", postfix = "]") { tomlString(it) }}")
            }
            if (m.discoveryCacheEnabled) {
                appendLine("RESOLVER_DISCOVERY_CACHE_FILE = \"cottendns-discovery-cache.json\"")
                appendLine("RESOLVER_DISCOVERY_NETWORK_ID = ${tomlString(m.discoveryNetworkId)}")
            }
        }
    }

    /** TLS material and the port of whichever encrypted transport is in use. */
    private fun StringBuilder.appendEncryptedResolverToml(transport: String) {
        if (transport !in setOf("dot", "doh", "doh3", "doq")) return
        if (resolverTlsServerName.isNotBlank()) {
            appendLine("RESOLVER_TLS_SERVER_NAME = ${tomlString(resolverTlsServerName.trim())}")
        }
        if (resolverTlsPin.isNotBlank()) {
            appendLine("RESOLVER_TLS_PIN = ${tomlString(resolverTlsPin.trim())}")
        }
        when (transport) {
            // DoQ shares the DoT port field, as the reference renderer does.
            "doq", "dot" -> appendLine("RESOLVER_DOT_PORT = ${resolverDoTPort.coerceIn(1, 65535)}")
            else -> {
                appendLine("RESOLVER_DOH_PORT = ${resolverDoHPort.coerceIn(1, 65535)}")
                appendLine("RESOLVER_DOH_PATH = ${tomlString(resolverDoHPath.trim().ifEmpty { "/dns-query" })}")
            }
        }
    }

    /** Maps an app-level preset to the engine's own CONFIG_PRESET vocabulary. */
    fun configPresetForToml(): String {
        if (isCompatibility) return PRESET_DEFAULT
        return when (configPreset) {
            PRESET_SPEED, PRESET_SURVIVAL, PRESET_TCP_SURVIVAL -> configPreset
            else -> PRESET_DEFAULT
        }
    }

    /** The transport that ends up on the wire, after compatibility forcing. */
    fun transportForToml(): String = when {
        isCompatibility -> "udp"
        transportMode != MODE_PRESET -> transportMode
        configPreset == PRESET_TCP_SURVIVAL -> "tcp"
        else -> "auto"
    }

    /**
     * Compatibility forces "auto": a legacy MasterDNS/StormDNS server may publish
     * no IPv6 resolvers, and pinning "ipv6"/"dual" would strand the client on an
     * empty pool. Otherwise an explicit choice wins and "preset" defers to the
     * engine's own "auto".
     */
    fun resolverIpModeForToml(): String = when {
        isCompatibility -> "auto"
        ipMode != MODE_PRESET -> ipMode
        else -> "auto"
    }

    /**
     * The record types the engine rotates over. TXT-only by default: on filtered
     * networks the non-TXT types (HTTPS especially) are often dropped, so
     * rotating to them costs retransmits. An explicit delivery mode overrides the
     * preset; compatibility is TXT-only, which is all an old server answers.
     */
    fun queryTypes(): List<String> = when {
        isCompatibility -> listOf("TXT")
        deliveryMode != MODE_PRESET -> when (deliveryMode) {
            "txt" -> listOf("TXT")
            "txt-cname" -> listOf("TXT", "CNAME")
            "txt-https" -> listOf("TXT", "HTTPS")
            "txt-aaaa" -> listOf("TXT", "AAAA")
            // NULL and AAAA ride the same hop the server already answers on;
            // oversized frames fall back to CNAME/TXT in the engine.
            "all" -> listOf("TXT", "CNAME", "NULL", "HTTPS", "AAAA")
            else -> listOf("TXT")
        }
        configPreset == PRESET_SPEED -> listOf("TXT", "HTTPS")
        configPreset == PRESET_SURVIVAL -> listOf("TXT", "CNAME", "HTTPS", "A")
        configPreset == PRESET_TCP_SURVIVAL -> listOf("TXT", "HTTPS")
        else -> listOf("TXT")
    }

    /**
     * 63 is the DNS label ceiling and the compatibility value; survival trades a
     * shorter label for a smaller query, and the explicit modes override both.
     */
    fun qnameLabelLength(): Int = when {
        isCompatibility -> 63
        qnameMode == "off" -> 63
        qnameMode == "moderate" -> 42
        qnameMode == "aggressive" -> 32
        configPreset == PRESET_SURVIVAL -> 42
        else -> 63
    }

    private fun tomlString(value: String): String = buildString {
        append('"')
        value.forEach { char -> when (char) {
            '\\' -> append("\\\\")
            '"' -> append("\\\"")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            else -> append(char)
        } }
        append('"')
    }
}
