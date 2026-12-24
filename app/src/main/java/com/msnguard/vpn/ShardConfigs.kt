package com.msnguard.vpn

import com.msnguard.vpn.shard.toShardNode
import com.msnguard.vpn.shard.toShardProfile

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.URLDecoder
import java.util.Locale
import com.msnguard.vpn.profiled

/**
 * One proxy node from the SHARD subscription, and the xray config that runs it.
 *
 * ## Where these come from
 *
 * A single subscription URL, refreshed by [ShardSubscription]. The user never
 * sees it, never pastes anything, and has no list to pick from — the whole
 * transport is one button. That is deliberate: every other app in this space
 * makes the user curate a config list, and the point of SHARD is that they do not.
 *
 * ## Why the parameters are carried verbatim
 *
 * The subscription's own `fm` (finalmask), `cs` (cipherSuites) and `fp`
 * (fingerprint) values are the entire reason this transport works on Iranian
 * carriers, and they are numerically interlocked. Measured against a real
 * ClientHello (OpenSSL 3.0.2, 536 bytes on the wire):
 *
 * ```
 *   TLS record header       5 bytes (outside the payload)
 *   payload[ 0.. 4)  handshake header
 *   payload[ 4.. 6)  client_version
 *   payload[ 6..38)  random (32)
 *   payload[38..71)  session_id (1+32)
 *   payload[71..73)  cipher-suite list length
 *   payload[73..99)  13 suites x 2 = 26
 *   payload[99..  )  extensions  <- SNI lives here
 * ```
 *
 * `lengths: ["5","94","1"]` gives `5+94 = 99`, which is exactly the end of the
 * cipher-suite list, and the trailing `"1"` re-frames every remaining byte —
 * the whole extension block, SNI included — as its own TLS record. That only
 * lands on 99 while the suite list is exactly those 13 entries, which is what
 * `cs` pins and what `fp=unsafe` (uTLS off: no GREASE, no extension shuffling,
 * no padding) keeps stable. The second rule's `109` is `(5+5) + (5+94)`, i.e.
 * the two records the first rule produced, counted with their headers.
 *
 * Change any one of those three and the other two stop meaning anything. So we
 * do not normalise, reorder, "improve" or supply defaults for them. They are
 * copied from the subscription into the config untouched, and a node whose
 * parameters we do not understand is dropped rather than guessed at.
 */
data class ShardNode(
    /** `vless` or `trojan`. */
    val protocol: String,
    /** UUID for VLESS, password for Trojan. */
    val credential: String,
    val address: String,
    val port: Int,
    /** `ws` today; kept general because the subscription may add others. */
    val network: String,
    /** `tls` or `none`. */
    val security: String,
    /** WebSocket path, already percent-decoded. */
    val path: String,
    /** The `Host` header, which is also the SNI when TLS is on. */
    val host: String,
    /** `sni` when present, else [host]. */
    val serverName: String,
    /** `fp` — practically always `unsafe`; see the class doc. */
    val fingerprint: String,
    /** `cs`, the colon-separated cipher-suite list. Empty when absent. */
    val cipherSuites: String,
    /** `fm`, a raw JSON object. Empty when absent. */
    val finalMask: String,
    /** `alpn`, comma-separated. Empty when absent. */
    val alpn: String,
    /** `ech`, e.g. "cloudflare-ech.com+udp://1.1.1.1". Empty when absent. Verbatim from subscription. */
    val echConfigList: String,
    /** `echOutbound`, raw JSON outbound for ECH query. Empty when absent. Verbatim. */
    val echOutbound: String,
    /** `insecure`/`allowInsecure` — true means skip cert verify. False by default (same as upstream). */
    val allowInsecure: Boolean,
    /** `vcn` verifyPeerCertByName. Empty when absent. Verbatim. */
    val verifyPeerCertByName: String,
    /** `pcs` pinnedPeerCertSha256. Empty when absent. Verbatim. */
    val pinnedPeerCertSha256: String,
    /** `flow` for VLESS (xtls-rprx-vision etc). Empty when absent. Verbatim. */
    val flow: String,
    /** `pbk` REALITY public key. Empty when absent. Verbatim. */
    val realityPublicKey: String,
    /** `sid` REALITY shortId. Empty when absent. Verbatim. */
    val realityShortId: String,
    /** `spx` REALITY spiderX. Empty when absent. Verbatim. */
    val realitySpiderX: String,
    /** `pqv` REALITY mldsa65Verify. Empty when absent. Verbatim. */
    val realityMldsa65Verify: String,
    /**
     * `extra`, a raw JSON object. Empty when absent.
     *
     * Only xhttp nodes carry it, and only for `xmux` so far: the publisher's
     * xhttp nodes ship `extra={"xmux":{"maxConnections":1,"maxReuseTimes":0}}`,
     * which is how many HTTP requests share one connection on that transport.
     * The fork reads `extra` as an override applied on top of `xhttpSettings`
     * (infra/conf/transport_method.go, SplitHTTPConfig.Build), so it is copied
     * verbatim the same way [finalMask] is: re-deriving xmux settings here would
     * fork the publisher's tuning into a second place that drifts.
     */
    val extra: String,
    /** The `#fragment` label, decoded. Diagnostic only — never shown as-is. */
    val label: String,
    /** Encryption/cipher (shadowsocks method, vmess `scy`, vless `encryption`).
     *  "" means unspecified; the outbound builder falls back per protocol. */
    val method: String = "",
    /** vmess `aid`. 0 for every other protocol. */
    val alterId: Int = 0,
    /**
     * The profile this node was parsed from, verbatim.
     *
     * Kept so rendering the outbound never goes through a lossy field-by-field
     * copy: every parameter the link carried (dialMode, tut, curvePreferences,
     * kcp mtu/tti, targetStrategy, …) is still there when [toShardProfile] runs.
     * Never null for a parsed node.
     */
    val source: com.msnguard.vpn.shard.ShardProfile? = null,
    /**
     * Parameters this link asked for that the pinned core cannot carry, in
     * words (see ShardOutboundBuilder.notes). Logged once per node when the
     * pool is built — a dropped parameter is never silent.
     */
    val unsupported: List<String> = emptyList(),
) {
    /**
     * Stable identity, used as the health-memory key and for dedupe.
     *
     * Deliberately excludes [label]: the publisher rewrites those labels on every
     * rebuild (they carry a rotating hex suffix), and keying on them would throw
     * away every node's measured latency once a day for no reason.
     */
    val key: String
        get() = "$protocol|$credential|$address|$port|$network|$security|$path|$host|$echConfigList|$echOutbound|$flow"

    /** What the UI may show. Never the raw label, which carries other people's channel ads. */
    val displayName: String
        get() = "$address:$port"

    /**
     * Two-letter country of the exit, or empty when the publisher did not say.
     *
     * Read out of [label], which is the only place the information exists: every
     * node in this pool resolves to a Cloudflare edge, so the address tells us
     * nothing about where traffic actually leaves. Two shapes appear in the live
     * subscription and both are handled:
     *
     * ```
     *   CA 🇨🇦 | @Raydikalx | 5897B0 | 443 | 5e719c   → leading ISO code
     *   🇺🇸 | @source | US983|2.6MB/s|…            → flag emoji only
     * ```
     *
     * A flag emoji is two regional-indicator code points, each exactly 0x1F1E6
     * above its ASCII letter, so it decodes back to the ISO pair arithmetically.
     * Nodes labelled only with a channel handle (`@DeltaKroneckerGithub`) have no
     * country at all and yield an empty string — the caller falls back to the
     * measured exit rather than inventing one.
     */
    val countryCode: String
        get() {
            val trimmed = label.trimStart()
            // Leading ISO pair, e.g. "CA 🇨🇦 | …". Must be followed by a
            // separator so a handle like "USAvpn" cannot masquerade as one.
            if (trimmed.length >= 2 &&
                trimmed[0] in 'A'..'Z' && trimmed[1] in 'A'..'Z' &&
                (trimmed.length == 2 || trimmed[2] == ' ' || trimmed[2] == '|')
            ) {
                return trimmed.substring(0, 2)
            }
            // Otherwise the first regional-indicator pair anywhere in the label.
            var index = 0
            while (index < trimmed.length) {
                val point = trimmed.codePointAt(index)
                if (point in 0x1F1E6..0x1F1FF) {
                    val next = index + Character.charCount(point)
                    if (next < trimmed.length) {
                        val second = trimmed.codePointAt(next)
                        if (second in 0x1F1E6..0x1F1FF) {
                            return charArrayOf(
                                ('A' + (point - 0x1F1E6)),
                                ('A' + (second - 0x1F1E6)),
                            ).concatToString()
                        }
                    }
                }
                index += Character.charCount(point)
            }
            return ""
        }
}

/**
 * Parses the subscription body and renders xray configs.
 *
 * Kept separate from [ShardManager] so it can be reasoned about — and, later,
 * unit-tested — without a live process or a network.
 */
object ShardConfigs {

    private const val TAG = "ShardConfigs"

    /** 3.5.50 item 4: inbound tags the single tunnel owns; a helper may not reuse one. */
    private val TUNNEL_INBOUND_TAGS = setOf("in", "in-http")

    /** SharedPreferences key for user's custom Cloudflare IP. */
    private const val CUSTOM_CF_IP_PREF = "shard_custom_cf_ip"

    /**
     * Schemes we can actually run. Anything else in the file is skipped.
     *
     * `vless` and `trojan` are xray outbounds; every SHARD node races and runs
     * on xray.
     */

    /**
     * Get the user's custom Cloudflare IP, if set.
     * Returns empty string if not set.
     */
    private fun getCustomCfIp(context: Context): String =
        context.profiled()
            .getString(CUSTOM_CF_IP_PREF, "")?.trim().orEmpty()

    /**
     * Whether the user has pinned every outbound to one custom Cloudflare IP.
     *
     * Public because [ShardEdges.expand] needs it: with a custom IP the edge
     * fan-out is meaningless — every variant's address is overwritten with the
     * same IP at outbound-build time ([outbound]), so `expand` would emit N
     * near-identical candidates that all race the one address. Collapsing the
     * fan-out keeps the pool honest (one entry per node) and the race cheap.
     */
    fun hasCustomIp(context: Context): Boolean = getCustomCfIp(context).isNotEmpty()

    /**
     * Clear the user's custom Cloudflare IP.
     */
    fun clearCustomCfIp(context: Context) {
        context.profiled()
            .edit()
            .remove(CUSTOM_CF_IP_PREF)
            .apply()
    }

    /**
     * Streams per multiplexed connection, and per XUDP connection.
     *
     * See [muxFor] for why mux is used at all and why UDP needs its own setting.
     */
    private const val MUX_CONCURRENCY = 8
    private const val XUDP_CONCURRENCY = 16

    /** Tag of the DoH outbound added to every plain-SHARD tunnel. See [dohOutbound]. */
    private const val DOH_OUTBOUND_TAG = "doh-resolver"

    /**
     * Parse a subscription body into nodes, in file order.
     *
     * The file is plain text, one URL per line, with `#`-prefixed metadata lines
     * (`#profile-title`, `#profile-update-interval`, a generation banner). Those
     * are skipped, not parsed: the update interval in particular is the
     * publisher's advice, and honouring it would make our refresh cadence depend
     * on a value a third party can change at will.
     *
     * Malformed lines are dropped silently rather than failing the batch. A
     * subscription is a third-party file; one bad entry must not cost the user
     * every other node in it.
     */
    fun parse(body: String): List<ShardNode> = parseCounted(body).first

    /**
     * Parse and report what the body actually held.
     *
     * Every line that is a config stays: two links that differ in one fragment
     * mask, cipher-suite list or path are different nodes, and the old key-based
     * dedupe threw one of them away. Only a line that is byte-for-byte identical
     * to an earlier one is dropped (see ShardImport), which is what the publisher
     * means by a duplicate. [ShardImport.Counts] lets the caller log raw lines
     * against what was read, so the two numbers can be checked to add up.
     */
    fun parseCounted(body: String): Pair<List<ShardNode>, com.msnguard.vpn.shard.ShardImport.Counts> {
        val batch = com.msnguard.vpn.shard.ShardImport.parseBatchCounted(body)
        val out = mutableListOf<ShardNode>()
        for (pr in batch.profiles) {
            val node = pr.toShardNode()
            // An IPv6 literal in brackets or a port outside the range cannot be
            // dialled by the core in this shape; counted by ShardImport as read.
            if (node.address.contains("[") || node.address.contains("]")) continue
            if (node.port !in 1..65535) continue
            out.add(node.copy(unsupported = com.msnguard.vpn.shard.ShardOutboundBuilder.notes(pr)))
        }
        return out to batch.counts
    }

    private fun parseOne(line: String): ShardNode? = try {
        val pr = com.msnguard.vpn.shard.ShardImport.parseOne(line) ?: return null
        pr.toShardNode()
    } catch (_: Exception) { null }

    /**
     * Split a query string without letting one bad pair kill the rest.
     *
     * Hand-rolled rather than `Uri.getQueryParameter` because the `fm` value is a
     * JSON object with braces, quotes and colons in it, and Android's parser is
     * fine with that but returns null for the whole query if any pair is
     * malformed. Percent-decoding is applied per value.
     */
    private fun parseQuery(query: String): Map<String, String> {
        if (query.isEmpty()) return emptyMap()
        val out = HashMap<String, String>()
        query.split('&').forEach { pair ->
            if (pair.isEmpty()) return@forEach
            val name = pair.substringBefore('=', "")
            if (name.isEmpty()) return@forEach
            out[name.lowercase(Locale.US)] = decode(pair.substringAfter('=', ""))
        }
        return out
    }

    private fun decode(value: String): String = try {
        URLDecoder.decode(value, "UTF-8")
    } catch (_: Exception) {
        value
    }

    // ------------------------------------------------------------ rendering

    /**
     * Build the outbound object for one node.
     *
     * @param context for reading user's custom Cloudflare IP
     * @param node the SHARD node
     * @param tag the outbound tag routing rules will point at.
     */
    fun outbound(context: Context, node: ShardNode, tag: String, mux: Boolean = true, useCustomIp: Boolean = true): JSONObject {
        // 3.5.48: an imported V2 config is a pinned node whose address is what
        // the user wrote; the SHARD pool's custom Cloudflare IP must not replace
        // it (startPinned passes useCustomIp = false). Where the replacement is
        // applied — the SHARD pool path only — it is said in the log.
        val customIp = if (useCustomIp) getCustomCfIp(context) else ""
        val profile = node.toShardProfile().apply {
            if (customIp.isNotEmpty()) {
                val original = server.orEmpty()
                server = customIp
                if (original != customIp) {
                    ConnectionLog.record("SHARD: server $original replaced by the custom IP $customIp")
                }
            }
            // ECH lookup pair fallback: only a DNS-verified pair replaces the
            // subscription value (same outer name preferred) — otherwise
            // verbatim, so carriers where the original pair still works are
            // byte-identical to before (see EchEndpointRoster doc).
            echConfigList = com.msnguard.vpn.EchEndpointRoster.substitutePair(context, echConfigList).takeIf { it.isNotBlank() }
        }
        val out = com.msnguard.vpn.shard.ShardOutboundBuilder.outbound(profile, tag)
        // Multiplex lives in settings in the pinned core: the outbound-level
        // "mux" object is ignored with a warning, so it is written where the
        // core reads it (VLESS/VMess only — see [muxFor]).
        if (mux) {
            muxFor(node)?.let { out.getJSONObject("settings").put("multiplex", it) }
        }
        // Preserve xhttp alpn h2 default when empty (builder already does tls, but old code added h2 for xhttp none)
        // ShardOutboundBuilder handles tls alpn via profile, but keeps xhttp none -> builder adds finalMask only;
        // old outbound added alpn h2 for xhttp+tls empty — mimic if needed:
        if (node.network == "xhttp" && node.security == "tls" && node.alpn.isEmpty()) {
            try {
                val ss = out.optJSONObject("streamSettings")
                val tls = ss?.optJSONObject("tlsSettings")
                if (tls != null && !tls.has("alpn")) tls.put("alpn", org.json.JSONArray().put("h2"))
            } catch (_: Exception) {}
        }
        return out
    }

    /**
     * Connection multiplexing for [node], or null when it must not be used.
     *
     * ## Why xhttp does not need it, and gets it anyway
     *
     * XHTTP has its own multiplexer — `xmux`, configured through `extra` and
     * applied by the fork inside the transport (transport/internet/splithttp,
     * XmuxManager). Layering xray's SOCKS-side `mux` on top would be a second
     * multiplexer for no benefit, so on xhttp this stays on for the same reason
     * it does on ws — [ShardSocksFront] forwards UDP as XUDP, and the
     * `xudpConcurrency`/`xudpProxyUDP443` pair below is what makes DNS answer on
     * this transport. Neither is a transport choice; both ride the inbound.
     *
     * ## Why this is the single biggest speed win available here
     *
     * Without mux every TCP flow the phone opens becomes its own WebSocket over
     * its own TLS handshake to the node, and each of those handshakes is
     * deliberately slowed down by the `fm` fragmenter — the published profile
     * splits the ClientHello into ~110 one-byte TCP segments with a 1 ms delay
     * between them, so the handshake alone costs the better part of a second
     * before any request is sent. That cost is paid per flow, and a single web
     * page opens ten of them.
     *
     * Measured against the live pool with the real pinned binary (one node,
     * 10 parallel 32 KB fetches, three rounds):
     *
     * ```
     *   without mux   1096 / 1045 / 1014 ms      20 TCP connections to the node
     *   with mux       914 /  181 /  180 ms       2 TCP connections to the node
     * ```
     *
     * The first round is equal because the shared connection is still being
     * built; everything after it reuses it. On a captured session the count of
     * one-byte fragmented segments fell from 6797 to 672 for identical work,
     * which is also why this helps battery: those segments are radio wake-ups.
     *
     * Interactive latency while a bulk download is running (the case the user
     * described as "speed jumps around") improved in the same test from a
     * median of 824 ms to 117 ms, because a new request no longer has to
     * complete a fresh fragmented handshake behind the transfer.
     *
     * ## Why VLESS only
     *
     * Trojan nodes break outright. Verified three times over the whole live
     * pool: with mux enabled the three reachable Trojan nodes (indices 4, 5 and
     * 40 of the seed) failed every probe while all twenty VLESS nodes kept
     * working, and xray logged nothing — the flows simply never complete. So
     * mux is applied per protocol rather than globally.
     *
     * ## Why xudpConcurrency is not optional
     *
     * `mux.enabled` alone routes UDP through the mux too, and the fork's plain
     * UDP-over-mux path did not deliver a single DNS answer in testing
     * (12 queries, all timed out). Setting `xudpConcurrency` switches UDP to
     * XUDP, which was verified to answer 10 of 12 — better than the no-mux
     * baseline on the same node in the same minute. Since SHARD carries all DNS
     * and QUIC over SOCKS UDP, shipping mux without this would trade speed for
     * a tunnel that cannot resolve names.
     */
    private fun muxFor(node: ShardNode): JSONObject? {
        if (node.protocol != "vless" && node.protocol != "vmess") return null
        return com.msnguard.vpn.shard.ShardOutboundBuilder.multiplex(
            maxInnerConns = MUX_CONCURRENCY,
            xudpMaxInnerConns = XUDP_CONCURRENCY,
            xudpProxyUDP443 = "skip",
        )
    }

    /**
     * Config for the probe phase: N nodes, N loopback SOCKS inbounds, one process.
     *
     * One process for the whole race rather than one per node, because 45
     * processes on a phone is not a plan. Each inbound is wired to exactly one
     * outbound by an `inboundTag` rule, so a request sent to port `basePort + i`
     * can only leave through node `i` — that is what makes the measurement
     * attributable.
     *
     * `blackhole` is FIRST in the outbound list, which makes it the default.
     * Anything that misses every rule is dropped instead of leaking out over the
     * carrier link and being counted as a success. Free-Configs' own health check
     * does the same thing, and for the same reason.
     */
    fun probeConfig(context: Context, nodes: List<ShardNode>, basePort: Int): String =
        probeBatch(context, nodes, basePort).config

    /**
     * The probe config plus what could not be built for each node.
     *
     * A node whose outbound cannot be represented in the pinned core's shape is
     * left out (its inbound is not created, and [ProbeBatch.buildErrors] says
     * why) instead of breaking the whole config: one bad line in a subscription
     * must not cost the test of every other node.
     */
    class ProbeBatch(
        val config: String,
        /** Loopback port per input index, or -1 when the node was left out. */
        val ports: IntArray,
        /** Reason per input index for nodes left out of the config. */
        val buildErrors: Map<Int, String>,
    )

    fun probeBatch(
        context: Context,
        nodes: List<ShardNode>,
        basePort: Int,
        /**
         * 3.5.48: checked between nodes and before each helper check so a user
         * cancel ends batch building at once instead of waiting for the next
         * core check. Nodes still unbuilt when it turns true are reported as
         * "cancelled".
         */
        cancel: () -> Boolean = { false },
        /**
         * 3.5.46: the core's own verdict over an ECH helper body — null when it
         * loads, else the core's words. ShardRealDelayTester passes
         * [ShardCoreCheck.outboundProblem]; a null here keeps the shape check
         * only (JVM tests have no core binary to run).
         */
        /**
         * 3.5.51 piece-two item 5: judges the node inside the tunnel's own config.
         * Fix item 4: it receives the port this node's inbound really listens on
         * (basePort + index), so it judges the config the probe will load — not
         * the first node's port for every node. Its answer is kept verbatim:
         * it is already the whole reason, the same words the single paths give.
         */
        tunnelCheck: ((ShardNode, Int) -> String?)? = null,
        helperCheck: ((JSONObject) -> String?)? = null,
    ): ProbeBatch {
        val inbounds = JSONArray()
        val outbounds = JSONArray().put(
            JSONObject().apply {
                put("tag", "blackhole")
                put("protocol", "blackhole")
            }
        )
        val rules = JSONArray()
        val ports = IntArray(nodes.size) { -1 }
        val buildErrors = HashMap<Int, String>()
        // 3.5.45: every tag this batch already owns — the inbounds and the
        // outbound tags of every position, not only the ones written so far —
        // so an ECH helper outbound cannot take a tag a later node needs.
        val usedTags = HashSet<String>()
        usedTags.add("blackhole")
        for (i in nodes.indices) {
            usedTags.add("in-$i")
            usedTags.add("out-$i")
        }
        // 3.5.48: a shared helper is answered once per batch build — including an
        // Unchecked answer — instead of once per node. The cache holds definite
        // verdicts across rounds; this map holds the whole answer for this round.
        val helperMemo = HashMap<String, String?>()
        for (index in nodes.indices) {
            if (cancel()) {
                for (j in index until nodes.size) buildErrors[j] = "cancelled"
                break
            }
            val node = nodes[index]
            val tag = "out-$index"
            // 3.5.48: building this node's own outbound and its ECH helper is
            // inside error management: a bad node must not stop the healthy
            // ones after it from being tried.
            val built: Pair<JSONObject, JSONObject?>? = try {
                outbound(context, node, tag, mux = false) to
                    com.msnguard.vpn.shard.ShardOutboundBuilder.echOutbound(node.toShardProfile())
            } catch (e: Exception) {
                buildErrors[index] = e.message ?: e.javaClass.simpleName
                null
            }
            if (built == null) continue
            val outboundJson = built.first
            val ech = built.second
            // 3.5.46: a helper body the core itself refuses would make the core
            // refuse the WHOLE batch config, taking every healthy node with it.
            // Ask the core before the node enters the batch: the broken one
            // leaves alone with the core's own reason in its buildErrors entry.
            // 3.5.48: an exception thrown by the checker or the helper append
            // also drops only this node, never the batch.
            if (ech != null && (helperCheck != null || tunnelCheck != null)) {
                // 3.5.51 piece-two item 5: production passes tunnelCheck, which
                // judges the helper inside this node's own tunnel config and
                // answers with the whole refusal; helperCheck stays the JVM seam.
                val why: String? = if (tunnelCheck != null) {
                    try {
                        tunnelCheck.invoke(node, basePort + index)
                    } catch (e: Exception) {
                        "not checked: " + (e.message ?: e.javaClass.simpleName)
                    }
                } else {
                    val key = ech.toString()
                    // 3.5.50 item 5: a check that throws is remembered for the round
                    // as well — otherwise every node sharing that helper calls the
                    // checker again and pays the same failure per node.
                    if (!helperMemo.containsKey(key)) {
                        // 3.5.51 item 2: a helper tag that is one of the tunnel's own
                        // tags is refused here with the same clear reason the tunnel
                        // gives, so the batch and the tunnel agree. Only this node
                        // leaves the batch.
                        val tagClash = ShardCoreCheck.helperTagConflict(ech, ShardCoreCheck.TUNNEL_TAGS)
                        helperMemo[key] = if (tagClash != null) tagClash else try {
                            helperCheck!!.invoke(ech)
                        } catch (e: Exception) {
                            "not checked: " + (e.message ?: e.javaClass.simpleName)
                        }
                    }
                    helperMemo[key]
                }
                if (why != null) {
                    // 3.5.51 piece-two fix item 4: the tunnel check's answer is
                    // the whole reason (it names the field itself) and is kept
                    // verbatim, so the batch, the single paths and the tunnel
                    // refuse with exactly the same words and no second
                    // "echOutbound:" is put in front of it. The legacy helper
                    // seam answers with the core's bare words, so it gets the
                    // field name once, here.
                    buildErrors[index] =
                        if (tunnelCheck != null || why.startsWith("echOutbound")) why else "echOutbound: $why"
                    continue
                }
            }
            // The node's JSON is assembled into locals first and committed only
            // when the whole node succeeded, so a later failure cannot leave a
            // half node (proxy without its helper) in the batch.
            try {
                val inboundJson = JSONObject().apply {
                    put("tag", "in-$index")
                    put("listen", "127.0.0.1")
                    put("port", basePort + index)
                    put("protocol", "socks")
                    put(
                        "settings",
                        JSONObject().apply {
                            put("auth", "noauth")
                            // UDP off on probe inbounds: the probe is one HTTP
                            // request and a UDP associate would only add sockets.
                            put("udp", false)
                        }
                    )
                }
                // No mux during the probe: it is a short request, so a
                // multiplexed connection would add setup for no benefit, and
                // the number being measured must be the node's own latency.
                val nodeOutbounds = JSONArray().put(outboundJson)
                val usedCopy = HashSet(usedTags)
                // 3.5.45: the helper the proxy names, appended after the proxy
                // as the reference appends it; a tag another config in this
                // batch already owns is renumbered and the proxy follows it.
                if (ech != null) appendEchOutbound(nodeOutbounds, outboundJson, ech, usedCopy)
                val ruleJson = JSONObject().apply {
                    put("type", "field")
                    put("inboundTag", JSONArray().put("in-$index"))
                    put("outboundTag", tag)
                }
                for (i in 0 until nodeOutbounds.length()) outbounds.put(nodeOutbounds.get(i))
                usedTags.addAll(usedCopy)
                inbounds.put(inboundJson)
                rules.put(ruleJson)
                ports[index] = basePort + index
            } catch (e: Exception) {
                ports[index] = -1
                buildErrors[index] = "could not build the node's config: " +
                    (e.message ?: e.javaClass.simpleName)
            }
        }
        val config = JSONObject().apply {
            // "warning": a few dozen extra lines bought by real failure causes
            // (TLS alert, ECH fallback, transport write). Kept low enough not to
            // drown the ConnectionLog; "none" would hide the lines that explain
            // why every node timed out.
            put("log", JSONObject().apply {
                put("loglevel", "warning")
                put("access", "none")
            })
            put("inbounds", inbounds)
            put("outbounds", outbounds)
            put("routing", JSONObject().put("rules", rules))
        }.toString()
        return ProbeBatch(config, ports, buildErrors)
    }

    /**
     * 3.5.48: the same core check the delay-test batch runs, for the single
     * paths (imported pinned config, WARP fast path): null when the node has no
     * ECH helper or the core accepted it, otherwise the core's own reason — or
     * "not checked: …" when the check could not finish.
     */
    fun echHelperProblem(
        context: Context,
        node: ShardNode,
        cancel: () -> Boolean = { false },
        listenHost: String = "0.0.0.0",
        port: Int = 10808,
        logLevel: String = "warning",
        browserDnsTcp: Boolean = false,
        useCustomIp: Boolean = false,
        dialViaPort: Int? = null,
        reverseChain: Boolean = false,
        reverseUdp: Boolean = false,
    ): String? {
        val ech = try {
            com.msnguard.vpn.shard.ShardOutboundBuilder.echOutbound(node.toShardProfile())
        } catch (e: Exception) {
            // 3.5.51 piece-two item 5: the builder's refusal reaches the screen
            // with its own words. The builder's ECH refusals already start with
            // "echOutbound:" (ShardOutboundBuilder.ECH_*), so they are kept
            // verbatim — no path may put the field name in front of them again.
            return e.message ?: e.javaClass.simpleName
        } ?: return null
        // 3.5.51 piece one item 2: the single paths refuse a tunnel-tag helper
        // with the same words the batch uses.
        ShardCoreCheck.helperTagConflict(ech, ShardCoreCheck.TUNNEL_TAGS)?.let { return "echOutbound: $it" }
        return try {
            // 3.5.51 piece-two item 5: the core judges the helper inside the
            // tunnel's own config — its in / in-http inbounds, the real proxy
            // protocol and settings, policy, dns, routing and fakedns — not
            // beside a stand-in shell.
            // 3.5.51 piece-two fix item 4: the connect's own config — its listen
            // host, port, log level and the flags the caller dials with — not a
            // fixed stand-in shell.
            // Fix item 4: the field is named once here (a definite refusal and an
            // unfinished check alike), so the batch, the queue, the pinned and
            // the WARP paths carry the same reason and never a double prefix.
            // A helper the core loads is null — accepted, not a refusal.
            ShardCoreCheck.configProblem(
                context,
                tunnelConfig(
                    context, node, listenHost, port, logLevel,
                    browserDnsTcp = browserDnsTcp, useCustomIp = useCustomIp,
                    dialViaPort = dialViaPort, reverseChain = reverseChain, reverseUdp = reverseUdp,
                ),
                cancel,
            )?.let { "echOutbound: $it" }
        } catch (e: Exception) {
            "echOutbound: not checked: " + (e.message ?: e.javaClass.simpleName)
        }
    }

    /**
     * 3.5.45: appends one ECH helper outbound to [outbounds] after every other
     * outbound — the order the reference's EchOutbound.serialize uses — and
     * keeps the proxy's tlsSettings.echSockopt.dialerProxy pointing at its tag.
     *
     * [used] is null for the single tunnel: a tag another outbound already has
     * is refused there, as the reference refuses it. For the probe batch [used]
     * holds every tag the batch owns; two configs may legitimately carry the
     * same helper tag, so a taken tag is renumbered and the proxy's dialerProxy
     * is pointed at the new one instead of losing the node's test.
     */
    private fun appendEchOutbound(
        outbounds: JSONArray,
        proxy: JSONObject,
        ech: JSONObject,
        used: MutableSet<String>?,
        /** 3.5.50 item 4: the tunnel's own inbound tags; a helper may not take one. */
        reserved: Set<String> = emptySet(),
    ) {
        val original = ech.optString("tag")
        if (used == null) {
            // 3.5.51 piece one item 2: one reason on every path (batch, single
            // check and tunnel) when the helper tag is a tunnel tag.
            ShardCoreCheck.helperTagConflict(ech, ShardCoreCheck.TUNNEL_TAGS)?.let {
                throw com.msnguard.vpn.shard.ShardOutboundBuilder.Unsupported(it)
            }
            // 3.5.50 item 4: the helper stands beside the tunnel's inbounds too.
            // A tag an inbound owns is refused before the batch/tunnel, by name,
            // instead of letting the core reject the assembled config later.
            if (original in reserved) {
                throw com.msnguard.vpn.shard.ShardOutboundBuilder.Unsupported(
                    "echOutbound: tag \"$original\" is already used by an inbound; " +
                        "the helper needs its own tag, so the config is refused"
                )
            }
            for (i in 0 until outbounds.length()) {
                if (outbounds.optJSONObject(i)?.optString("tag") == original) {
                    throw com.msnguard.vpn.shard.ShardOutboundBuilder.Unsupported(
                        "echOutbound: tag \"$original\" is already used by another outbound; " +
                            "the ECH config query would go direct, so the config is refused"
                    )
                }
            }
            outbounds.put(ech)
            return
        }
        var tag = original
        if (used.contains(tag)) {
            var n = 1
            while (used.contains("$original-$n")) n++
            tag = "$original-$n"
            ech.put("tag", tag)
            proxy.optJSONObject("streamSettings")?.optJSONObject("tlsSettings")
                ?.optJSONObject("echSockopt")?.put("dialerProxy", tag)
        }
        used.add(tag)
        outbounds.put(ech)
    }

    /**
     * Config for the live tunnel: one node, one SOCKS inbound, UDP enabled.
     *
     * UDP matters more here than anywhere else in this app. tun2socks sends every
     * UDP flow — DNS included, via udpgw — through this listener, so without
     * `udp: true` name resolution dies and the tunnel looks broken while being
     * perfectly healthy. Verified against the real binary: UDP ASSOCIATE is
     * granted and DNS answers come back.
     *
     * ## [listenHost]
     *
     * `127.0.0.1` normally. `0.0.0.0` only when the user turned Share over LAN on,
     * and then an HTTP inbound is added beside the SOCKS one — the same pair, on
     * the same two ports, that Psiphon and the Rust core publish, so the address
     * the Settings screen prints is correct for this transport too.
     *
     * Binding a proxy to every interface is exactly as exposed as it sounds, which
     * is why it is off by default and never inferred: the caller has to pass the
     * wildcard, and only [CoreConfig.lanSharingEnabled] makes it do so. xray has no
     * equivalent of Tor's SocksPolicy, so there is no private-range restriction
     * available here — on an untrusted Wi-Fi the whole segment can use the tunnel
     * while the switch is on.
     *
     * ## [smartSplit]
     *
     * Null — the default — is the historical behaviour: no routing rules at all,
     * `proxy` first in the outbound list and therefore the default outbound, so
     * every packet goes through the node.
     *
     * Non-null turns on Smart Split, and then this config grows a second and third
     * outbound and the rule table in [smartSplitRules]. See [SmartSplit] for why
     * the profile has to be measured rather than chosen.
     */
    fun tunnelConfig(
        context: Context,
        node: ShardNode,
        listenHost: String,
        listenPort: Int,
        logLevel: String,
        smartSplit: SmartSplit.FragmentProfile? = null,
        dialViaPort: Int? = null,
        reverseChain: Boolean = false,
        reverseUdp: Boolean = false,
        // SHARD's plaintext DNS-over-TCP must test the node, not FakeDNS/direct.
        browserDnsTcp: Boolean = false,
        // 3.5.48: false for a pinned imported V2 config — its address is the
        // user's, never the SHARD pool's custom Cloudflare IP.
        useCustomIp: Boolean = true,
    ): String {
        // Keep the Exit outbound un-muxed. WireGuard's UDP handshake needs the
        // plain VLESS transport here; mux can reuse the wrong TLS/SNI session and
        // produces the certificate mismatch seen only on WireGuard Exit.
        val proxy = outbound(context, node, "proxy", mux = reverseUdp, useCustomIp = useCustomIp)
        if (dialViaPort != null && !reverseChain) {
            val stream = proxy.optJSONObject("streamSettings") ?: JSONObject().also { proxy.put("streamSettings", it) }
            val sockopt = stream.optJSONObject("sockopt") ?: JSONObject().also { stream.put("sockopt", it) }
            sockopt.put("dialerProxy", "warp-upstream")
        }
        val outbounds = JSONArray()
            .put(proxy)
            .apply {
                if (dialViaPort != null && !reverseChain) put(JSONObject().apply {
                    put("tag", "warp-upstream")
                    put("protocol", "socks")
                    // Flat SOCKS settings: the pinned core removed the nested
                    // "servers" envelope and refuses the whole config with it.
                    put("settings", JSONObject().apply {
                        put("address", "127.0.0.1")
                        put("port", dialViaPort)
                    })
                })
            }
            .apply {
                // Smart Split appends its own dns-out with nonIPQuery=drop below.
                // Xray rejects duplicate outbound tags; keep the shared legacy shape
                // unchanged and remove the duplicate only for SHARD's browser path.
                if (!browserDnsTcp || smartSplit == null) put(
                    JSONObject().apply {
                        put("tag", "dns-out")
                        put("protocol", "dns")
                        put("settings", JSONObject().apply { put("userLevel", 1) })
                    }
                )
            }
            .put(
                JSONObject().apply {
                    put("tag", "blackhole")
                    put("protocol", "blackhole")
                }
            )
        if (smartSplit != null) {
            outbounds.put(fragmentedDirect(smartSplit))
                .put(JSONObject().apply {
                    put("tag", "direct-plain")
                    put("protocol", "freedom")
                })
                .put(JSONObject().apply {
                    put("tag", "dns-out")
                    put("protocol", "dns")
                    // Non-IP queries (HTTPS/SVCB records, mostly) are dropped rather
                    // than forwarded: they would be answered by whichever resolver
                    // this outbound happens to reach, and an ECH-bearing HTTPS record
                    // arriving over the wrong path is worse than no record.
                    // Level 1 belongs to this outbound alone: connIdle 12 s instead
                    // of the fork's 300 s default, so a finished DNS exchange stops
                    // holding state for five minutes. Matches upstream's value.
                    //
                    // It goes INSIDE `settings`, and that placement is not cosmetic:
                    // `userLevel` is a field of the dns outbound's own settings
                    // struct (infra/conf/dns_proxy.go), NOT of the outbound object.
                    // Put one level up and xray parses the config, reports
                    // `Configuration OK.` and ignores it — a silent no-op.
                    put(
                        "settings",
                        JSONObject().apply {
                            put("nonIPQuery", "drop")
                            put("userLevel", 1)
                        }
                    )
                })
        }
        // 3.5.44: the profile's ECH outbound goes after every other outbound,
        // as the reference's EchOutbound.serialize appends it; the proxy's
        // tlsSettings.echSockopt.dialerProxy names its tag. A tag another
        // outbound already has is a conflict, not a redirect of the ECH query.
        com.msnguard.vpn.shard.ShardOutboundBuilder.echOutbound(node.toShardProfile())?.let { ech ->
            appendEchOutbound(outbounds, proxy, ech, null, reserved = TUNNEL_INBOUND_TAGS)
        }
        return JSONObject().apply {
            put("policy", policy())
            put(
                "log",
                JSONObject().apply {
                    put("loglevel", logLevel)
                    // The access log is the single loudest thing in a SHARD session
                    // and it is pure cost. Measured on a 32-minute field log: 2936
                    // `accepted tcp:/udp:` lines, i.e. every DNS query and every TCP
                    // flow, each one crossing the process pipe, timestamped, appended
                    // to the log file and pushed through the ring buffer — while the
                    // 100-entry buffer meant the user could never read any of it
                    // anyway. Verified against the real binary: `access:"none"` drops
                    // them and leaves the warnings that matter.
                    if (logLevel != "info" && logLevel != "debug") put("access", "none")
                }
            )
            val inbounds = JSONArray().put(
                JSONObject().apply {
                    put("tag", "in")
                    put("listen", listenHost)
                    put("port", listenPort)
                    put("protocol", if (reverseChain) "mixed" else "socks")
                    put(
                        "settings",
                        JSONObject().apply {
                            put("auth", "noauth")
                            put("udp", true)
                            // This is the address xray writes into BND.ADDR of the
                            // SOCKS5 UDP-ASSOCIATE reply — where the client is told
                            // to send its datagrams — not an internal detail.
                            // Hardcoded loopback was wrong for a LAN client: it
                            // would aim its UDP at its OWN loopback, so DNS, QUIC
                            // and voice die while TCP keeps working. Silent and
                            // partial, the worst failure shape there is.
                            //
                            // Both sides of following [listenHost] were measured
                            // against the real binary:
                            //  - sharing off → "127.0.0.1", byte-identical to before.
                            //  - sharing on  → "0.0.0.0", which is the RFC-1928
                            //    "same host as the control connection" convention:
                            //    a LAN client sends to the address it dialled. A
                            //    real datagram round-trip over a non-loopback
                            //    address confirmed it resolves correctly. This is
                            //    better than naming one interface IP, because the
                            //    phone can be on Wi-Fi and hotspot at once.
                            //  - [ShardSocksFront], our own client, ignores an
                            //    all-zero BND.ADDR and keeps loopback, which is
                            //    correct for it — it always dials via loopback.
                            put("ip", listenHost)
                        }
                    )
                    // Sniffing is not an optimisation here, it is the mechanism.
                    // tun2socks hands xray an IP and never a hostname, so without
                    // this every `domain:`/`geosite:` rule below is dead and 100% of
                    // traffic would take the fragmented direct path — Telegram
                    // included, which would break it.
                    //
                    // `routeOnly: true`: the sniffed name decides the route, but the
                    // original IP is still dialled. With it false xray re-resolves at
                    // the outbound, which on the node path means the node resolves
                    // the name — an extra failure mode and a DNS leak surface. Both
                    // were tested against the real binary; both route correctly, and
                    // this is the safer one.
                    // PattNG parity: always sniff+fakedns. Plain SHARD had no sniffing before, so fake IPs were never generated.
                    if (!reverseChain) put(
                        "sniffing",
                        JSONObject().apply {
                            put("enabled", true)
                            put("destOverride", JSONArray().put("tls").put("http").put("quic").put("fakedns"))
                            put("routeOnly", smartSplit != null)
                        }
                    )
                }
            )
            if (listenHost != "127.0.0.1") {
                inbounds.put(
                    JSONObject().apply {
                        put("tag", "in-http")
                        put("listen", listenHost)
                        put("port", CoreConfig.HTTP_PROXY_PORT)
                        put("protocol", "http")
                        // No settings block: the defaults are what a browser or
                        // Windows proxy field needs, and `allowTransparent` must
                        // stay off — on, xray answers absolute-form requests for
                        // hosts it was not asked to proxy.
                    }
                )
            }
            put("inbounds", inbounds)
            // DNS is the one flow plain SHARD cannot leave on its default path: the
            // node's WebSocket leg drops the UDP datagrams a browser sends, so the
            // lookup vanishes and every page dies while Telegram — which never
            // resolves a name — keeps working. Catching port 53 here and answering
            // it over DoH is the fix. See [dohOutbound].
            //
            // With Smart Split this rule is unnecessary: that profile ships its own
            // DNS config with the same DoH endpoint, and adding this rule beside it
            // would only create a second resolver to reason about.
            // PattNG parity: no DoH. Plain SHARD uses fakedns + dns-out like PattNG's configureLocalDns.
            // Inbound sniffing carries "fakedns" so Xray synthesizes a fake IP per query and the routing rules resolve via dns-out.
            if (smartSplit == null && !reverseChain) {
                put("fakedns", JSONArray().put(JSONObject().apply {
                    put("ipPool", "198.18.0.0/16")
                    put("poolSize", 1024)
                }))
                put("dns", JSONObject().apply {
                    put("queryStrategy", "UseIP")
                    put("servers", JSONArray().put(JSONObject().apply { put("address", "fakedns") }))
                })
                put(
                    "routing",
                    JSONObject().put(
                        "rules",
                        browserProxyRules(browserDnsTcp).put(
                            JSONObject().apply {
                                put("type", "field")
                                put("port", 53)
                                put("outboundTag", "dns-out")
                            }
                        )
                    )
                )
            }
            // Without Smart Split: no routing rules at all: with "proxy" first it is
            // the default outbound and everything goes through the node. blackhole is
            // present only so a future rule has something to point at.
            put("outbounds", outbounds)
            if (reverseChain) {
                put("routing", JSONObject().put("rules", JSONArray().put(JSONObject().apply {
                    put("type", "field")
                    put("inboundTag", JSONArray().put("in"))
                    put("outboundTag", "proxy")
                })))
            }
            if (smartSplit != null) {
                put("dns", smartSplitDns(context))
                put("routing", JSONObject().put("rules", smartSplitRules(context, browserDnsTcp)))
            }
        }.toString()
    }

    /**
     * Only SHARD opts in: plaintext DNS over TCP to the two resolvers must go
     * through the node instead of falling into FakeDNS. UDP/53 and every other
     * resolver keep the existing DNS rule and reverse map. There is no
     * site-specific rule here — the web gate is gone.
     */
    private fun browserProxyRules(enabled: Boolean): JSONArray = JSONArray().apply {
        if (!enabled) return@apply
        put(JSONObject().apply {
            put("type", "field")
            put("network", "tcp")
            put("ip", JSONArray().put("1.1.1.1").put("8.8.8.8"))
            put("port", 53)
            put("outboundTag", "proxy")
        })
    }

    /**
     * Connection lifetimes. Two levels, six lines, no throughput effect — this is
     * about not holding sockets and radio state after a flow is over.
     *
     * `uplinkOnly`/`downlinkOnly` = 0 mean "tear down as soon as one direction
     * closes" instead of the fork's 1 s linger, and 0 is documented as unlimited
     * *wait*, not unlimited life. Level 1 is used by `dns-out` alone: 12 s idle
     * instead of the 300 s default. Both values match what upstream ships.
     *
     * `bufferSize` is deliberately NOT set here. Raising it is the one plausible
     * single-stream throughput knob left, but the fork's 4 KB is a low-end-device
     * choice and the win is unmeasured on our path — that belongs in a measured
     * A/B, not in this commit.
     */
    private fun policy(): JSONObject {
        val level0 = JSONObject().apply {
            put("uplinkOnly", 0)
            put("downlinkOnly", 0)
        }
        val level1 = JSONObject().apply {
            put("uplinkOnly", 0)
            put("downlinkOnly", 0)
            put("connIdle", 12)
        }
        return JSONObject().put(
            "levels",
            JSONObject().put("0", level0).put("1", level1)
        )
    }

    /**
     * The fragmented direct outbound: Serverless-for-Iran's mechanism, its numbers.
     *
     * ## Why these are not the node's numbers
     *
     * Until 1.7.16 this outbound carried `["5","94","1"]` / `["109","1"]`, copied
     * from the `fm` the subscription ships for the NODE. On the node those numbers
     * are derived and correct: that dial sets `fingerprint: "unsafe"` and a pinned
     * 13-entry `cipherSuites`, so the ClientHello is byte-deterministic and the
     * `5+94` boundary lands inside the cipher-suite list, safely before the
     * extensions — see the [ShardNode] doc for the byte-by-byte derivation.
     *
     * This outbound is `freedom`, and the ClientHello crossing it was written by
     * whatever app opened the socket. Its length is not ours to know, so the
     * boundary is an assumption about someone else's TLS stack. Measured against
     * the pinned fork with real handshakes, `["5","94","1"]` puts payload bytes
     * `0..99` into a SINGLE 94-byte TLS record in the FIRST TCP segment, and
     * whether the SNI is inside that record depends entirely on the client:
     *
     * ```
     *   client hello shape          extensions start   SNI readable in segment 1?
     *   TLS 1.3, 18 suites, sid 32        113          no
     *   TLS 1.2,  7 suites, sid  0         59          YES
     *   TLS 1.2,  3 suites, sid  0         51          YES
     *   TLS 1.2,  2 suites, sid  0         49          YES
     * ```
     *
     * A hello with a short suite list or an empty session id — which is ordinary
     * for an app pinning a couple of suites — hands the DPI the SNI in one read.
     * The numbers below have no such dependency: after the first 5 bytes every
     * record holds one byte, whoever wrote the handshake, and the same measurement
     * shows 10 payload bytes exposed in segment 1 for every client shape above.
     *
     * They are also, verbatim, the configuration the user verified opens Instagram
     * from his own network with no tunnel at all. That is the only evidence that
     * counts here: an Iranian DPI box cannot be reproduced from a VPS, so the
     * choice is between a recipe measured in the field and one derived for a
     * different handshake.
     *
     * The node path is untouched: [outbound] still applies `node.finalMask`
     * verbatim, and there the derived offsets remain correct.
     *
     * `maxSplit` rises 355 -> 522 to match: one-byte records are 6 wire bytes
     * each, so the smaller framing needs more splits to keep the same span of the
     * handshake fragmented instead of spilling into one segment early. Cost, since
     * every split carries a delay: ~520 stalls per handshake instead of ~355.
     * Upstream ships exactly this number.
     *
     * `delays` is the one value that varies, and it is the profile: see [SmartSplit].
     *
     * `happyEyeballs` races up to 20 addresses from the A/AAAA set 300 ms apart,
     * IPv6 first. On Cloudflare-hosted destinations several edge IPs are reachable
     * while others are hijacked or throttled, and racing them avoids a bad one
     * without maintaining an IP list. The fork's defaults are 4 and 1; 20 and 2 is
     * a deliberate widening, copied from upstream because the failure it prevents
     * is common on Iranian carriers.
     *
     * `settings` carries no `domainStrategy`, and that omission is the point.
     * Reading the pinned fork: with a freedom-level domain strategy the handler
     * resolves the name itself and replaces the destination with ONE randomly
     * chosen address (`proxy/freedom/freedom.go`), and the race in
     * `transport/internet/dialer.go` only runs while the destination is still a
     * domain with two or more addresses. So setting it there silently disabled the
     * happyEyeballs block above — the phone was picking one edge IP at random and
     * living with it, which on a bad edge is exactly the stall the race exists to
     * avoid. Upstream sets the strategy only under `sockopt`, and so do we now.
     */
    /**
     * The fragmented direct outbound, carrying the publisher's own masks
     * verbatim from the mirror.
     *
     * The mask array is [SmartSplit.FragmentProfile.masks] — the publisher's
     * `tcp-fragment-tls` `finalmask.tcp`, copied as-is. The app does not
     * understand or re-tune those numbers; they are the publisher's field
     * tuning, and re-deriving them here would fork the tuning into two places
     * that drift.
     *
     * Everything else is ours and measured: `domainStrategy: ForceIP` +
     * happyEyeballs under `sockopt` — the placement upstream uses and the only
     * one that leaves the race alive (see the socket options note above this
     * function's history).
     */
    private fun fragmentedDirect(profile: SmartSplit.FragmentProfile): JSONObject {
        val happyEyeballs = JSONObject().apply {
            put("tryDelayMs", 300)
            put("prioritizeIPv6", true)
            put("interleave", 2)
            put("maxConcurrentTry", 20)
        }
        return JSONObject().apply {
            put("tag", "direct-frag")
            put("protocol", "freedom")
            put(
                "streamSettings",
                JSONObject().apply {
                    put("finalmask", JSONObject().put("tcp", profile.masks))
                    put(
                        "sockopt",
                        JSONObject().apply {
                            put("domainStrategy", "ForceIP")
                            put("happyEyeballs", happyEyeballs)
                        }
                    )
                }
            )
        }
    }

    /**
     * A `dns` outbound that resolves over DoH through the node, for plain SHARD.
     *
     * ## Why plain SHARD needs it
     *
     * [ShardSocksFront] forwards every UDP flow — DNS included — to xray's SOCKS
     * inbound, and from there to the node over its Cloudflare WebSocket leg. That
     * leg silently drops UDP datagrams above roughly 500 bytes, measured end to
     * end against the live pool: 60 and 300 bytes come back, 612 and above never
     * do, and the cutoff is the same on port 53 as on 443, so it is a size limit
     * on the transport rather than a port policy.
     *
     * A browser is the casualty. Its DNS is EDNS0-padded and its QUIC initial is
     * ~1200 bytes, so both cross the line; the query enters the tunnel and
     * vanishes, and the browser waits on a lookup that will never be answered.
     * Apps with a pinned IP (Telegram, Instagram) never ask, which is exactly the
     * reported symptom: Telegram fine, every page in Chrome dead.
     *
     * Routed to this outbound, a port-53 flow is answered over DoH on port 443,
     * which rides the WebSocket leg as TCP and has no size limit at all — the same
     * lookup that times out at 612 bytes over UDP returns in 95 bytes over DoH,
     * verified for google.com / amazon.com / github.com / instagram.com.
     *
     * ## Why `proxySettings` is required
     *
     * Without it the `dns` outbound resolves from the phone, i.e. over the carrier
     * — a resolver leak and a lookup the censor can answer. Chaining it to the
     * proxy outbound makes the DoH request itself leave through the node.
     *
     * ## Why this is separate from [smartSplitDns]
     *
     * Smart Split already ships a DoH server table inside its own DNS config, and
     * that path was measured working. This is the minimal version for the profile
     * that has no routing rules at all, so it carries no fragmenter, no domain
     * tables and no localhost server — only the one thing plain SHARD was missing.
     */
    private fun dohOutbound(): JSONObject = JSONObject().apply {
        put("tag", DOH_OUTBOUND_TAG)
        put("protocol", "dns")
        put(
            "settings",
            JSONObject().apply {
                put("address", "https://cloudflare-dns.com/dns-query")
                put("port", 443)
                // Non-IP queries (HTTPS/SVCB) are dropped rather than answered by
                // an arbitrary resolver, for the same reason as Smart Split's.
                put("nonIPQuery", "drop")
                put("userLevel", 1)
            }
        )
        put("proxySettings", JSONObject().put("tag", "proxy"))
    }

    /**
     * Domains that must never take the direct path, because an Iranian exit IP is
     * refused at the far end rather than blocked on the way out.
     *
     * This list is static and deliberately generous, and it cannot be replaced by a
     * health check. A sanctioned service does not fail at the TCP or TLS layer — it
     * completes the handshake and answers a valid HTTP 403, which is indistinguishable
     * from a working response to any latency- or reachability-based prober. Measured:
     * `chatgpt.com` through an Iranian-style exit connects, negotiates TLS, and
     * returns 403; `api.openai.com` returns 401, which is exactly what it returns
     * when it is working.
     *
     * A wrongly-classified host therefore does not get slower, it dies. Erring
     * towards the node is the only safe direction.
     */
    private val SANCTIONED_DOMAINS = listOf(
        "geosite:openai",
        "geosite:anthropic",
        "geosite:xai",
        "geosite:google-deepmind",
        // Gemini's own hostnames are inside `google-deepmind` and were already on
        // this list, yet the site still failed: the HTML arrived through the node
        // and then the page's RPC backend was fetched over the direct path from an
        // Iranian address, which Google refuses. Decoded from the served page, the
        // calls it cannot boot without are `geminiweb-pa`, `waa-pa` (attestation),
        // `push-pa` and `content.googleapis.com`.
        //
        // The whole `clients6` host rather than those four names: it is Google's
        // internal RPC frontend and nothing else, every surface names its endpoint
        // `<service>-pa.clients6.google.com`, and the traffic is JSON. So one
        // suffix costs almost nothing and survives Gemini renaming its endpoint —
        // which is the failure this entry exists to prevent.
        "domain:clients6.google.com",
        "full:content.googleapis.com",
        // Telegram and WhatsApp are here for a different reason: neither is
        // sanctioned, both are blocked hard enough that only the node reaches them.
        "geosite:telegram",
        "geosite:whatsapp",
    )

    /**
     * The three Google hosts that must share Gemini's exit IP — and no others.
     *
     * An earlier attempt at this used `domain:google.com`, on the theory that the
     * unit which has to be path-consistent is the whole cookie domain. That is
     * true of the cookie, but it bought consistency at an unacceptable price:
     * Gmail, Drive, Docs, Maps, Translate, Play and `dl.google.com` all moved onto
     * one node hop. Rejected on cost.
     *
     * What replaced it is measured rather than reasoned. Two facts, both checked:
     *
     * 1. **The node IPs are not the problem.** 68 nodes from the live pool were
     *    brought up one at a time on a VPS and asked for `gemini.google.com/app`:
     *    18 had a working exit, and all 18 returned HTTP 200 with the full ~831 KB
     *    page. Zero challenges. So Gemini does not refuse this pool, and no amount
     *    of node re-selection was ever going to help.
     *
     * 2. **Gemini's boot only touches three cookie-bearing `google.com` hosts.**
     *    Decoded from the served HTML: the declared `preconnect`/`dns-prefetch`
     *    set is `gemini.gstatic.com`, `lh3.googleusercontent.com`,
     *    `ogads-pa`/`waa-pa.clients6.google.com`, `www.google.com`,
     *    `www.gstatic.com`, `www.googletagmanager.com`. Of those, only
     *    `www.google.com` is under the session cookie's scope — `gstatic`,
     *    `googleusercontent` and `googletagmanager` are separate registrable
     *    domains and carry no Google session cookie, and both `clients6` names are
     *    already claimed by [SANCTIONED_DOMAINS]. `accounts.google.com` is where
     *    the session itself lives, and the `ogs.google.com/widget` endpoints are the
     *    one-Google bar, which only fetches for a signed-in user.
     *
     *    Everything else the page mentions — `one`, `myaccount`, `support`, `docs`,
     *    `drive`, `play`, `admin`, `workspace`, `notebooklm` — appears exclusively
     *    as an href in the account menu. A link that is never clicked issues no
     *    request, so it cannot contribute a second source address.
     *
     * `full:` rather than `domain:` on all three, so no subdomain is dragged in by
     * accident: `domain:google.com` was the mistake this list exists to undo, and
     * `domain:www.google.com` would still be wider than what was verified.
     *
     * Cost, stated plainly because the user has to be able to predict it: Google
     * Search itself now takes the node hop, since Search *is* `www.google.com`.
     * That is text, kilobytes a query. YouTube, Play, Gmail, Drive, Docs, Maps and
     * Photos are untouched and stay direct — none of them is one of these three
     * names, and the rule is scoped so that they cannot match.
     */
    private val GOOGLE_SESSION_HOSTS = listOf(
        "full:accounts.google.com",
        "full:www.google.com",
        "full:ogs.google.com",
    )

    /**
     * Sites that block Iranian source IPs at the far end, not by DNS.
     *
     * The names live in [RemotePolicy.BUILTIN_GEOBLOCKED] now, so a new site costs a
     * JSON edit and not a release; the shipped constants are the fallback. This
     * function only renders whatever is in force into rules, which is also where the
     * `full:` wrapping happens.
     *
     * Each entry was audited host by host against the served HTML, and the rule is
     * `full:` per host on purpose. `domain:` would be a much wider blast radius
     * than the fix needs:
     *  - `domain:nvidia.com` pulls in `us.download.nvidia.com`, whose driver payload
     *    measured `content-length: 890807536` — 890 MB down one node — plus the
     *    whole developer/docs estate.
     *  - `domain:avast.com` pulls support, forum, blog and the localised
     *    `www.avast.ua/.ru/.co.jp`, and still would not cover the installer, which
     *    lives on a different registrable domain.
     *  - `domain:android.com` pulls `developer.android.com` (full SDK/docs) and
     *    `source.android.com` (AOSP git and tarballs).
     *
     * Each entry is a host that actually issues requests when the page loads: the
     * apex is listed next to `www.` because it answers the redirect from a
     * different edge, and `images.nvidia.com` is nvidia's only load-bearing
     * off-host asset (webfonts). Hosts that appear only as links the user may never
     * click are deliberately absent — the same argument [GOOGLE_SESSION_HOSTS]
     * makes. Third-party analytics/consent hosts are absent too: the pages paint
     * without them, and one of them is a 1.8 MB download.
     *
     * These names go in the ROUTING rules only, never in [SANCTIONED_DOMAINS]:
     * that list also feeds the `shard-dns` DoH server, whose lookups leave through
     * the node at ~900 ms each. These sites fail on source IP, not on the DNS
     * answer, so the default resolver's records are already usable and paying for
     * a node-side lookup would be pure latency.
     */
    private fun geoBlockedRuleHosts(context: Context): List<String> =
        RemotePolicy.geoBlockedHosts(context).map { "full:$it" }

    /**
     * [SANCTIONED_DOMAINS] plus whatever the policy file adds.
     *
     * Additive on purpose: the compiled list is mostly `geosite:` tokens, which the
     * policy file is not allowed to write, so it can only ever append. A `*.` prefix
     * becomes `domain:` — the name and its subdomains — and a bare hostname becomes
     * `full:`, one exact name. That mapping lives here rather than in
     * [RemotePolicy] because rule syntax is this file's business, and the validator
     * on the other side deliberately hands over nothing but a hostname and that one
     * prefix.
     */
    private fun sanctionedRuleDomains(context: Context): List<String> =
        SANCTIONED_DOMAINS + RemotePolicy.sanctionedHosts(context).map {
            if (it.startsWith("*.")) "domain:${it.substring(2)}" else "full:$it"
        }

    /**
     * Meta's address space, for the parts of WhatsApp that carry no hostname.
     *
     * `geosite:whatsapp` alone does not fix WhatsApp, for exactly the reason
     * `geosite:telegram` alone did not fix Telegram. The chat socket is not TLS:
     * probing `g.whatsapp.net:443` returns `write:errno=104` after 0 bytes read —
     * the server never answers a ClientHello, because the protocol is Noise, not
     * TLS. So `destOverride: [tls, http]` sniffs nothing and only the web
     * origins ever match by name.
     *
     * Two blocks are needed because WhatsApp's edge is split across two providers:
     *
     * - `geoip:facebook` covers `g.whatsapp.net` (157.240.0.0/17) and the
     *   `web/static/dit/pps` hosts (57.144.0.0/14) — verified by decoding the
     *   shipped table and testing each resolved address against it.
     * - `e1..e16.whatsapp.net` live on **AWS Global Accelerator**, not on Meta's
     *   own ranges: every resolver tried, and an Iranian ECS subnet, returned one
     *   of four addresses inside `15.197.128.0/17` and `3.33.128.0/17`, both
     *   confirmed `GLOBALACCELERATOR` in Amazon's published `ip-ranges.json`.
     *   Those two prefixes are shared anycast, so unrelated services fronted by
     *   Global Accelerator also take the node. That is the deliberate trade: they
     *   keep working and merely pay an extra hop, whereas a WhatsApp edge address
     *   left on the direct path is a dead app.
     *
     * Pinning the four observed /32s instead was rejected: Global Accelerator
     * hands out per-accelerator static IPs, so a region we did not sample would
     * silently miss.
     */
    private val WHATSAPP_TRANSPORT_IPS = listOf(
        "geoip:facebook",
        "15.197.128.0/17",
        "3.33.128.0/17",
    )

    /**
     * DNS for Smart Split, and every clause is load-bearing.
     *
     * **`shard-dns` is DoH over TCP, not UDP to a resolver.** The first attempt sent
     * sanctioned names to `1.1.1.1:53` over UDP with a rule pointing that at the
     * node, and it failed: 12 queries, all timed out — UDP-over-mux is the known-weak
     * path, which is the same reason `xudpConcurrency` exists in [muxFor]. DoH over
     * TCP through the node resolves them in ~900 ms.
     *
     * **`full:challenges.cloudflare.com` in the localhost server is not optional.**
     * `hosts` maps `cloudflare-dns.com` onto it (domain-fronting the resolver, so the
     * DoH endpoint is not itself a blocked name). Without giving the bootstrap name to
     * the system resolver, DoH tries to resolve its own endpoint through itself:
     * observed as every foreign lookup timing out after 12 s with
     * `failed to retrieve response for challenges.cloudflare.com`.
     *
     * **`skipFallback: true`** on the scoped servers stops a miss from silently
     * falling through to the wrong resolver, which would put a sanctioned name's
     * lookup on the direct path.
     */
    private fun smartSplitDns(context: Context): JSONObject {
        val sanctioned = JSONArray().apply { sanctionedRuleDomains(context).forEach { put(it) } }
        val iranian = JSONArray()
            .put("domain:ir")
            .put("geosite:category-ir")
            .put("full:challenges.cloudflare.com")
        return JSONObject().apply {
            // Was "UseIP", which hands the phone AAAA records on carriers that have
            // no routable IPv6 — each one a connect attempt that can only fail and
            // time out. "UseSystem" gates the answer on what the device can
            // actually route: the fork probes a UDP socket toward a root server
            // once and caches the verdict for 100 ms (common/utils, used by
            // app/dns), so the cost is one syscall, not a lookup per query.
            put("queryStrategy", "UseSystem")
            // Honour /etc/hosts-equivalent platform entries, same as upstream.
            put("useSystemHosts", true)
            // A stale answer beats no answer on a carrier that drops DNS under load;
            // the alternative is a page that fails while a usable record is in hand.
            put("serveStale", true)
            put("hosts", JSONObject().put("cloudflare-dns.com", "challenges.cloudflare.com"))
            put(
                "servers",
                JSONArray()
                    .put(
                        JSONObject().apply {
                            put("tag", "shard-dns")
                            put("address", "https://1.1.1.1/dns-query")
                            put("domains", sanctioned)
                            put("skipFallback", true)
                            put("finalQuery", true)
                            put("timeoutMs", 12000)
                        }
                    )
                    .put(
                        JSONObject().apply {
                            put("address", "localhost")
                            put("domains", iranian)
                            put("skipFallback", true)
                            put("finalQuery", true)
                        }
                    )
                    .put(
                        JSONObject().apply {
                            put("tag", "doh")
                            put("address", "https://cloudflare-dns.com/dns-query")
                            put("timeoutMs", 12000)
                        }
                    )
            )
        }
    }

    /**
     * The rule table. Order IS the behaviour — every line's position was decided by
     * a failure, and the sequence was verified end to end against the real binary.
     *
     * ```
     *   www.cloudflare.com  200  -> direct-frag   (local exit)
     *   www.youtube.com     200  -> direct-frag
     *   www.instagram.com   200  -> direct-frag
     *   web.whatsapp.com    200  -> direct-frag
     *   www.aparat.com      301  -> direct-plain  (never fragmented)
     *   chatgpt.com              -> shard         (node exit)
     *   core.telegram.org   200  -> shard
     *   149.154.167.51           -> shard         via geoip, no hostname needed
     * ```
     *
     * Notable positions:
     *
     * - **DoH's own connection is fragmented** (rule 1). Otherwise the resolver's
     *   TLS session is one unfragmented handshake to a known IP and the censor
     *   closes it — the resolver would be the one thing the DPI could still see.
     * - **The health probe's endpoints are forced through the node** (rule 3b).
     *   They are plaintext port 80, which nothing else above the catch-all matches,
     *   so without it the probe measured the carrier link instead of the node and a
     *   dead node was never rotated away from.
     * - **`geoip:telegram` is separate from `geosite:telegram`** (rules 4 and 5).
     *   MTProto dials bare IPs with no SNI, so sniffing yields nothing and the
     *   domain rule never matches. Verified: `curl` at `149.154.167.51` logged
     *   `taking detour [shard]` with the geoip rule and `[direct-frag]` without it.
     * - **Sanctioned before Iranian** (rules 4-5 before 6-7), or a sanctioned host
     *   served from an Iranian CDN would be swallowed by `geoip:ir`.
     * - **The QUIC block is scoped to TCP-fallback, and it comes AFTER the node
     *   rules** (rule 9). Foreign UDP/443 has no TCP segments to split, so QUIC
     *   walks past the fragmenter unfragmented and must be killed to force Chrome
     *   onto TCP. But SHARD deliberately forwards all UDP — that is the feature
     *   [ShardSocksFront] has that Tor does not — so this rule must never see
     *   traffic already destined for the node, or Telegram calls and games die.
     * - **`10.10.34.0/24` is the block-page host** (rule 8). Blackholing it turns
     *   "you are shown a fake page" into a clean failure, which clients retry
     *   instead of caching.
     * - **No default-deny tail.** Upstream ends with `block port 0-65535`; here the
     *   last two rules send anything unmatched to `direct-plain` instead. A phone
     *   is not a browser: a default-deny would break every app whose protocol the
     *   sniffer does not recognise, and this config is carrying the whole device.
     */
    private fun smartSplitRules(context: Context, browserDnsTcp: Boolean = false): JSONArray {
        fun rule(build: JSONObject.() -> Unit) = JSONObject().apply {
            put("type", "field")
            build()
        }
        return browserProxyRules(browserDnsTcp)
            // 1. The DoH resolver's own TLS, back through the fragmenter.
            .put(rule {
                put("inboundTag", JSONArray().put("doh"))
                put("outboundTag", "direct-frag")
            })
            // 2. Sanctioned names' DoH lookups leave through the node.
            .put(rule {
                put("inboundTag", JSONArray().put("shard-dns"))
                put("outboundTag", "proxy")
            })
            // 3. Everything else on port 53 is answered by the dns module, which is
            //    what makes the servers above apply at all.
            .put(rule {
                put("port", 53)
                put("outboundTag", "dns-out")
            })
            // 3b. The health probe's own three endpoints, through the node.
            //
            // Without this rule the watchdog cannot see a dead node at all. The
            // probe is a plaintext HTTP request on port 80 to one of
            // [ShardProbe.TARGETS], sent through this very inbound — and nothing
            // above the catch-all matches tcp/80: rule 11 wants `protocol: tls`
            // and rule 12 wants port 443. So it fell to rule 13 and left over
            // `direct-plain`, i.e. straight out of the carrier link, never touching
            // the node it was supposed to be testing. Verified against the real
            // binary: `tcp:cp.cloudflare.com:80` took `[direct-plain]` before this
            // rule and `[proxy]` after it.
            //
            // That is exactly the 1.7.15 field log: the winner sat on an edge the
            // publisher had declared dead, every mux dial failed for six minutes,
            // and the watchdog kept passing — because its probe was answered by the
            // internet, not by the node.
            //
            // `full:` on three names and the ports they are actually probed on, so
            // this cannot claim anything else: those hosts on 443 keep their normal
            // route, and no other host on port 80 is affected.
            .put(rule {
                put(
                    "domain",
                    JSONArray().apply { ShardProbe.RULE_HOSTS.forEach { put("full:$it") } }
                )
                put("network", "tcp")
                put("port", ShardProbe.RULE_PORTS)
                put("outboundTag", "proxy")
            })
            // 4-6. Sanctioned + Telegram + WhatsApp, by name and then by address.
            .put(rule {
                put("domain", JSONArray().apply { sanctionedRuleDomains(context).forEach { put(it) } })
                put("outboundTag", "proxy")
            })
            // 4b. The signed-in Google session, and only the three hosts that were
            //     measured to take part in it. TCP/443 only: Firebase Cloud
            //     Messaging holds mtalk.google.com:5228-5230, every app's push
            //     notifications ride it, and an unreachable node must never cost the
            //     user their notifications. `full:` keeps this to exactly three
            //     names — see GOOGLE_SESSION_HOSTS for why it is not the whole
            //     cookie domain.
            .put(rule {
                put("domain", JSONArray().apply { GOOGLE_SESSION_HOSTS.forEach { put(it) } })
                put("network", "tcp")
                put("port", "443")
                put("outboundTag", "proxy")
            })
            // 4c. Sites that refuse Iranian source addresses. TCP/443 and `full:`
            //     hosts only — see geoBlockedRuleHosts for why this is not
            //     `domain:` and why it is not in SANCTIONED_DOMAINS. Position
            //     matters: after the DNS rules, before the Iranian rules, so an
            //     Iranian-CDN-fronted asset cannot swallow it.
            .put(rule {
                put("domain", JSONArray().apply { geoBlockedRuleHosts(context).forEach { put(it) } })
                put("network", "tcp")
                put("port", "443")
                put("outboundTag", "proxy")
            })
            // 4d. Meta's QUIC, killed before rule 5 can claim it.
            //
            // This is the bug the field report caught: with Smart Split on,
            // Instagram would not open, while the same node opened it fine with the
            // publisher's own config. Rule 5 sends Instagram and Facebook to
            // `direct-frag`, and `direct-frag`'s fragmenter is a **TCP** mask —
            // there is nothing in a UDP datagram for it to split. So Instagram's
            // QUIC left the phone unfragmented, straight at a DPI box that drops it,
            // and because the app had a live UDP path it never fell back to TCP.
            // Verified against the real binary: `udp:www.instagram.com:443` took
            // `[direct-frag]` before this rule and `[blackhole]` after it.
            //
            // Blackholing is what makes the app retry over TCP/443, which rule 11
            // does fragment — the same reason rule 10 exists for foreign QUIC in
            // general. This rule is only its Meta-shaped special case, needed
            // because rule 5 sits above rule 10 and would otherwise win.
            //
            // Scoped to UDP/443 and to these two geosites: TCP is untouched, so the
            // path that actually works keeps working.
            .put(rule {
                put(
                    "domain",
                    JSONArray().put("geosite:instagram").put("geosite:facebook")
                )
                put("network", "udp")
                put("port", "443")
                put("outboundTag", "blackhole")
            })
            // 5 exists only to protect 6 from itself. `geoip:facebook` is Meta's
            // whole address space, so Instagram and Facebook — which are supposed
            // to take the fast direct path — would be swallowed by the WhatsApp
            // rule below. Anything Meta-owned that arrives WITH a sniffed hostname
            // is therefore claimed here first; what falls through to 6 is Meta
            // traffic carrying no hostname at all, which in practice is WhatsApp's
            // Noise sockets. If a Meta app ever fails to sniff it lands on the
            // node: slower, still working, which is the safe direction.
            .put(rule {
                put(
                    "domain",
                    JSONArray().put("geosite:instagram").put("geosite:facebook")
                )
                put("outboundTag", "direct-frag")
            })
            .put(rule {
                put("ip", JSONArray().apply {
                    put("geoip:telegram")
                    WHATSAPP_TRANSPORT_IPS.forEach { put(it) }
                })
                put("outboundTag", "proxy")
            })
            // 7-8. Iranian and private: direct, and never fragmented. Fragmenting an
            //      Iranian CDN wastes 520 radio wake-ups against a DPI box that is
            //      not inspecting this traffic in the first place.
            .put(rule {
                put("domain", JSONArray().put("domain:ir").put("geosite:category-ir"))
                put("outboundTag", "direct-plain")
            })
            .put(rule {
                put("ip", JSONArray().put("geoip:ir").put("geoip:private"))
                put("outboundTag", "direct-plain")
            })
            // 9. The censor's own block-page host.
            .put(rule {
                put("ip", JSONArray().put("10.10.34.0/24"))
                put("outboundTag", "blackhole")
            })
            // 10. Foreign QUIC, so the fragmenter cannot be bypassed.
            .put(rule {
                put("network", "udp")
                put("port", "443")
                put("outboundTag", "blackhole")
            })
            // 11-12. Foreign TLS: the fragmenter's actual job.
            .put(rule {
                put("network", "tcp")
                put("protocol", JSONArray().put("tls"))
                put("outboundTag", "direct-frag")
            })
            .put(rule {
                put("network", "tcp")
                put("port", "443")
                put("outboundTag", "direct-frag")
            })
            // 13-14. Anything else: direct and unfragmented, not blocked.
            .put(rule {
                put("network", "tcp")
                put("outboundTag", "direct-plain")
            })
            .put(rule {
                put("network", "udp")
                put("outboundTag", "direct-plain")
            })
    }

    /** Write [config] to the process's private dir and return the file. */
    fun writeConfig(context: Context, name: String, config: String): File {
        val dir = File(context.filesDir, "shard").apply { mkdirs() }
        return File(dir, name).apply { writeText(config) }
    }
}
