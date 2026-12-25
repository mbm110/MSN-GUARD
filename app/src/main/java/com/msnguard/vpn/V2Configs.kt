package com.msnguard.vpn

import android.content.Context
import com.msnguard.vpn.shard.ShardDialMode
import com.msnguard.vpn.shard.ShardNetwork
import com.msnguard.vpn.shard.ShardOutboundBuilder
import com.msnguard.vpn.shard.ShardProfile
import com.msnguard.vpn.shard.ShardTcpUserTimeout
import com.msnguard.vpn.shard.ShardType
import com.msnguard.vpn.shard.ShardUtils
import com.msnguard.vpn.shard.SocksFmt
import com.msnguard.vpn.shard.Hysteria2Fmt
import com.msnguard.vpn.shard.MasqueFmt
import com.msnguard.vpn.shard.ShadowsocksFmt
import com.msnguard.vpn.shard.TrojanFmt
import com.msnguard.vpn.shard.VlessFmt
import com.msnguard.vpn.shard.VmessFmt
import com.msnguard.vpn.shard.WireguardFmt
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI

/**
 * The V2Ray-family configs imported into the DNS page.
 *
 * Deliberately a store of its own: `MasterDnsConfigs` keeps DNS profiles,
 * `AetherLinkStore` keeps settings links, and neither is read, written or
 * re-shaped here. The only shared code is the reference parsers under
 * `shard/` and the xray outbound builder, which is the pinned core's own
 * contract.
 *
 * An entry keeps the link text it was imported from (or last saved as) plus
 * the name; every field comes from parsing that link, so the screen and the
 * connect path read one source. Duplicates are judged by the settings the
 * link carries ([key]), not by its text: the name lives in the fragment, so
 * the same tunnel under two names is one config.
 */
data class V2ConfigEntry(
    val id: String,
    val label: String,
    val link: String,
    val type: String,
    val addedAt: Long,
)

object V2Configs {

    const val PREF = "v2_config_entries"

    /** The pref that holds the selected V2 config id — the one the DNS bar and
     *  the service both read, so the UI and the engine cannot disagree. */
    const val SELECTED_KEY = "v2_config_selected"

    /** What one clipboard / batch text produced. */
    data class ImportResult(
        val found: Boolean,
        val added: Int,
        val duplicates: Int,
        val failed: Int,
        /** 3.5.51 item 4: why each refused link was refused, in words. */
        val reasons: List<String> = emptyList(),
    )

    // ---- which link is which ----

    /**
     * 3.5.50 item 17: every scheme the link import recognises, one list, so
     * the not-recognised message can name all of them instead of being a
     * bare "Invalid share link".
     */
    fun recognisedSchemes(): List<String> = listOf(
        "vless://", "vmess://", "trojan://", "ss://", "socks://", "socks5://", "socks4://",
        "hysteria2://", "hy2://", "wireguard://", "masque://",
        "pmd://", "PingNG-MasterDNS://", "aether://",
    )

    fun recognisedSchemesText(): String = recognisedSchemes().joinToString(", ")

    /** The scheme family of one link line, or null when no parser owns it. */
    fun schemeOf(line: String): ShardType? = when {
        line.startsWith("vless://", true) -> ShardType.VLESS
        line.startsWith("trojan://", true) -> ShardType.TROJAN
        line.startsWith("ss://", true) -> ShardType.SHADOWSOCKS
        line.startsWith("socks://", true) || line.startsWith("socks5://", true) ||
            line.startsWith("socks4://", true) -> ShardType.SOCKS
        line.startsWith("hysteria2://", true) || line.startsWith("hy2://", true) -> ShardType.HYSTERIA2
        line.startsWith("vmess://", true) -> ShardType.VMESS
        line.startsWith("wireguard://", true) -> ShardType.WIREGUARD
        line.startsWith("masque://", true) -> ShardType.MASQUE
        else -> null
    }

    fun typeName(type: ShardType): String = when (type) {
        ShardType.VLESS -> "vless"
        ShardType.VMESS -> "vmess"
        ShardType.TROJAN -> "trojan"
        ShardType.SHADOWSOCKS -> "shadowsocks"
        ShardType.SOCKS -> "socks"
        ShardType.HYSTERIA2 -> "hysteria2"
        ShardType.WIREGUARD -> "wireguard"
        ShardType.MASQUE -> "masque"
    }

    /** 3.5.56: the profile a link gave, and the reason when it gave none. */
    data class Parsed(val profile: ShardProfile?, val why: String? = null)

    /** Parses one link with the reference's own parser for its scheme. */
    fun parseLine(line: String): ShardProfile? = parseWithReason(line).profile

    /**
     * 3.5.58 item 6: the draft the editor opens with. A new config starts from
     * an empty VLESS. A saved card whose own link cannot be read gets no draft:
     * null tells the caller to leave the card alone instead of opening an empty
     * VLESS that the next Save would write over it. (The reference's editor reads
     * a ProfileItem that always exists; our store is the link, so an unreadable
     * one is a state the reference has no answer for.)
     */
    fun draftForEdit(link: String?, savedCard: Boolean): ShardProfile? =
        if (!savedCard) ShardProfile.create(ShardType.VLESS) else parseLine(link.orEmpty())

    /**
     * 3.5.56: one link read, with the reason when it could not be read. The
     * reason names the field that is wrong and never carries the link, the id
     * or the password.
     */
    fun parseWithReason(line: String): Parsed {
        val trimmed = line.trim()
        val type = schemeOf(trimmed) ?: return Parsed(null, "the scheme is not recognised")
        val parsed = try {
            when (type) {
                ShardType.VLESS -> VlessFmt.parse(trimmed)
                ShardType.TROJAN -> TrojanFmt.parse(trimmed)
                ShardType.SHADOWSOCKS -> ShadowsocksFmt.parse(trimmed)
                ShardType.SOCKS -> SocksFmt.parse(trimmed)
                ShardType.HYSTERIA2 -> Hysteria2Fmt.parse(trimmed)
                ShardType.VMESS -> VmessFmt.parse(trimmed)
                ShardType.WIREGUARD -> com.msnguard.vpn.shard.WireguardFmt.parse(trimmed)
                ShardType.MASQUE -> com.msnguard.vpn.shard.MasqueFmt.parse(trimmed)
            }
        } catch (_: Exception) {
            null
        }
        if (parsed == null) return Parsed(null, unreadableReason(type, trimmed))
        // 3.5.49 item 19: a link the core could not dial is not imported at all.
        baseInputProblem(parsed)?.let { return Parsed(null, "${it.first}: ${it.second}") }
        // 3.5.49 item 21: duplicate keys and keys without a value are seen, not
        // silently folded by toMap().
        val issues = queryIssues(trimmed)
        if (issues.isNotEmpty()) {
            parsed.parseNotes = (parsed.parseNotes?.split("\n")?.filter { it.isNotBlank() } ?: emptyList())
                .plus(issues).joinToString("\n")
        }
        return Parsed(parsed, null)
    }

    /**
     * 3.5.56: why a link its own parser refused could not be read — named by
     * the field that is wrong, never by the link, the id or the password.
     */
    private fun unreadableReason(type: ShardType, line: String): String {
        val name = typeName(type)
        if (type == ShardType.VMESS) {
            val body = line.substringAfter("://").substringBefore('#')
            val json = try {
                JSONObject(ShardUtils.decode(body))
            } catch (_: Exception) {
                null
            } ?: return "vmess: the body is not base64 JSON"
            if (json.optString("add").trim().isEmpty()) return "vmess: missing address (add)"
            val port = json.optString("port").trim().toIntOrNull()
            if (port == null || port !in 1..65535) return "vmess: missing or invalid port (port)"
            if (json.optString("id").trim().isEmpty()) return "vmess: missing id"
            return "vmess: the link could not be read"
        }
        val uri = try {
            URI(ShardUtils.fixIllegalUrl(line))
        } catch (_: Exception) {
            null
        } ?: return "$name: the link is not a valid URI"
        if (ShardUtils.idnHost(uri).isEmpty()) return "$name: missing host"
        if (uri.port !in 1..65535) return "$name: missing or invalid port"
        if (uri.userInfo.isNullOrEmpty()) return when (type) {
            ShardType.WIREGUARD, ShardType.MASQUE -> "$name: missing private key"
            else -> "$name: missing id or password"
        }
        return "$name: the link could not be read"
    }

    /** 3.5.55: the note written when the user picks none. The reference's pick
     *  clears the mask and the password with it
     *  (PattNG ServerHysteria2Activity.kt:77-78), so the password's fate is said
     *  plainly instead of a stale promise that it stays in the link. */
    private const val NOTE_OBFS_NONE = "obfs=none: no mask is built"
    private const val NOTE_OBFS_NONE_PW = "obfs=none: no mask is built; obfs-password removed"

    /** 3.5.55: the profile's notes after the obfs pick — the notes the draft
     *  carried, plus the none note when the mask was removed. */
    private fun notesAfterObfsPick(nonePicked: Boolean, hadPassword: Boolean, draft: ShardProfile): String? {
        val kept = draft.parseNotes?.split("\n")?.filter { it.isNotBlank() } ?: emptyList()
        return if (nonePicked) (kept + if (hadPassword) NOTE_OBFS_NONE_PW else NOTE_OBFS_NONE).joinToString("\n")
        else kept.joinToString("\n").ifBlank { null }
    }

    /** 3.5.55: the obfs-password after the pick. Choosing none clears the mask
     *  AND its password, as the reference's pick does
     *  (PattNG ServerHysteria2Activity.kt:78: if (it == "none") state.obfsPassword = ""),
     *  so a lone obfs-password cannot bring the salamander mask back on the save. */
    private fun obfsPasswordAfterPick(
        isHy2: Boolean,
        obfsNonePicked: Boolean,
        draft: ShardProfile,
        field: (String) -> String?,
    ): String? = when {
        !isHy2 -> draft.obfsPassword
        obfsNonePicked -> null
        else -> field("obfsPassword")
    }

    /**
     * 3.5.55: the Shadowsocks plugin text written back from the fields the
     * editor edits. The reference reads obfs=http's obfs-host and path out of
     * plugin= into host/path (PattNG ShadowsocksFmt.kt:54-64), and lays them
     * over the profile on every read; a save that wrote the old plugin text
     * would therefore put the old host/path back over the edit. Every other
     * pair and the plugin's own name stay as they arrived.
     */
    fun ssPluginText(p: ShardProfile): String? {
        val raw = p.ssPlugin?.takeIf { it.isNotBlank() } ?: return null
        if (!raw.contains("obfs=http")) return raw
        val parts = raw.split(";").toMutableList()
        fun setPair(key: String, value: String?) {
            val at = parts.indexOfFirst { it.substringBefore("=").equals(key, ignoreCase = true) && it.contains("=") }
            when {
                value.isNullOrBlank() -> if (at >= 0) parts.removeAt(at)
                at >= 0 -> parts[at] = key + "=" + value
                else -> parts.add(key + "=" + value)
            }
        }
        setPair("obfs-host", p.host)
        setPair("path", p.path)
        return parts.joinToString(";")
    }

    /**
     * 3.5.55: the plugin's real shape, for the duplicate identity. The reference
     * reads only obfs=http and its obfs-host/path pairs (PattNG
     * ShadowsocksFmt.kt:54-64); that shape already lives in the key as
     * headerType/host/path (laid over network), so two links whose plugin text
     * differs in its name, order or spacing but means the same obfs=http
     * host/path are one duplicate. A plugin that is not the obfs=http form
     * keeps its text in the key.
     */
    fun ssPluginIdentity(p: ShardProfile): String {
        val raw = p.ssPlugin?.trim().orEmpty()
        return if (raw.contains("obfs=http")) "obfs=http" else raw
    }

    /** 3.5.49 item 21: duplicate keys and keys without a value in a link's query. */
    private fun queryIssues(line: String): List<String> {
        val q = line.substringBefore('#').substringAfter('?', "")
        if (q.isEmpty()) return emptyList()
        val out = ArrayList<String>()
        val seen = HashMap<String, Int>()
        for (part in q.split("&")) {
            if (part.isEmpty()) continue
            val i = part.indexOf('=')
            val key = if (i < 0) part else part.substring(0, i)
            if (i < 0) out.add("query key '$key' has no value")
            seen[key] = (seen[key] ?: 0) + 1
        }
        seen.filter { it.value > 1 }.forEach { (k, n) ->
            out.add("query key '$k' appears $n times; the last one wins")
        }
        return out
    }

    /**
     * 3.5.49 items 18/19: the one place that says what is wrong with a profile
     * before it is imported or built. Null when it is complete and valid; else
     * the editor field to show the reason on and the reason itself.
     */
    fun inputProblem(p: ShardProfile): Pair<String, String>? {
        // 3.5.56: an unknown encryption/security/network/flow/headerType/mode/obfs
        // value is the connect's to refuse (ShardOutboundBuilder.inputProblem via
        // validate) — the link imports and stays editable exactly as written.
        // Only a size box whose text is not a number blocks the import and the save.
        com.msnguard.vpn.shard.ShardOutboundBuilder.sizeTextProblem(p)?.let { return it }
        if (p.configType == ShardType.SHADOWSOCKS) {
            val m = p.method?.trim().orEmpty()
            if (m.isNotEmpty() && m !in ssMethodOptions())
                return "method" to "method=$m: unknown method"
        }
        // 3.5.51 item 9: the MASQUE request-headers JSON has no control on any
        // other type's screen; keeping it hidden there would drop it silently
        // on the save, so the save is blocked with a reason that names it.
        if (p.configType != ShardType.MASQUE && !p.headers.isNullOrBlank())
            return "headers" to "headers JSON belongs to MASQUE only — clear it or switch back to MASQUE"
        return baseInputProblem(p)
    }

    /**
     * 3.5.51 item 4: the checks a link must pass to be read at all (the same
     * set the 3.5.50 parser applied). The unknown-value checks the builder
     * names live in inputProblem() above; parseLine() keeps this narrower set
     * so a link with such a value is still read and refused in words at
     * refusal()/import instead of disappearing as "unreadable".
     */
    private fun baseInputProblem(p: ShardProfile): Pair<String, String>? {
        val port = p.serverPort
        val portOk = if (p.configType == ShardType.HYSTERIA2 && port.isNullOrBlank()) true
        else port?.toIntOrNull()?.let { it in 1..65535 } == true
        if (!portOk) return "serverPort" to "Enter a valid port"

        val type = p.configType
        val needsSecret = type == ShardType.VLESS || type == ShardType.VMESS ||
            type == ShardType.TROJAN || type == ShardType.SHADOWSOCKS || type == ShardType.HYSTERIA2
        if (needsSecret && p.password.isNullOrBlank()) return "password" to "Password cannot be empty"
        if (type == ShardType.SHADOWSOCKS && p.method.isNullOrBlank()) return "method" to "Method cannot be empty"
        // 3.5.50 item 11: WireGuard and MASQUE are useless without their key
        // pair — a link carrying no private or no public key is not imported,
        // and the reason names the key that is missing.
        if (type == ShardType.WIREGUARD || type == ShardType.MASQUE) {
            if (p.password.isNullOrBlank())
                return "password" to "${typeName(type)} needs the private key (userinfo) — not imported without it"
            if (p.publicKey.isNullOrBlank())
                return "publicKey" to "${typeName(type)} needs the public key (publickey=) — not imported without it"
        }
        // 3.5.50 item 11: a hop range that is not ports is refused by its name
        // instead of reaching the core as text it cannot read.
        val hop = p.portHopping?.trim().orEmpty()
        if (hop.isNotEmpty()) {
            val bad = hop.split(",").map { it.trim() }.firstOrNull { tok ->
                val parts = tok.split("-")
                parts.size !in 1..2 ||
                    parts.any { part -> part.isEmpty() || !part.all { it.isDigit() } } ||
                    parts.any { part -> part.toIntOrNull()?.let { it in 1..65535 } != true } ||
                    (parts.size == 2 && parts[0].toInt() > parts[1].toInt())
            }
            if (bad != null) return "portHopping" to "Invalid port hop range: $bad"
        }

        // 3.5.56: an unknown security value is not refused here any more — the
        // link imports and stays editable as written, and the connect refuses it
        // by name (ShardOutboundBuilder.unknownValueProblem via validate).
        ShardDialMode.problem(p.dialMode)?.let { return "dialMode" to it }
        val ts = p.targetStrategy?.trim()
        if (!ts.isNullOrBlank() && ts !in targetStrategyOptions())
            return "targetStrategy" to "Unsupported targetStrategy: $ts"
        // 3.5.50 item 13: a JSON field that holds invalid JSON blocks the save and
        // the connect with its own name and a reason that says JSON — a hidden
        // field (its control not on screen) is checked here as well, because the
        // profile carries the value in either case.
        for ((field, value) in listOf(
            "xhttpExtra" to p.xhttpExtra,
            "xdriveExtra" to p.xdriveExtra,
            "finalMask" to p.finalMask,
            "echOutbound" to p.echOutbound,
        )) {
            if (value.isNullOrBlank()) continue
            val ok = try {
                JSONObject(value)
                true
            } catch (_: Exception) {
                false
            }
            if (!ok) return field to "Invalid JSON in $field: not a JSON object — fix or clear the field"
        }
        return null
    }

    // ---- duplicate identity ----

    /**
     * The settings a profile carries, as one comparable string: everything the
     * outbound or the parser would read, and the name left out. Two links with
     * the same tunnel and different names compare equal.
     */
    fun key(p: ShardProfile): String = listOf(
        typeName(p.configType), p.server.orEmpty(), p.serverPort.orEmpty(), p.password.orEmpty(),
        p.method.orEmpty(), p.flow.orEmpty(), p.username.orEmpty(), p.network.orEmpty(),
        p.headerType.orEmpty(), p.host.orEmpty(), p.path.orEmpty(), p.seed.orEmpty(),
        p.kcpMtu?.toString().orEmpty(), p.kcpTti?.toString().orEmpty(), p.quicSecurity.orEmpty(),
        p.quicKey.orEmpty(), p.packetEncoding.orEmpty(), p.mode.orEmpty(), p.serviceName.orEmpty(),
        p.authority.orEmpty(), p.xhttpMode.orEmpty(), p.xhttpExtra.orEmpty(), p.finalMask.orEmpty(),
        p.dialMode.orEmpty(), p.tcpUserTimeout?.toString().orEmpty(), p.targetStrategy.orEmpty(),
        p.security.orEmpty(), p.sni.orEmpty(), p.alpn.orEmpty(), p.fingerPrint.orEmpty(),
        p.cipherSuites.orEmpty(), p.curvePreferences.orEmpty(),
        p.enableSessionResumption?.toString().orEmpty(), p.insecure?.toString().orEmpty(),
        p.echConfigList.orEmpty(), p.echOutbound.orEmpty(), p.verifyPeerCertByName.orEmpty(),
        p.pinnedCA256.orEmpty(), p.publicKey.orEmpty(), p.shortId.orEmpty(), p.spiderX.orEmpty(),
        p.mldsa65Verify.orEmpty(), p.obfs.orEmpty(), p.obfsPassword.orEmpty(),
        p.minPacketSize.orEmpty(), p.maxPacketSize.orEmpty(), p.portHopping.orEmpty(),
        p.portHoppingInterval.orEmpty(), p.bandwidthDown.orEmpty(), p.bandwidthUp.orEmpty(),
        p.alterId?.toString().orEmpty(), p.headers.orEmpty(), p.preSharedKey.orEmpty(),
        p.reserved.orEmpty(), p.localAddress.orEmpty(), p.remoteDNS.orEmpty(), p.mtu.orEmpty(),
        p.xdriveService.orEmpty(), p.xdriveSecrets.orEmpty(), p.xdriveExtra.orEmpty(),
        p.browserDialerMode.orEmpty(),
        // 3.5.50 item 12: the SOCKS version and the Shadowsocks plugin change
        // what is dialled, so they are part of the identity too. 3.5.55: the
        // plugin counts as its real shape (obfs=http host/path), not its raw text.
        p.socksVersion?.toString().orEmpty(), ssPluginIdentity(p),
        // 3.5.52: mux changes what is dialled, so it is part of the identity.
        p.muxEnabled?.toString().orEmpty(), p.muxMaxInnerConns?.toString().orEmpty(),
        p.muxXudpMaxInnerConns?.toString().orEmpty(), p.muxXudpProxyUDP443.orEmpty(),
        p.muxMaxReuseTimes?.toString().orEmpty(), p.muxXudpMaxReuseTimes?.toString().orEmpty(),
    ).joinToString("|")

    fun keyOfLink(link: String): String? = parseLine(link)?.let(::key)

    /**
     * 3.5.46: keys a link carries that its own parser never reads. The link is
     * the store, so such a key is gone on the first save; [importText] names
     * each one in the log instead of losing it without a word. A VMess link's
     * keys are its JSON's top level (VmessFmt.JSON_KEYS); every other scheme's
     * are its query keys (ShardFmtBase.queryKeys, per parser).
     */
    fun unkeptKeys(link: String): List<String> {
        val trimmed = link.trim()
        val type = schemeOf(trimmed) ?: return emptyList()
        if (type == ShardType.VMESS) {
            val json = try {
                JSONObject(ShardUtils.decode(trimmed.removePrefix("vmess://").substringBefore('#')))
            } catch (_: Exception) {
                null
            } ?: return emptyList()
            val names = ArrayList<String>()
            val keys = json.keys()
            while (keys.hasNext()) names += keys.next()
            return names.filter { it.isNotEmpty() && it !in VmessFmt.JSON_KEYS }
        }
        val parser = when (type) {
            ShardType.VLESS -> VlessFmt
            ShardType.TROJAN -> TrojanFmt
            ShardType.SHADOWSOCKS -> ShadowsocksFmt
            ShardType.SOCKS -> SocksFmt
            ShardType.HYSTERIA2 -> Hysteria2Fmt
            ShardType.WIREGUARD -> WireguardFmt
            ShardType.MASQUE -> MasqueFmt
            else -> return emptyList()
        }
        val qp = try {
            parser.getQueryParam(URI(ShardUtils.fixIllegalUrl(trimmed)))
        } catch (_: Exception) {
            return emptyList()
        }
        return qp.keys.filter { it.isNotEmpty() && it !in parser.queryKeys }
    }

    /**
     * 3.5.50 item 14: the notes a link carries are named at import time, in the
     * same moment the link is imported — a key the query repeats (the parser's
     * map keeps only the last one), a key given with an empty value, and a key
     * no parser of this scheme reads. The parser itself keeps no note of these,
     * so they are read from the link's own query here.
     */
    fun importNotes(profile: ShardProfile, link: String): List<String> {
        val notes = ArrayList<String>()
        val trimmed = link.trim()
        val type = schemeOf(trimmed) ?: return notes
        val parser = when (type) {
            ShardType.VLESS -> VlessFmt
            ShardType.TROJAN -> TrojanFmt
            ShardType.SHADOWSOCKS -> ShadowsocksFmt
            ShardType.SOCKS -> SocksFmt
            ShardType.HYSTERIA2 -> Hysteria2Fmt
            ShardType.WIREGUARD -> WireguardFmt
            ShardType.MASQUE -> MasqueFmt
            else -> null
        }
        // 3.5.58 item 4: VMess is a JSON link and a link may carry no query at
        // all; neither early return may swallow the notes that describe the
        // parsed profile (the forced security, the leftovers, the fields outside
        // the network). Only the query analysis is skipped for them.
        if (parser == null && type != ShardType.VMESS) return notes
        val raw = if (parser == null) "" else try {
            URI(ShardUtils.fixIllegalUrl(trimmed)).rawQuery.orEmpty()
        } catch (_: Exception) {
            ""
        }
        val pairs: List<Pair<String, String>> = if (raw.isEmpty()) emptyList() else raw.split("&").mapNotNull { part ->
            val idx = part.indexOf('=')
            if (idx < 0) part to "" else part.substring(0, idx) to ShardUtils.decodeURIComponent(part.substring(idx + 1))
        }
        if (parser == null) {
            unkeptKeys(trimmed).takeIf { it.isNotEmpty() }?.let {
                notes += "key(s) no parser reads: " + it.joinToString()
            }
        } else if (pairs.isNotEmpty()) {
            val seen = HashSet<String>()
            val repeated = LinkedHashSet<String>()
            val empty = LinkedHashSet<String>()
            for ((k, v) in pairs) {
                if (k.isEmpty()) continue
                if (!seen.add(k)) repeated += k
                if (v.isBlank()) empty += k
            }
            if (repeated.isNotEmpty()) notes += "key(s) repeated; only the last value is kept: " + repeated.joinToString()
            if (empty.isNotEmpty()) notes += "key(s) with an empty value: " + empty.joinToString()
            val extra = pairs.map { it.first }.filter { it.isNotEmpty() && it !in parser.queryKeys }.distinct()
            if (extra.isNotEmpty()) notes += "key(s) no parser reads: " + extra.joinToString()
        }
        // 3.5.51 items 8/10: the plugin, the security the parser forced, a
        // security leftover and a field outside the chosen network are named
        // here, at import time, in the log.
        if (!profile.ssPlugin.isNullOrBlank())
            notes += "Shadowsocks plugin kept: plugin=${profile.ssPlugin}"
        val given = pairs.map { it.first }.toSet()
        // VMess carries its TLS flag in the JSON ("tls"), not under the query key
        // "security": the query's forced-tls note says nothing about it.
        if (type != ShardType.VMESS && profile.security == "tls" && "security" !in given)
            notes += "security forced to tls for ${typeName(type)} (the link carried none)"
        if (profile.security != "reality") {
            val under = profile.security.orEmpty().ifBlank { "none" }
            val leftovers = listOf(
                "pbk" to profile.publicKey, "sid" to profile.shortId,
                "spx" to profile.spiderX, "pqv" to profile.mldsa65Verify,
            ).filter { (_, v) -> !v.isNullOrBlank() }.map { it.first }
            if (leftovers.isNotEmpty())
                notes += "security leftover(s) kept but unused under $under: " + leftovers.joinToString()
        }
        val net = ShardNetwork.fromString(profile.network)
        val misplaced = ArrayList<String>()
        if (net != ShardNetwork.GRPC) {
            if (!profile.serviceName.isNullOrBlank()) misplaced += "serviceName"
            if (!profile.authority.isNullOrBlank()) misplaced += "authority"
            if (!profile.mode.isNullOrBlank()) misplaced += "mode"
        }
        if (net != ShardNetwork.KCP && !profile.seed.isNullOrBlank()) misplaced += "seed"
        if (net != ShardNetwork.XHTTP) {
            if (!profile.xhttpMode.isNullOrBlank()) misplaced += "xhttpMode"
            if (!profile.xhttpExtra.isNullOrBlank()) misplaced += "xhttpExtra"
        }
        if (misplaced.isNotEmpty())
            notes += "field(s) outside network $net (kept, the builder ignores them until it is chosen): " +
                misplaced.joinToString()
        return notes
    }

    // ---- storage ----

    fun all(context: Context): List<V2ConfigEntry> {
        val raw = context.profiled().getString(PREF, null) ?: return emptyList()
        val array = try {
            JSONArray(raw)
        } catch (_: Exception) {
            return emptyList()
        }
        val out = mutableListOf<V2ConfigEntry>()
        for (at in 0 until array.length()) {
            val item = array.optJSONObject(at) ?: continue
            val link = item.optString("link").trim()
            if (link.isEmpty()) continue
            out += V2ConfigEntry(
                id = item.optString("id").ifBlank { link.hashCode().toString() },
                label = item.optString("label").ifBlank { "V2Ray" },
                link = link,
                type = item.optString("type").ifBlank { schemeOf(link)?.let(::typeName).orEmpty() },
                addedAt = item.optLong("addedAt", 0L),
            )
        }
        return out
    }

    fun byId(context: Context, id: String): V2ConfigEntry? =
        all(context).firstOrNull { it.id == id }

    /** Reads the clipboard text, or a subscription body, and adds every config
     *  it carries that is not already saved. */
    fun importText(context: Context, text: String): ImportResult {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return ImportResult(false, 0, 0, 0)
        // A whole-body base64 subscription is decoded once, exactly as
        // ShardImport does; a single link that happens to decode is left alone
        // when the decoded text carries no scheme.
        val decoded = ShardUtils.decode(trimmed)
        val body = if (schemeLines(trimmed).isEmpty() && schemeLines(decoded).isNotEmpty()) decoded else trimmed
        val lines = body.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
        // 3.5.49 item 29: a link inside a sentence is taken from its scheme to
        // the next whitespace (linksInText), not the whole line.
        val linkLines = linksInText(lines.joinToString("\n"))
        if (linkLines.isEmpty()) return ImportResult(false, 0, 0, 0)

        val existing = all(context).mapNotNull { keyOfLink(it.link) }.toMutableSet()
        val saved = all(context).toMutableList()
        var added = 0
        var duplicates = 0
        var failed = 0
        val reasons = ArrayList<String>()
        for (line in linkLines) {
            // 3.5.56: the reason a link could not be read is named by the field
            // that is wrong — never by the link, the id or the password.
            val parsed = parseWithReason(line)
            val profile = parsed.profile
            if (profile == null) {
                failed++
                val why = parsed.why ?: "unreadable link"
                reasons += why
                ConnectionLog.record("V2 import refused: $why")
                continue
            }
            // 3.5.46: a key the scheme's parser never reads is named here — the
            // link is the store, so the first save would drop it without a word.
            // 3.5.50 item 14: every note the link carries — a repeated key, an
            // empty value, a key no parser reads — is in the log at import time.
            importNotes(profile, line).forEach { ConnectionLog.record("V2 import note: $it") }
            // 3.5.51 item 4: a profile inputProblem refuses is not stored; the
            // reason goes to the log and the screen with the field it names.
            val problem = inputProblem(profile)
            if (problem != null) {
                failed++
                val why = "${problem.first}: ${problem.second}"
                reasons += why
                ConnectionLog.record("V2 import refused: $why")
                continue
            }
            val k = key(profile)
            if (!existing.add(k)) { duplicates++; continue }
            val entry = V2ConfigEntry(
                id = "v" + System.currentTimeMillis().toString(36) + added.toString(36),
                label = profile.remarks.ifBlank { profile.server ?: "V2Ray" },
                link = line,
                type = typeName(profile.configType),
                addedAt = System.currentTimeMillis(),
            )
            saved += entry
            added++
        }
        if (added > 0) write(context, saved)
        return ImportResult(true, added, duplicates, failed, reasons)
    }

    private fun schemeLines(text: String): List<String> =
        text.lines().map { it.trim() }.filter { it.contains("://") }

    /**
     * 3.5.49 item 29 and 3.5.50 item 17: every link in the text, not just the
     * first one on a line. A link runs from its scheme to the first character
     * that cannot be part of one — whitespace, a quote, a bracket or a
     * separator — so "(vless://…)", "vless://…," and two links on one line all
     * come out clean.
     */
    fun linksInText(text: String): List<String> {
        val out = ArrayList<String>()
        val lower = text.lowercase()
        val schemes = SCHEMES_IN_TEXT
        var from = 0
        while (from < text.length) {
            var hit = -1
            var hitLen = 0
            for (s in schemes) {
                val at = lower.indexOf(s, from)
                if (at < 0) continue
                if (hit < 0 || at < hit || (at == hit && s.length > hitLen)) {
                    hit = at
                    hitLen = s.length
                }
            }
            if (hit < 0) break
            val before = if (hit == 0) ' ' else lower[hit - 1]
            if (before.isLetterOrDigit() || before == '_' || before == '-') {
                from = hit + hitLen
                continue
            }
            var end = hit + hitLen
            while (end < text.length && !isLinkBreak(text, end, hit)) end++
            var link = text.substring(hit, end)
            // punctuation that ends the sentence, not the link
            link = link.trimEnd('.', '!', '?')
            if (schemeOf(link) != null) out.add(link)
            from = end
        }
        return out
    }

    /**
     * 3.5.54: a comma or semicolon inside a link's query VALUE is part of the
     * link (alpn=h2,http/1.1 · mport=443,5000-6000 · reserved=1,2,3 ·
     * address=a,b · dns=a,b · plugin=obfs-local;obfs=http), as the reference
     * keeps the whole line (PattNG AngConfigManager.parseBatchConfig,
     * handler/AngConfigManager.kt:245-262). Only a separator that starts a new
     * "key=value" of the same link, or another link, ends it. Every other
     * break, and every break before the query or after the fragment, is as before.
     */
    private fun isLinkBreak(text: String, i: Int, linkStart: Int): Boolean {
        val c = text[i]
        if (c.isWhitespace() || c in "\"'()[]<>") return true
        if (c != ',' && c != ';') return false
        // A separator ends the link unless it sits inside the query, before the fragment.
        val queryAt = text.indexOf('?', linkStart)
        val hashAt = text.indexOf('#', linkStart)
        val inQuery = queryAt in 0 until i && (hashAt < 0 || i < hashAt)
        if (!inQuery) return true
        // Inside a query value every separator stays part of the link; only another
        // link starting right after it ends this one.
        val after = text.substring(i + 1)
        return SCHEMES_IN_TEXT.any { after.startsWith(it, ignoreCase = true) }
    }

    private val SCHEMES_IN_TEXT = listOf(
        "vless://", "vmess://", "trojan://", "ss://", "socks5://", "socks4://", "socks://",
        "hysteria2://", "hy2://", "wireguard://", "masque://",
    )

    /** True when [text] carries a link one of the parsers owns, alone or in a sentence. */
    fun looksLikeLink(text: String): Boolean = linksInText(text).isNotEmpty()

    /** Replaces the link and name of [id]; false when the new settings belong
     *  to another entry, so an edit cannot quietly create a duplicate. */
    fun update(context: Context, id: String, link: String, label: String): Boolean {
        val profile = parseLine(link) ?: return false
        val entries = all(context)
        val k = key(profile)
        val clash = entries.firstOrNull { it.id != id && keyOfLink(it.link) == k }
        if (clash != null) return false
        val moved = entries.map {
            if (it.id == id) it.copy(link = link.trim(), label = label.trim().ifBlank { profile.remarks.ifBlank { "V2Ray" } }, type = typeName(profile.configType))
            else it
        }
        write(context, moved)
        return true
    }

    fun remove(context: Context, id: String) {
        write(context, all(context).filterNot { it.id == id })
    }

    private fun write(context: Context, entries: List<V2ConfigEntry>) {
        val array = JSONArray()
        for (entry in entries) {
            array.put(
                JSONObject()
                    .put("id", entry.id)
                    .put("label", entry.label)
                    .put("link", entry.link)
                    .put("type", entry.type)
                    .put("addedAt", entry.addedAt),
            )
        }
        context.profiled().edit().putString(PREF, array.toString()).apply()
    }

    // ---- what this build can and cannot connect ----

    /**
     * Why a freshly built outbound cannot run, in the builder's own words; null
     * when the outbound builds. The builder is the source of truth: its
     * `Unsupported` message is what the log and the screen show.
     */
    /**
     * 3.5.49 item 25: what a save must report — every parameter the pinned core
     * drops or ignores. Stub: today the save reports nothing.
     */
    fun saveNotes(profile: ShardProfile): List<String> =
        com.msnguard.vpn.shard.ShardOutboundBuilder.notes(profile)

    fun refusal(profile: ShardProfile): String? = try {
        // The builder writes a flat outbound for these two, but this build
        // carries no wireguard/masque outbound shape on the xray path, so the
        // link is kept and its refusal is stated here instead of letting the
        // core reject a config it cannot load.
        if (profile.configType == ShardType.WIREGUARD || profile.configType == ShardType.MASQUE) {
            return "${profile.configType.scheme}: this build has no ${typeName(profile.configType)} outbound on the xray path"
        }
        ShardOutboundBuilder.outbound(profile, "proxy")
        null
    } catch (e: ShardOutboundBuilder.Unsupported) {
        e.message ?: "unsupported config"
    } catch (e: Exception) {
        e.message ?: "unsupported config"
    }

    // ---- what the editor needs to list ----

    /** Every protocol type this editor can write, in the reference's own order. */
    fun types(): List<ShardType> = listOf(
        ShardType.VLESS, ShardType.VMESS, ShardType.TROJAN, ShardType.SHADOWSOCKS,
        ShardType.SOCKS, ShardType.HYSTERIA2, ShardType.WIREGUARD, ShardType.MASQUE,
    )

    fun typeLabel(type: ShardType): String = when (type) {
        ShardType.VLESS -> "VLESS"
        ShardType.VMESS -> "VMess"
        ShardType.TROJAN -> "Trojan"
        ShardType.SHADOWSOCKS -> "Shadowsocks"
        ShardType.SOCKS -> "SOCKS"
        ShardType.HYSTERIA2 -> "Hysteria2"
        ShardType.WIREGUARD -> "WireGuard"
        ShardType.MASQUE -> "MASQUE"
    }

    /** The type label of a parsed profile. */
    fun typeLabel(p: ShardProfile): String = typeLabel(p.configType)

    /** The type label of a service marker ("V2-VLESS" → "VLESS"); the marker
     *  itself when it names no type this build knows. */
    fun typeLabelOfMarker(marker: String): String =
        ShardType.entries.firstOrNull { marker == "V2-" + it.name }?.let(::typeLabel) ?: marker

    /** The core's protocol marker for a selected config: "V2-<TYPE>". The
     *  service dispatches on this prefix, and it must not collide with any
     *  other transport's marker. */
    fun protocolMarker(p: ShardProfile): String = "V2-" + p.configType.name

    /**
     * The transports the pinned core still accepts, as the link spells them.
     *
     * `h2`, `http` and `quic` are left out on purpose: the core removed them
     * (ShardOutboundBuilder.refusal says so), so offering them here would only
     * build a config that cannot load.
     */
    fun networks(): List<String> = networkOptions()

    /** The network a profile carries, or TCP when it carries none. */
    fun maxNetworkOf(network: String?): String {
        val n = network?.lowercase()?.ifBlank { ShardNetwork.TCP } ?: ShardNetwork.TCP
        return if (networks().contains(n)) n else ShardNetwork.TCP
    }

    /**
     * The dialModes the reference offers in its dropdown, verbatim: the same
     * four values, in the same order, written the way the core reads them.
     */
    fun dialModes(): List<String> = dialModePresetValues

    /** The dropdown shows the mode itself — the core's own spelling, which is
     *  also what a pick writes into the box. */
    fun dialModeLabel(mode: String): String = mode

    /**
     * The text a pick puts in the box. A dialMode is a dialMode: the reference
     * writes it verbatim, so a pick never invents a host or a port.
     */
    fun dialModeText(mode: String, server: String?, port: String?): String = mode

    /** Adds a freshly written link under its own id. */
    fun save(context: Context, link: String, label: String, type: String): V2ConfigEntry? {
        val profile = parseLine(link) ?: return null
        val entries = all(context).toMutableList()
        if (entries.any { keyOfLink(it.link) == key(profile) }) return null
        val entry = V2ConfigEntry(
            id = "v" + System.currentTimeMillis().toString(36),
            label = label.trim().ifBlank { profile.remarks.ifBlank { profile.server ?: "V2Ray" } },
            link = link.trim(),
            type = type.ifBlank { typeName(profile.configType) },
            addedAt = System.currentTimeMillis(),
        )
        entries += entry
        write(context, entries)
        return entry
    }

    // ---- profile <-> link ----

    /** The link a saved config is shared as and reopened from. Everything the
     *  profile carries is written, so an edit never loses a parameter. */
    fun toLink(p: ShardProfile): String {
        // 3.5.46: the label is the profile's remarks verbatim, as the
        // reference's FmtBase.toUri writes it; the old fallback to the server
        // name put a value back into a remarks box the user had cleared.
        val label = ShardUtils.encodeURIComponent(p.remarks.orEmpty())
        val hostPort = (if ((p.server ?: "").contains(":")) "[" + p.server + "]" else p.server.orEmpty()) + ":" + (p.serverPort ?: "")
        if (p.configType == ShardType.VMESS) return vmessJson(p)
        // wireguard:// — the reference's own toUri: publickey, reserved, address,
        // mtu, presharedkey, dns, fm, dialMode; the secret key is the userinfo.
        if (p.configType == ShardType.WIREGUARD) {
            val wq = ArrayList<String>()
            fun wadd(k: String, v: String?) { if (!v.isNullOrBlank()) wq += k + "=" + ShardUtils.encodeURIComponent(v) }
            wadd("publickey", p.publicKey)
            // 3.5.58 item 7: reserved is written whenever it is not null, empty
            // included (PattNG WireguardFmt.toUri: if (config.reserved != null)),
            // so a cleared box reopens cleared instead of 0,0,0.
            if (p.reserved != null)
                wq += "reserved=" + ShardUtils.encodeURIComponent(p.reserved.orEmpty().replace(" ", ""))
            wadd("address", p.localAddress?.replace(" ", ""))
            p.mtu?.let { wadd("mtu", it) }
            p.preSharedKey?.let { wadd("presharedkey", it.replace(" ", "")) }
            p.remoteDNS?.let { wadd("dns", it.replace(" ", "")) }
            wadd("fm", p.finalMask)
            wadd("dialMode", p.dialMode)
            // 3.5.44: the editor offers targetStrategy for WireGuard too; the
            // link is the store, so it is written like every other parameter.
            wadd("targetStrategy", p.targetStrategy)
            val query = if (wq.isEmpty()) "" else "?" + wq.joinToString("&")
            return "wireguard://" + ShardUtils.encodeURIComponent(p.password.orEmpty()) + "@" + hostPort + query + "#" + label
        }
        val scheme = when (p.configType) {
            ShardType.VLESS -> "vless"
            ShardType.TROJAN -> "trojan"
            ShardType.SHADOWSOCKS -> "ss"
            // 3.5.49 item 21: socks4:// keeps its scheme (the version distinction).
            ShardType.SOCKS -> if (p.socksVersion == 4) "socks4" else "socks"
            ShardType.HYSTERIA2 -> "hysteria2"
            ShardType.WIREGUARD -> "wireguard"
            ShardType.MASQUE -> "masque"
            else -> "vless"
        }
        val user = when (p.configType) {
            // 3.5.48: percent-encode the base64 userinfo. Standard base64 can
            // carry '/', which java.net.URI does not allow in userinfo — the
            // saved SS/SOCKS link then failed to parse (the share link too)
            // exactly for passwords/usernames whose base64 has that delimiter.
            // Every parser reads uri.userInfo (percent-decoded), so it gets the
            // same base64 back.
            ShardType.SHADOWSOCKS -> ShardUtils.encodeURIComponent(ShardUtils.encode(SHADOWSOCKS_SEP(p)))
            // The reference's SocksFmt.toUri: base64 of "user:password", or
            // ":password" for a password without a username (3.5.44: keeps it
            // instead of dropping it), without padding; percent-encoded for
            // the same reason as Shadowsocks above.
            ShardType.SOCKS -> ShardUtils.encodeURIComponent(
                ShardUtils.encode(
                    p.username.orEmpty() + ":" + p.password.orEmpty(),
                    true,
                )
            )
            else -> ShardUtils.encodeURIComponent(p.password.orEmpty())
        }
        val q = ArrayList<String>()
        fun add(k: String, v: String?) {
            if (!v.isNullOrBlank()) q += k + "=" + ShardUtils.encodeURIComponent(v)
        }
        if (p.configType == ShardType.VLESS) add("encryption", p.method?.ifBlank { "none" } ?: "none")
        // 3.5.55: the plugin is written from the edited host/path (the reference
        // lays its obfs-host/path over host/path on every read, ShadowsocksFmt.kt:54-64).
        if (p.configType == ShardType.SHADOWSOCKS) add("plugin", ssPluginText(p))
        add("type", p.network?.ifBlank { ShardNetwork.TCP })
        add("headerType", p.headerType)
        // Not in the reference editor, kept so an edit never drops what a link
        // brought: the builder's notes() names each of them as ignored.
        add("quicSecurity", p.quicSecurity)
        add("key", p.quicKey)
        add("packetEncoding", p.packetEncoding)
        add("host", p.host)
        add("path", p.path)
        add("seed", p.seed)
        add("mtu", p.kcpMtu?.toString())
        add("tti", p.kcpTti?.toString())
        // 3.5.46: `mode` is the active network's own mode (gRPC's multiMode, or
        // XHTTP's mode), as the reference writes it; the OTHER network's value
        // travels under its own key, so a save keeps both and switching the
        // network never loses the previous one (getItemFormQuery reads them back
        // the same way).
        val netKind = ShardNetwork.fromString(p.network)
        add("mode", if (netKind == ShardNetwork.XHTTP) p.xhttpMode else p.mode)
        if (netKind == ShardNetwork.XHTTP) add("grpcMode", p.mode) else add("xhttpMode", p.xhttpMode)
        add("serviceName", p.serviceName)
        add("authority", p.authority)
        add("extra", p.xhttpExtra)
        add("fm", p.finalMask)
        add("dialMode", p.dialMode)
        add("security", p.security)
        add("sni", p.sni)
        add("fp", p.fingerPrint)
        add("alpn", p.alpn)
        add("cs", p.cipherSuites)
        add("cp", p.curvePreferences)
        if (p.enableSessionResumption == true) add("esr", "1")
        if (p.insecure == true) add("insecure", "1")
        add("ech", p.echConfigList)
        add("echOutbound", p.echOutbound)
        add("vcn", p.verifyPeerCertByName)
        // 3.5.44: the reference's Hysteria2Fmt spells the pin `pinSHA256`; the
        // other schemes keep `pcs`. Hysteria2Fmt.parse still accepts pcs.
        add(if (p.configType == ShardType.HYSTERIA2) "pinSHA256" else "pcs", p.pinnedCA256)
        // MASQUE spells the peer key `publickey` (MasqueFmt.parse); the rest use pbk.
        add(if (p.configType == ShardType.MASQUE) "publickey" else "pbk", p.publicKey)
        add("sid", p.shortId)
        add("spx", p.spiderX)
        add("pqv", p.mldsa65Verify)
        add("flow", p.flow)
        // 3.5.52: mux — the reference keeps it on the profile (PattNG
        // ProfileItem.kt:24-29) and writes nothing into the link; our store is
        // the link, so the six fields are written under their own names.
        p.muxEnabled?.let { add("mux", if (it) "1" else "0") }
        add("muxMaxInnerConns", p.muxMaxInnerConns?.toString())
        add("muxXudpMaxInnerConns", p.muxXudpMaxInnerConns?.toString())
        add("muxXudpProxyUDP443", p.muxXudpProxyUDP443)
        add("muxMaxReuseTimes", p.muxMaxReuseTimes?.toString())
        add("muxXudpMaxReuseTimes", p.muxXudpMaxReuseTimes?.toString())
        // Reference PattNG Hysteria2Fmt.kt:72-74:
        //   if (config.obfsPassword.isNotNullEmpty() && !config.obfs.equals("none", ignoreCase = true)) {
        //       dicQuery["obfs"] = if (isGecko) "gecko" else "salamander"
        //       dicQuery["obfs-password"] = config.obfsPassword.orEmpty() }
        // The reference (Hysteria2Fmt.kt:37) turns an explicit "none" into an
        // empty mask and writes neither it nor the password back. Here the
        // negation is a decision the user made on purpose: it is kept in the
        // link with its password, so the next connect says what became of them.
        if (p.obfs.equals("none", ignoreCase = true)) {
            add("obfs", "none")
            add("obfs-password", p.obfsPassword)
        } else if (!p.obfsPassword.isNullOrEmpty()) {
            // 3.5.56: the reference writes "salamander" for any mask that is not
            // gecko (PattNG Hysteria2Fmt.kt:72-74), which turned a value it did
            // not know into another one on every save. The name stays as the
            // link wrote it; the builder refuses an unknown mask by name.
            add("obfs", p.obfs?.trim()?.takeIf { it.isNotEmpty() } ?: "salamander")
            add("obfs-password", p.obfsPassword)
        }
        add("minPacketSize", p.minPacketSize)
        add("maxPacketSize", p.maxPacketSize)
        add("mport", p.portHopping)
        add("hop-interval", p.portHoppingInterval)
        add("up", p.bandwidthUp)
        add("down", p.bandwidthDown)
        p.tcpUserTimeout?.let { add("tut", it.toString()) }
        add("targetStrategy", p.targetStrategy)
        if (p.configType == ShardType.MASQUE) {
            add("address", p.localAddress.orEmpty())
            add("dns", p.remoteDNS.orEmpty())
            add("headers", p.headers)
        }
        add("browserDialer", p.browserDialerMode)
        // 3.5.58 item 1: the editor's memory for every network that is not the
        // active one (PattNG keeps one shared host/path state; the link is our
        // store, so the previous network's edit travels here).
        add("netMemo", p.netMemo)
        add("xdriveService", p.xdriveService)
        add("xdriveSecrets", p.xdriveSecrets)
        add("xdriveExtra", p.xdriveExtra)
        // wireguard/masque extras kept verbatim by parseRequestReply.
        if (p.configType == ShardType.WIREGUARD || p.configType == ShardType.MASQUE) {
            p.xhttpExtra?.takeIf { it.isNotBlank() }?.let { blob ->
                try {
                    val o = JSONObject(blob)
                    for (k in o.keys()) add(k, o.optString(k))
                } catch (_: Exception) {
                }
            }
        }
        val query = if (q.isEmpty()) "" else "?" + q.joinToString("&")
        return "$scheme://$user@$hostPort$query#$label"
    }

    private fun SHADOWSOCKS_SEP(p: ShardProfile): String =
        (p.method.orEmpty()) + ":" + (p.password.orEmpty())

    private fun vmessJson(p: ShardProfile): String {
        val net = ShardNetwork.fromString(p.network ?: ShardNetwork.TCP)
        val j = JSONObject().apply {
            put("v", "2")
            put("ps", p.remarks)
            put("add", p.server.orEmpty())
            put("port", p.serverPort.orEmpty())
            put("id", p.password.orEmpty())
            put("aid", (p.alterId ?: 0).toString())
            put("scy", p.method?.ifBlank { "auto" } ?: "auto")
            put("net", net)
            // The classic JSON carries type/host/path per network, as the
            // reference's VmessFmt.toUri writes them.
            when (net) {
                ShardNetwork.KCP -> {
                    put("type", p.headerType.orEmpty())
                    put("host", p.host.orEmpty())
                    put("path", p.seed.orEmpty())
                }
                ShardNetwork.GRPC -> {
                    put("type", p.mode.orEmpty())
                    put("host", p.authority.orEmpty())
                    put("path", p.serviceName.orEmpty())
                }
                else -> {
                    put("type", p.headerType.orEmpty())
                    put("host", p.host.orEmpty())
                    put("path", p.path.orEmpty())
                }
            }
            put("tls", p.security.orEmpty())
            put("sni", p.sni.orEmpty())
            put("alpn", p.alpn.orEmpty())
            put("fp", p.fingerPrint.orEmpty())
            put("cs", p.cipherSuites.orEmpty())
            put("cp", p.curvePreferences.orEmpty())
            put("esr", if (p.enableSessionResumption == true) "1" else "")
            put("insecure", if (p.insecure == true) "1" else "0")
            put("vcn", p.verifyPeerCertByName.orEmpty())
            put("pcs", p.pinnedCA256.orEmpty())
            put("dialMode", p.dialMode.orEmpty())
            put("tut", p.tcpUserTimeout?.toString().orEmpty())
            // 3.5.43: everything the classic JSON has no key for, under the same
            // names the other schemes' links use (V2Configs.toLink), so a saved
            // VMess config keeps finalMask, ECH, the transport details and the
            // rest of what the editor and an imported link can set.
            put("fm", p.finalMask.orEmpty())
            put("ech", p.echConfigList.orEmpty())
            put("echOutbound", p.echOutbound.orEmpty())
            put("mode", p.mode.orEmpty())
            put("xhttpMode", p.xhttpMode.orEmpty())
            put("serviceName", p.serviceName.orEmpty())
            put("authority", p.authority.orEmpty())
            put("seed", p.seed.orEmpty())
            put("mtu", p.kcpMtu?.toString().orEmpty())
            put("tti", p.kcpTti?.toString().orEmpty())
            put("extra", p.xhttpExtra.orEmpty())
            put("xdriveService", p.xdriveService.orEmpty())
            put("xdriveSecrets", p.xdriveSecrets.orEmpty())
            put("xdriveExtra", p.xdriveExtra.orEmpty())
            put("browserDialer", p.browserDialerMode.orEmpty())
            // 3.5.58 item 1: the editor's memory for the networks that are not
            // the active one (see V2Configs.toLink's netMemo).
            put("netMemo", p.netMemo.orEmpty())
            put("targetStrategy", p.targetStrategy.orEmpty())
            put("quicSecurity", p.quicSecurity.orEmpty())
            put("key", p.quicKey.orEmpty())
            put("packetEncoding", p.packetEncoding.orEmpty())
            put("pbk", p.publicKey.orEmpty())
            put("sid", p.shortId.orEmpty())
            put("spx", p.spiderX.orEmpty())
            put("pqv", p.mldsa65Verify.orEmpty())
            // 3.5.52: mux (see V2Configs.toLink's note).
            put("mux", p.muxEnabled?.let { if (it) "1" else "0" }.orEmpty())
            put("muxMaxInnerConns", p.muxMaxInnerConns?.toString().orEmpty())
            put("muxXudpMaxInnerConns", p.muxXudpMaxInnerConns?.toString().orEmpty())
            put("muxXudpProxyUDP443", p.muxXudpProxyUDP443.orEmpty())
            put("muxMaxReuseTimes", p.muxMaxReuseTimes?.toString().orEmpty())
            put("muxXudpMaxReuseTimes", p.muxXudpMaxReuseTimes?.toString().orEmpty())
        }
        return "vmess://" + ShardUtils.encode(j.toString())
    }
    // ---- 3.5.42: the reference editor's option lists and ready-made values ----
    // Every list is the reference's own R.array (values/arrays.xml), in its order
    // and with its spelling, so a dropdown here offers exactly what the reference
    // offers. The names are the reference's string-array items too.

    fun networkOptions(): List<String> = listOf("tcp", "kcp", "ws", "httpupgrade", "xhttp", "h2", "grpc", "xdrive")
    fun tcpHeaderOptions(): List<String> = listOf("none", "http")
    fun kcpHeaderOptions(): List<String> = listOf("none", "srtp", "utp", "wechat-video", "dtls", "wireguard", "dns")
    fun grpcModeOptions(): List<String> = listOf("gun", "multi")
    fun xhttpModeOptions(): List<String> = listOf("auto", "packet-up", "stream-up", "stream-one")
    fun xdriveServiceOptions(): List<String> = listOf("google-drive", "s3", "template", "local")
    // 3.5.43: the reference's arrays keep a blank first item (security,
    // fingerprint, ALPN, curvePreferences, flow), so a choice can always be
    // put back to blank; grpc's guna stays commented out there.
    fun streamSecurityOptions(): List<String> = listOf("", "tls", "reality")
    fun uTlsOptions(): List<String> = listOf("", "chrome", "hellochrome_120", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized", "unsafe")
    fun alpnOptions(): List<String> = listOf("", "h3", "h2", "http/1.1", "h3,h2,http/1.1", "h3,h2", "h2,http/1.1")
    fun curvePreferencesOptions(): List<String> = listOf("", "X25519MLKEM768", "X25519", "X25519MLKEM768,X25519")
    fun browserDialerOptions(): List<String> = listOf("Disable", "OkHttp", "WebView")
    fun targetStrategyOptions(): List<String> = listOf("AsIs", "UseIP", "UseIPv4", "UseIPv6", "UseIPv4v6", "UseIPv6v4", "ForceIP", "ForceIPv4", "ForceIPv6", "ForceIPv4v6", "ForceIPv6v4")
    fun flowOptions(): List<String> = listOf("", "xtls-rprx-vision", "xtls-rprx-vision-udp443")
    fun vmessSecurityOptions(): List<String> = listOf("chacha20-poly1305", "aes-128-gcm", "auto", "none", "zero")
    fun ssMethodOptions(): List<String> = listOf("aes-256-gcm", "aes-128-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305", "xchacha20-poly1305", "xchacha20-ietf-poly1305", "none", "plain", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305")
    fun obfsOptions(): List<String> = listOf("none", "salamander", "gecko")

    /**
     * 3.5.50 item 13: every dropdown has a way back to blank. The lists that
     * already start with "" keep it as it is; the others get one blank row in
     * front, so a pick is never a one-way door out of the empty state.
     */
    fun withBlankChoice(options: List<String>): List<String> =
        if (options.firstOrNull() == "") options else listOf("") + options

    /**
     * 3.5.49 item 23: picking an obfs kind only records the kind. What the boxes
     * hold (obfs password, min/max packet size) stays in texts while hidden, so
     * a pick no longer wipes a value the user had typed.
     */
    fun onObfsPicked(picks: MutableMap<String, String>, picked: String) {
        picks["obfs"] = picked
    }

    /** The reference's finalMask presets: names and the exact JSON each pick puts in the field. */
    val finalMaskPresetNames: List<String> = listOf("tlshello-0-len (0-104-1-0-0-114-1-1-11)", "tlshello (6-98-1-0-0-114-1-1-11)", "udp-noise (rnd-24-1200-1230)", "merge")
    val finalMaskPresetValues: List<String> = listOf(
        "{\n  \"tcp\": [\n    {\"type\": \"fragment\", \"settings\": {\"packets\": \"tlshello\", \"lengths\": [\"0\", \"104\", \"1\"], \"delays\": [\"0\"], \"maxSplit\": \"0\"}},\n    {\"type\": \"fragment\", \"settings\": {\"packets\": \"1-1\", \"lengths\": [\"114\", \"1\"], \"delays\": [\"1\"], \"maxSplit\": \"11\"}}\n  ]\n}",
        "{\n  \"tcp\": [\n    {\"type\": \"fragment\", \"settings\": {\"packets\": \"tlshello\", \"lengths\": [\"6\", \"98\", \"1\"], \"delays\": [\"0\"], \"maxSplit\": \"0\"}},\n    {\"type\": \"fragment\", \"settings\": {\"packets\": \"1-1\", \"lengths\": [\"114\", \"1\"], \"delays\": [\"1\"], \"maxSplit\": \"11\"}}\n  ]\n}",
        "{\n  \"udp\": [\n    {\n      \"type\": \"noise\",\n      \"settings\": {\n        \"reset\": \"28\",\n        \"noise\": [\n          {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"},\n          {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"},\n          {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"},\n          {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"},\n          {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"},\n          {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"},\n          {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"},\n          {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"}, {\"rand\": \"1200-1230\", \"delay\": \"10\"}\n        ]\n      }\n    }\n  ]\n}",
        "{\n  \"tcp\": [\n    {\"type\": \"merge\", \"settings\": {\"times\": 100, \"delayMs\": 30, \"maxBytes\": 16384}}\n  ]\n}",
    )
    val cipherSuitesPresetNames: List<String> = listOf("semi-python-cipherSuites", "real-firefox-cipherSuites")
    val cipherSuitesPresetValues: List<String> = listOf(
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_RSA_WITH_AES_128_GCM_SHA256:TLS_RSA_WITH_AES_256_GCM_SHA384:TLS_RSA_WITH_AES_128_CBC_SHA:TLS_RSA_WITH_AES_256_CBC_SHA",
    )
    val dialModePresetNames: List<String> = listOf("oob.0", "oob.0,0", "ttl.10", "Decoy222.auto.chatgpt.com")
    val dialModePresetValues: List<String> = listOf("oob.0", "oob.0,0", "ttl.10", "Decoy222.auto.chatgpt.com")

    /** What a preset field holds: DEFAULT when blank, the index of a listed value, else NONE. */
    const val PRESET_NONE = -1
    const val PRESET_DEFAULT = -2

    /**
     * The reference's FieldPresets.indexOf, in the three match modes it has:
     * JSON (a finalMask, compared as parsed JSON so spacing and key order do not
     * matter), NAMES (cipherSuites split on ':' and trimmed, empty names
     * skipped), EXACT (dialMode, as written).
     */
    fun presetIndex(presetValues: List<String>, match: String, text: String): Int {
        fun key(value: String): Any? = when (match) {
            "JSON" -> jsonValue(value)
            "NAMES" -> value.split(':').map { it.trim() }.filter { it.isNotEmpty() }
            else -> value
        }
        if (match == "EXACT") {
            val i = presetValues.indexOf(text)
            return if (i >= 0) i else PRESET_NONE
        }
        val k = key(text) ?: return PRESET_NONE
        if (match == "NAMES" && (k as List<*>).isEmpty()) return PRESET_NONE
        val i = presetValues.indexOfFirst {
            val other = key(it) ?: return@indexOfFirst false
            if (match == "JSON") jsonEqual(other, k) else other == k
        }
        return if (i >= 0) i else PRESET_NONE
    }

    /**
     * 3.5.43: a JSON value parsed strictly, or null when the text is not one
     * whole JSON value (trailing text makes it none, as the reference's
     * JsonParser does).
     */
    private fun jsonValue(text: String): Any? = try {
        val tok = org.json.JSONTokener(text)
        val v = tok.nextValue()
        if (tok.nextClean() != '\u0000') null else v
    } catch (_: Exception) { null }

    /**
     * 3.5.43: structural equality of two parsed JSON values. org.json's
     * JSONObject compares by identity, so the same finalMask written with
     * another spacing or key order never matched its preset; here objects
     * compare by key set and values, arrays in order, numbers by value.
     */
    private fun jsonEqual(a: Any?, b: Any?): Boolean {
        if (a === b) return true
        if (a == null || b == null) return false
        if (a is JSONObject && b is JSONObject) {
            if (a.length() != b.length()) return false
            val keys = a.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                if (!b.has(k)) return false
                if (!jsonEqual(a.opt(k), b.opt(k))) return false
            }
            return true
        }
        if (a is JSONArray && b is JSONArray) {
            if (a.length() != b.length()) return false
            for (i in 0 until a.length()) if (!jsonEqual(a.opt(i), b.opt(i))) return false
            return true
        }
        if (a is Number && b is Number) return a.toDouble() == b.toDouble()
        return a == b
    }

    /** The pick a field holding [text] shows: DEFAULT when blank, else the index or NONE. */
    fun presetHeld(presetValues: List<String>, match: String, text: String): Int =
        if (text.isBlank()) PRESET_DEFAULT else presetIndex(presetValues, match, text)

    /** The text a pick puts in the field: a blank one for DEFAULT (the setting's default). */
    fun presetText(presetValues: List<String>, pick: Int): String? =
        if (pick == PRESET_DEFAULT) "" else presetValues.getOrNull(pick)

    /** A pick asks first only when it would take the place of a value of the user's own. */
    fun presetAsksBeforeReplacing(text: String, held: Int?): Boolean =
        text.isNotBlank() && (held == null || held == PRESET_NONE)

    // ---- 3.5.42: the editor's model, built as the reference builds its profile ----

    /** The reference's default targetStrategy: AsIs, which its outbound leaves out. */
    const val TARGET_STRATEGY_AS_IS = "AsIs"

    /** What the editor opens with: the three maps [fromEditor] reads. */
    data class EditorState(
        val texts: LinkedHashMap<String, String>,
        val picks: LinkedHashMap<String, String>,
        val switches: LinkedHashMap<String, Boolean>,
    )

    /**
     * 3.5.46: the host and path boxes are one pair shared by every network, but
     * the profile's host and path are the ACTIVE network's own (ws/h2/xhttp host
     * and path, gRPC authority+serviceName, KCP host+seed, xdrive's remote
     * folder). Without this, ws -> h2 -> ws showed the h2 host in the ws box and
     * the next save wrote it into ws. Each network keeps the pair it showed,
     * seeded with the draft's network so the first switch knows what the link
     * brought. Lives with the open editor; the link still stores one host/path.
     */
    class NetworkFieldMemory(
        initialNetwork: String?,
        host: String?,
        path: String?,
        headerType: String? = null,
        memo: String? = null,
    ) {
        private val hosts = HashMap<String, String>()
        private val paths = HashMap<String, String>()
        private val headers = HashMap<String, String>()

        init {
            // 3.5.58 item 1: the pairs of the networks that are NOT the active one,
            // read back from the link's own netMemo key before the active
            // network's own pair is written on top. The reference keeps one
            // shared host/path state (BaseServerActivity.kt:225-300) because its
            // editor reads a ProfileItem; our store is the link, so the memory of
            // the other networks rides in the link instead of dying with the
            // open editor and taking the previous network's edit along.
            loadMemo(memo)
            val start = networkKey(initialNetwork)
            hosts[start] = host.orEmpty()
            paths[start] = path.orEmpty()
            // 3.5.49 item 16: the header type box belongs to the network showing
            // it (tcp: none/http, kcp: srtp/utp/wechat-video/dtls/wireguard/dns).
            // Stored under the same key as host/path, seeded from the draft.
            headers[start] = headerType.orEmpty()
        }

        private fun loadMemo(memo: String?) {
            if (memo.isNullOrBlank()) return
            try {
                val obj = JSONObject(memo)
                for (k in obj.keys()) {
                    val arr = obj.optJSONArray(k) ?: continue
                    hosts[k] = arr.optString(0, "")
                    paths[k] = arr.optString(1, "")
                }
            } catch (_: Exception) {
                // A netMemo that cannot be read is no memory: the boxes fall back
                // to the profile's own values, never to a wrong pair.
            }
        }

        /** The memory as the link's netMemo value: every network but [exclude]. */
        fun memo(exclude: String?): String? {
            val skip = networkKey(exclude)
            val obj = JSONObject()
            for (k in hosts.keys) {
                if (k == skip) continue
                val h = hosts[k].orEmpty()
                val p = paths[k].orEmpty()
                if (h.isEmpty() && p.isEmpty()) continue
                obj.put(k, JSONArray().put(h).put(p))
            }
            return if (obj.length() == 0) null else obj.toString()
        }

        fun hostOf(network: String?): String = hosts[networkKey(network)].orEmpty()

        fun pathOf(network: String?): String = paths[networkKey(network)].orEmpty()

        /** Leaving [from] for [to]: store what the boxes hold under [from], hand back [to]'s own pair. */
        fun switch(from: String?, to: String?, host: String, path: String): Pair<String, String> {
            val was = networkKey(from)
            hosts[was] = host
            paths[was] = path
            return hostOf(to) to pathOf(to)
        }

        /** The header type remembered for [network]; empty when it never had one. */
        fun headerOf(network: String?): String = headers[networkKey(network)].orEmpty()

        /** Leaving [from] for [to] with its own header pick, the way host/path switch. */
        fun headerSwitch(from: String?, to: String?, headerType: String?): String {
            val was = networkKey(from)
            if (hasHeaderPick(was)) headers[was] = headerType.orEmpty()
            return if (hasHeaderPick(networkKey(to))) headerOf(to) else ""
        }

        companion object {
            /** 3.5.58: the editor's memory seeded from the profile it opened on. */
            fun of(draft: ShardProfile): NetworkFieldMemory =
                NetworkFieldMemory(draft.network, draft.host, draft.path, draft.headerType, draft.netMemo)

            /** Only tcp and kcp show a header type box; the others never store one. */
            fun hasHeaderPick(network: String?): Boolean =
                networkKey(network).let { it == "tcp" || it == "kcp" }

            /** The aliases links carry (splithttp, raw) land on the transport they mean. */
            fun networkKey(network: String?): String =
                ShardNetwork.fromString(network?.trim()?.takeIf { it.isNotEmpty() })
        }
    }

    /**
     * 3.5.45: the editor's starting state for a stored profile — every text
     * box, dropdown and switch seeded from the profile the link parsed to, so
     * a Save without touching a control keeps the stored value. The screen and
     * the round-trip test call this one function, so the test runs the same
     * seeding the editor runs (no android.* here, it is a JVM unit test).
     */
    fun editorState(draft: ShardProfile): EditorState {
        val type = draft.configType
        val isMasque = type == ShardType.MASQUE
        val texts = LinkedHashMap<String, String>()
        val picks = LinkedHashMap<String, String>()
        val switches = LinkedHashMap<String, Boolean>()
        fun seed(key: String, value: String?) { texts[key] = value.orEmpty() }
        seed("remarks", draft.remarks)
        seed("server", draft.server)
        seed("serverPort", draft.serverPort)
        seed("password", draft.password)
        seed("method", draft.method)
        seed("username", draft.username)
        seed("host", draft.host)
        seed("path", draft.path)
        seed("headers", draft.headers)
        seed("seed", draft.seed)
        seed("kcpMtu", draft.kcpMtu?.toString())
        seed("kcpTti", draft.kcpTti?.toString())
        seed("serviceName", draft.serviceName)
        seed("authority", draft.authority)
        seed("xhttpExtra", draft.xhttpExtra)
        seed("xdriveSecrets", draft.xdriveSecrets)
        seed("xdriveExtra", draft.xdriveExtra)
        seed("finalMask", draft.finalMask)
        seed("dialMode", draft.dialMode)
        seed("tcpUserTimeout", draft.tcpUserTimeout?.toString())
        seed("sni", draft.sni)
        seed("alpn", draft.alpn)
        seed("fingerPrint", draft.fingerPrint)
        seed("cipherSuites", draft.cipherSuites)
        seed("curvePreferences", draft.curvePreferences)
        seed("echConfigList", draft.echConfigList)
        seed("echOutbound", draft.echOutbound)
        seed("verifyPeerCertByName", draft.verifyPeerCertByName)
        seed("pinnedCA256", draft.pinnedCA256)
        // 3.5.58: WireGuard/MASQUE and Reality keep their public keys in separate
        // boxes (PattNG ServerUiState.kt:63-70, 386-390). A Reality key is never
        // seeded into the WireGuard/MASQUE box; a non-reality profile keeps its
        // hidden key in that box as before (3.5.45 item 2).
        val realityLeads = (if (isMasque) "tls" else draft.security.orEmpty()) == "reality"
        seed("publicKey", if (realityLeads) null else draft.publicKey)
        seed("publicKeyReality", if (realityLeads) draft.publicKey else null)
        seed("shortId", draft.shortId)
        seed("spiderX", draft.spiderX)
        seed("mldsa65Verify", draft.mldsa65Verify)
        seed("preSharedKey", draft.preSharedKey)
        seed("reserved", draft.reserved)
        seed("localAddress", draft.localAddress)
        seed("remoteDNS", draft.remoteDNS)
        seed("mtu", draft.mtu)
        seed("obfsPassword", draft.obfsPassword)
        seed("minPacketSize", draft.minPacketSize)
        seed("maxPacketSize", draft.maxPacketSize)
        seed("portHopping", draft.portHopping)
        seed("portHoppingInterval", draft.portHoppingInterval)
        seed("bandwidthDown", draft.bandwidthDown)
        seed("bandwidthUp", draft.bandwidthUp)
        // 3.5.52: mux — the reference's editor state (PattNG ServerUiState.kt:55-60):
        // the switch off unless the profile says on; the two inner counts empty
        // (the boxes show the reference's placeholder 8); reuse times empty;
        // the UDP/443 pick blank.
        seed("muxMaxInnerConns", draft.muxMaxInnerConns?.toString())
        seed("muxXudpMaxInnerConns", draft.muxXudpMaxInnerConns?.toString())
        seed("muxMaxReuseTimes", draft.muxMaxReuseTimes?.toString())
        seed("muxXudpMaxReuseTimes", draft.muxXudpMaxReuseTimes?.toString())

        picks["network"] = draft.network ?: "tcp"
        picks["method"] = draft.method.orEmpty()
        picks["flow"] = draft.flow.orEmpty()
        // 3.5.46: the obfs kind is only what the link carried. "gecko" guessed
        // from a packet size or "salamander" from a password wrote a kind the
        // draft never had on a save that touched nothing (toLink then put the
        // guessed name back into the link). No inference: blank reads as none.
        // The pick shows what the builder will build (the reference's own rule,
        // ServerHysteria2Activity.kt:69): a password with no mask named is a
        // salamander mask, so the editor says "salamander" — never "none" over a
        // profile that connects with a mask.
        picks["obfs"] = draft.obfs?.trim()?.takeIf { it.isNotEmpty() }
            ?: if (!draft.obfsPassword.isNullOrBlank()) "salamander" else "none"
        picks["security"] = if (isMasque) "tls" else draft.security.orEmpty()
        picks["alpn"] = draft.alpn.orEmpty()
        picks["fingerPrint"] = draft.fingerPrint.orEmpty()
        picks["curvePreferences"] = draft.curvePreferences.orEmpty()
        picks["headerType"] = draft.headerType.orEmpty()
        picks["mode"] = draft.mode.orEmpty()
        picks["xhttpMode"] = draft.xhttpMode.orEmpty()
        // 3.5.46: as the reference's fromProfileItem seeds it (`?: ""`); the
        // google-drive default is the reference's toProfileItem writing it for
        // an xdrive profile whose own value is blank, which fromEditor does.
        picks["xdriveService"] = draft.xdriveService.orEmpty()
        // 3.5.58 item 3: no invented value in the pick — the reference keeps its
        // state blank and only the screen shows the default (PattNG
        // ServerUiState.kt:338, 576; CoreOutboundBuilder.defaultTargetStrategy).
        // The dropdown's helper says so in words, and fromEditor drops a blank.
        picks["targetStrategy"] = draft.targetStrategy?.trim()?.takeIf { it.isNotEmpty() } ?: ""
        // 3.5.46: the reference's fromProfileItem seeds this `?: ""` and its
        // toProfileItem writes `nullIfBlank()`; the "Disable" the list offers
        // is a pick, not a value a save puts back on its own (the first-save
        // comparison in the round-trip test would see the difference).
        picks["browserDialer"] = draft.browserDialerMode.orEmpty()
        picks["muxXudpProxyUDP443"] = draft.muxXudpProxyUDP443.orEmpty()
        switches["muxEnabled"] = draft.muxEnabled == true
        switches["allowInsecure"] = draft.insecure == true
        switches["enableSessionResumption"] = draft.enableSessionResumption == true
        return EditorState(texts, picks, switches)
    }

    /** Where a tcpUserTimeout box is shown: the reference's TcpUserTimeoutRule. */
    fun tcpUserTimeoutApplies(type: ShardType, network: String?, security: String?, alpn: String?): Boolean =
        ShardTcpUserTimeout.applies(type, network, security, alpn)

    /**
     * The profile the editor's fields make, the way the reference's
     * ServerUiState.toProfileItem makes its ProfileItem: a field that has no
     * place in the chosen type is left out, a targetStrategy equal to the
     * default (AsIs) is stored as none, Hysteria2 keeps TLS when none is set,
     * and MASQUE keeps TLS with allowInsecure off and alpn h3 when blank.
     *
     * [texts] holds every text box by the profile's own field name, [picks] the
     * value of every dropdown (type-independent names: network, method, flow,
     * obfs, security, fingerPrint, alpn, curvePreferences, targetStrategy,
     * browserDialer, headerType, mode, xhttpMode, xdriveService), [switches] the
     * two switches: allowInsecure, enableSessionResumption.
     */
    fun fromEditor(
        draft: ShardProfile,
        type: ShardType,
        texts: Map<String, String>,
        picks: Map<String, String>,
        switches: Map<String, Boolean>,
        fields: NetworkFieldMemory? = null,
    ): ShardProfile {
        fun t(k: String): String = texts[k]?.trim().orEmpty()
        fun nb(k: String): String? = t(k).ifBlank { null }
        val isVmess = type == ShardType.VMESS
        val isVless = type == ShardType.VLESS
        val isSs = type == ShardType.SHADOWSOCKS
        val isSocks = type == ShardType.SOCKS
        val isWg = type == ShardType.WIREGUARD
        val isMasque = type == ShardType.MASQUE
        val isHy2 = type == ShardType.HYSTERIA2
        // Only these four carry a transport the Network dropdown picks.
        val hasNetwork = isVless || isVmess || type == ShardType.TROJAN || isSs
        val network = if (hasNetwork) {
            ShardNetwork.fromString(picks["network"] ?: draft.network ?: ShardNetwork.TCP)
        } else if (isWg) {
            // 3.5.45: WireGuard's editor has no network pick and its link carries
            // no type, so there is nothing here to write: the draft's value is
            // kept as parsed instead of inventing tcp for the save.
            draft.network
        } else {
            draft.network ?: if (isHy2) ShardNetwork.HYSTERIA else ShardNetwork.TCP
        }
        val isXdrive = hasNetwork && network == "xdrive"
        // 3.5.46: host and path belong to the network whose box shows them.
        // gRPC's box is authority/serviceName, xdrive has no host box, and
        // KCP carries its path as the seed. Those networks keep the profile's
        // host/path — a save on one network must not wipe what another
        // network's link brought (the link stores one host/path).
        val showsHost = network != ShardNetwork.GRPC && network != "xdrive"
        val showsPath = network != ShardNetwork.KCP && network != ShardNetwork.GRPC
        val security = when {
            hasNetwork -> picks["security"]?.ifBlank { null }
            isMasque -> "tls"
            // 3.5.51 item 9: WireGuard has no security choice; a reality value
            // carried by the draft does not stay on it.
            isWg -> null
            else -> draft.security
        }
        val reality = security == "reality"
        // 3.5.51 item 7: choosing none in the Hysteria2 obfs pick is the
        // explicit denial of obfuscation — no mask and no mask password.
        val obfsPick = if (isHy2) picks["obfs"]?.trim()?.takeIf { it.isNotEmpty() && !it.equals("none", true) } else null
        // 3.5.55: choosing none on a mask, or on a lone obfs-password (which the
        // picker shows as salamander), clears the mask and its password together
        // — the reference's pick does both (PattNG ServerHysteria2Activity.kt:77-78).
        // A link that already carried the explicit negation keeps it as written
        // (3.5.51): the pick is "none" there and nothing was chosen anew.
        val obfsKeptNone = isHy2 && draft.obfs.equals("none", true) && picks["obfs"]?.trim().equals("none", true)
        val obfsNonePicked = isHy2 && picks["obfs"]?.trim().equals("none", true) && !draft.obfs.equals("none", true)
        val server = t("server")
        // 3.5.45: a field this type's editor has no control for is not this
        // save's to clear. The link is the store, so every value the imported
        // link brought is carried over from the draft verbatim — the
        // reference's own rule (a hidden field keeps its value, unused). Only
        // a control that exists for the type writes its map's value; before
        // this, fields the type's editor never shows (Hysteria2's alpn, fp,
        // cs, cp, esr, vcn, host, path; a Hysteria2/SOCKS/VMess link's flow;
        // mode/xhttpMode/xdrive* outside their network; reality fields under
        // another security) were silently dropped on every save.
        val built = draft.copy(
            configType = type,
            remarks = t("remarks"),
            server = server,
            // 3.5.46: a cleared box is stored cleared. The old fallbacks
            // (remarks -> server, port -> 443, mtu -> 1420) brought a value
            // back on every save; the reference writes remarks/port verbatim
            // and mtu.toIntOrNull(). Where the reference itself forces a
            // default (xdriveService google-drive, Hysteria2 security tls,
            // MASQUE tls/h3/insecure off, WireguardFmt's mtu 1420 on parse)
            // it is kept as the reference does, below.
            serverPort = t("serverPort"),
            password = nb("password"),
            method = when {
                isVmess || isSs -> picks["method"]?.ifBlank { null }
                isVless -> nb("method")
                else -> draft.method
            },
            // 3.5.44: Trojan's flow is kept like VLESS's — it was dropped on
            // every edit/save, though the builder writes it for TROJAN too.
            flow = if (isVless || type == ShardType.TROJAN) picks["flow"]?.ifBlank { null } else draft.flow,
            username = if (isSocks) nb("username") else draft.username,
            network = network,
            // 3.5.49 item 16: only tcp and kcp have a header type box; a
            // network without one keeps the profile's own value, never the
            // pick that was left behind by the network switched away from.
            headerType = if (hasNetwork && NetworkFieldMemory.hasHeaderPick(network))
                picks["headerType"]?.ifBlank { null } else draft.headerType,
            host = if ((hasNetwork && showsHost) || isMasque) nb("host") else draft.host,
            path = if ((hasNetwork && showsPath) || isMasque) nb("path") else draft.path,
            headers = if (isMasque) nb("headers") else draft.headers,
            seed = if (hasNetwork) nb("seed") else draft.seed,
            kcpMtu = if (hasNetwork) t("kcpMtu").toIntOrNull() else draft.kcpMtu,
            kcpTti = if (hasNetwork) t("kcpTti").toIntOrNull() else draft.kcpTti,
            mode = if (hasNetwork && network == "grpc") picks["mode"]?.ifBlank { null } else draft.mode,
            serviceName = if (hasNetwork) nb("serviceName") else draft.serviceName,
            authority = if (hasNetwork) nb("authority") else draft.authority,
            xhttpMode = if (hasNetwork && network == "xhttp") picks["xhttpMode"]?.ifBlank { null } else draft.xhttpMode,
            xhttpExtra = if (hasNetwork) nb("xhttpExtra") else draft.xhttpExtra,
            xdriveService = if (isXdrive) {
                picks["xdriveService"]?.ifBlank { null } ?: draft.xdriveService?.ifBlank { null } ?: "google-drive"
            } else if (hasNetwork) draft.xdriveService else null,
            xdriveSecrets = if (isXdrive) nb("xdriveSecrets") else if (hasNetwork) draft.xdriveSecrets else null,
            xdriveExtra = if (isXdrive) nb("xdriveExtra") else if (hasNetwork) draft.xdriveExtra else null,
            finalMask = nb("finalMask"),
            dialMode = nb("dialMode"),
            tcpUserTimeout = ShardTcpUserTimeout.parse(t("tcpUserTimeout")),
            targetStrategy = picks["targetStrategy"]?.trim()
                ?.takeIf { it.isNotEmpty() && it != TARGET_STRATEGY_AS_IS },
            security = security,
            sni = if (hasNetwork || isMasque || isHy2) nb("sni") else draft.sni,
            insecure = if (hasNetwork || isMasque || isHy2) switches["allowInsecure"] ?: false else draft.insecure,
            fingerPrint = if (hasNetwork || isMasque) nb("fingerPrint") else draft.fingerPrint,
            alpn = if (hasNetwork || isMasque) nb("alpn") else draft.alpn,
            cipherSuites = if (hasNetwork || isMasque) nb("cipherSuites") else draft.cipherSuites,
            curvePreferences = if (hasNetwork || isMasque) nb("curvePreferences") else draft.curvePreferences,
            enableSessionResumption = if (hasNetwork || isMasque) switches["enableSessionResumption"] ?: false else draft.enableSessionResumption,
            echConfigList = if (hasNetwork || isMasque || isHy2) nb("echConfigList") else draft.echConfigList,
            echOutbound = if (hasNetwork || isMasque || isHy2) nb("echOutbound") else draft.echOutbound,
            verifyPeerCertByName = if (hasNetwork || isMasque) nb("verifyPeerCertByName") else draft.verifyPeerCertByName,
            pinnedCA256 = if (hasNetwork || isMasque || isHy2) nb("pinnedCA256") else draft.pinnedCA256,
            publicKey = when {
                isWg || isMasque -> nb("publicKey")
                // 3.5.58: Reality reads its own box, so the WireGuard/MASQUE box
                // never carries a Reality key into the profile (PattNG
                // ServerUiState.kt:386-390). The old single-box caller still
                // lands on the same value; any other security keeps the hidden
                // key verbatim (3.5.45 item 2, V350Item13Test:56).
                reality -> nb("publicKeyReality") ?: nb("publicKey")
                else -> draft.publicKey
            },
            shortId = if (reality) nb("shortId") else if (isWg) null else draft.shortId,
            spiderX = if (reality) nb("spiderX") else if (isWg) null else draft.spiderX,
            mldsa65Verify = if (reality) nb("mldsa65Verify") else if (isWg) null else draft.mldsa65Verify,
            preSharedKey = if (isWg) nb("preSharedKey") else draft.preSharedKey,
            // 3.5.58: a cleared reserved box stores "" (not null) so the link can
            // write reserved= empty and the reopen reads "" back instead of the
            // 0,0,0 default (PattNG FmtBase keeps an empty query value: the
            // reference's toUri writes reserved whenever it is not null).
            reserved = if (isWg) t("reserved") else draft.reserved,
            localAddress = if (isWg || isMasque) nb("localAddress") else draft.localAddress,
            remoteDNS = if (isWg || isMasque) nb("remoteDNS") else draft.remoteDNS,
            // 3.5.46: cleared stays cleared — the reference's own
            // toProfileItem stores mtu.toIntOrNull(), it does not put 1420
            // back. WireguardFmt.parse is what fills an absent mtu with 1420
            // (reference: parseInt(qp["mtu"] ?: WIREGUARD_LOCAL_MTU)).
            mtu = if (isWg) nb("mtu") else draft.mtu,
            // 3.5.55: "none" is a pick, not a mask: the field shows it after a
            // pick and the profile stores no obfs for it (the reference's pick
            // sets state.obfs = "" too, ServerHysteria2Activity.kt:77); an
            // explicit negation the link carried is kept as written.
            obfs = if (isHy2) (if (obfsKeptNone) "none" else obfsPick) else draft.obfs,
            // 3.5.55: the drop is recorded on the profile, with the password's
            // fate in words: removed beside none.
            parseNotes = notesAfterObfsPick(obfsNonePicked, !draft.obfsPassword.isNullOrBlank(), draft),
            obfsPassword = obfsPasswordAfterPick(isHy2, obfsNonePicked, draft) { nb(it) },
            minPacketSize = if (isHy2) nb("minPacketSize") else draft.minPacketSize,
            maxPacketSize = if (isHy2) nb("maxPacketSize") else draft.maxPacketSize,
            portHopping = if (isHy2) nb("portHopping") else draft.portHopping,
            portHoppingInterval = if (isHy2) nb("portHoppingInterval") else draft.portHoppingInterval,
            bandwidthDown = if (isHy2) nb("bandwidthDown") else draft.bandwidthDown,
            bandwidthUp = if (isHy2) nb("bandwidthUp") else draft.bandwidthUp,
            browserDialerMode = if (hasNetwork && (network == "ws" || network == "xhttp")) {
                picks["browserDialer"]?.ifBlank { null }
            } else draft.browserDialerMode,
            // alterId and the QUIC fields have no control on any screen: kept
            // as imported rather than cleared by every save.
            alterId = draft.alterId,
            quicSecurity = draft.quicSecurity,
            quicKey = draft.quicKey,
            packetEncoding = draft.packetEncoding,
            // 3.5.52: mux — only the VLESS and VMess editors show these controls
            // (PattNG ServerVlessActivity.kt:37, ServerVmessActivity.kt:37), so
            // only those two read them; any other type keeps what the link
            // brought, the same rule as the other hidden fields above.
            muxEnabled = if (isVless || isVmess) {
                // 3.5.52: the switch off on a profile that never carried mux must
                // not write false into the link — the imported null stays null so
                // the first save keeps the identity (V2RoundTripTest's first-save
                // rule). An explicit off on a profile that was on writes false.
                when {
                    switches["muxEnabled"] == true -> true
                    draft.muxEnabled == true -> false
                    else -> draft.muxEnabled
                }
            } else draft.muxEnabled,
            muxMaxInnerConns = if (isVless || isVmess) t("muxMaxInnerConns").toIntOrNull() else draft.muxMaxInnerConns,
            muxXudpMaxInnerConns = if (isVless || isVmess) t("muxXudpMaxInnerConns").toIntOrNull() else draft.muxXudpMaxInnerConns,
            muxXudpProxyUDP443 = if (isVless || isVmess) picks["muxXudpProxyUDP443"]?.ifBlank { null } else draft.muxXudpProxyUDP443,
            muxMaxReuseTimes = if (isVless || isVmess) t("muxMaxReuseTimes").toIntOrNull() else draft.muxMaxReuseTimes,
            muxXudpMaxReuseTimes = if (isVless || isVmess) t("muxXudpMaxReuseTimes").toIntOrNull() else draft.muxXudpMaxReuseTimes,
            // 3.5.56: a size box whose text is not a number is recorded by name
            // instead of being emptied in silence by toIntOrNull(); inputProblem
            // then refuses the save with that name.
            badSizes = editorBadSizes(type, hasNetwork, texts),
        )
        // Hysteria2 keeps TLS (the reference's validateProtocolConfig sets it);
        // MASQUE is TLS with allowInsecure off and alpn h3 unless h2/h3 is set.
        // 3.5.58 item 5: every forced overwrite this save makes is named, and the
        // memory of the other networks rides in the link (item 1).
        val forced = ArrayList<String>()
        if (isHy2 && built.security.isNullOrBlank())
            forced += "hysteria2: security forced to tls (the profile carried none)"
        if (isMasque) {
            if (!draft.security.isNullOrBlank() && draft.security != "tls")
                forced += "masque: security=${draft.security} forced to tls"
            if (draft.insecure == true)
                forced += "masque: insecure=1 forced off (MASQUE runs over TLS)"
            if (draft.alpn?.trim().orEmpty().isEmpty())
                forced += "masque: alpn forced to h3 (TLS with no alpn named)"
        }
        val memo = if (fields != null) fields.memo(network) else draft.netMemo
        fun withForced(n: ShardProfile): ShardProfile =
            if (forced.isEmpty()) n
            else n.copy(parseNotes = listOfNotNull(n.parseNotes, forced.joinToString("\n")).joinToString("\n"))
        return when {
            isHy2 && built.security.isNullOrBlank() ->
                withForced(built).copy(security = "tls", netMemo = memo)
            isMasque -> withForced(built).copy(
                security = "tls",
                insecure = false,
                alpn = built.alpn?.trim()?.takeIf { it.isNotEmpty() } ?: "h3",
                netMemo = memo,
            )
            else -> withForced(built).copy(netMemo = memo)
        }
    }

    /**
     * 3.5.56: the size boxes whose text is not a whole number. The editor reads
     * them with toIntOrNull(), which would empty the box without a word; the
     * fact is recorded here so inputProblem refuses the save by name.
     */
    private fun editorBadSizes(type: ShardType, hasNetwork: Boolean, texts: Map<String, String>): List<String> {
        val out = ArrayList<String>()
        fun check(key: String, label: String, shown: Boolean) {
            if (!shown) return
            val v = texts[key]?.trim().orEmpty()
            if (v.isNotEmpty() && v.toIntOrNull() == null) out += "$label=$v"
        }
        check("kcpMtu", "mtu", hasNetwork)
        check("kcpTti", "tti", hasNetwork)
        check("tcpUserTimeout", "tut", true)
        check("minPacketSize", "minPacketSize", type == ShardType.HYSTERIA2)
        check("maxPacketSize", "maxPacketSize", type == ShardType.HYSTERIA2)
        val mux = type == ShardType.VLESS || type == ShardType.VMESS
        check("muxMaxInnerConns", "muxMaxInnerConns", mux)
        check("muxXudpMaxInnerConns", "muxXudpMaxInnerConns", mux)
        check("muxMaxReuseTimes", "muxMaxReuseTimes", mux)
        check("muxXudpMaxReuseTimes", "muxXudpMaxReuseTimes", mux)
        return out
    }


}
