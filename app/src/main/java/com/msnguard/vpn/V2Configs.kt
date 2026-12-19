package com.msnguard.vpn

import android.content.Context
import com.msnguard.vpn.shard.ShardNetwork
import com.msnguard.vpn.shard.ShardOutboundBuilder
import com.msnguard.vpn.shard.ShardProfile
import com.msnguard.vpn.shard.ShardType
import com.msnguard.vpn.shard.ShardUtils
import com.msnguard.vpn.shard.SocksFmt
import com.msnguard.vpn.shard.Hysteria2Fmt
import com.msnguard.vpn.shard.ShadowsocksFmt
import com.msnguard.vpn.shard.TrojanFmt
import com.msnguard.vpn.shard.VlessFmt
import com.msnguard.vpn.shard.VmessFmt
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
    )

    // ---- which link is which ----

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

    /** Parses one link with the reference's own parser for its scheme. */
    fun parseLine(line: String): ShardProfile? {
        val trimmed = line.trim()
        val type = schemeOf(trimmed) ?: return null
        return try {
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
        p.alterId?.toString().orEmpty(),
    ).joinToString("|")

    fun keyOfLink(link: String): String? = parseLine(link)?.let(::key)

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
        val linkLines = lines.filter { it.contains("://") }
        if (linkLines.isEmpty()) return ImportResult(false, 0, 0, 0)

        val existing = all(context).mapNotNull { keyOfLink(it.link) }.toMutableSet()
        val saved = all(context).toMutableList()
        var added = 0
        var duplicates = 0
        var failed = 0
        for (line in linkLines) {
            val profile = parseLine(line) ?: run { failed++; null }
            if (profile == null) continue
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
        return ImportResult(true, added, duplicates, failed)
    }

    private fun schemeLines(text: String): List<String> =
        text.lines().map { it.trim() }.filter { it.contains("://") }

    /** True when any line of [text] is a link one of the parsers owns. */
    fun looksLikeLink(text: String): Boolean = schemeLines(text).any { schemeOf(it) != null }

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
    fun networks(): List<String> = listOf(
        ShardNetwork.TCP, ShardNetwork.WS, ShardNetwork.HTTP_UPGRADE, ShardNetwork.XHTTP,
        ShardNetwork.GRPC, ShardNetwork.KCP, ShardNetwork.HYSTERIA,
    )

    /** The network a profile carries, or TCP when it carries none. */
    fun maxNetworkOf(network: String?): String {
        val n = network?.lowercase()?.ifBlank { ShardNetwork.TCP } ?: ShardNetwork.TCP
        return if (networks().contains(n)) n else ShardNetwork.TCP
    }

    /**
     * The dialModes the reference offers in its dropdown, verbatim: the same
     * four values, in the same order, written the way the core reads them.
     */
    fun dialModes(): List<String> = listOf(
        "oob.0", "oob.0,0", "ttl.10", "Decoy222.auto.chatgpt.com",
    )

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
        val label = ShardUtils.encodeURIComponent(p.remarks.ifBlank { p.server.orEmpty() })
        val hostPort = (if ((p.server ?: "").contains(":")) "[" + p.server + "]" else p.server.orEmpty()) + ":" + (p.serverPort ?: "")
        if (p.configType == ShardType.VMESS) return vmessJson(p)
        val scheme = when (p.configType) {
            ShardType.VLESS -> "vless"
            ShardType.TROJAN -> "trojan"
            ShardType.SHADOWSOCKS -> "ss"
            ShardType.SOCKS -> "socks"
            ShardType.HYSTERIA2 -> "hysteria2"
            ShardType.WIREGUARD -> "wireguard"
            ShardType.MASQUE -> "masque"
            else -> "vless"
        }
        val user = when (p.configType) {
            ShardType.SHADOWSOCKS -> ShardUtils.encode(SHADOWSOCKS_SEP(p))
            else -> ShardUtils.encodeURIComponent(p.password.orEmpty())
        }
        val q = ArrayList<String>()
        fun add(k: String, v: String?) {
            if (!v.isNullOrBlank()) q += k + "=" + ShardUtils.encodeURIComponent(v)
        }
        if (p.configType == ShardType.VLESS) add("encryption", p.method?.ifBlank { "none" } ?: "none")
        add("type", p.network?.ifBlank { ShardNetwork.TCP })
        add("headerType", p.headerType)
        add("host", p.host)
        add("path", p.path)
        add("seed", p.seed)
        add("mtu", p.kcpMtu?.toString())
        add("tti", p.kcpTti?.toString())
        add("mode", p.xhttpMode ?: p.mode)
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
        add("pcs", p.pinnedCA256)
        add("pbk", p.publicKey)
        add("sid", p.shortId)
        add("spx", p.spiderX)
        add("pqv", p.mldsa65Verify)
        add("flow", p.flow)
        add("obfs", p.obfs)
        add("obfs-password", p.obfsPassword)
        add("minPacketSize", p.minPacketSize)
        add("maxPacketSize", p.maxPacketSize)
        add("mport", p.portHopping)
        add("hop-interval", p.portHoppingInterval)
        add("up", p.bandwidthUp)
        add("down", p.bandwidthDown)
        p.tcpUserTimeout?.let { add("tut", it.toString()) }
        add("targetStrategy", p.targetStrategy)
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
        val j = JSONObject().apply {
            put("v", "2")
            put("ps", p.remarks)
            put("add", p.server.orEmpty())
            put("port", p.serverPort.orEmpty())
            put("id", p.password.orEmpty())
            put("aid", (p.alterId ?: 0).toString())
            put("scy", p.method?.ifBlank { "auto" } ?: "auto")
            put("net", p.network.orEmpty().ifBlank { "tcp" })
            put("type", p.headerType.orEmpty())
            put("host", p.host.orEmpty())
            put("path", p.path.orEmpty())
            put("tls", p.security.orEmpty())
            put("sni", p.sni.orEmpty())
            put("alpn", p.alpn.orEmpty())
            put("fp", p.fingerPrint.orEmpty())
            put("cs", p.cipherSuites.orEmpty())
            put("cp", p.curvePreferences.orEmpty())
            if (p.enableSessionResumption == true) put("esr", "1")
            if (p.insecure == true) put("insecure", "1")
            put("vcn", p.verifyPeerCertByName.orEmpty())
            put("pcs", p.pinnedCA256.orEmpty())
            put("dialMode", p.dialMode.orEmpty())
            p.tcpUserTimeout?.let { put("tut", it.toString()) }
        }
        return "vmess://" + ShardUtils.encode(j.toString())
    }
}
