package com.msnguard.vpn

/** Clipboard routing only: no storage, settings writes or connection side effects. */
object DnsClipboardImport {
    sealed interface Target {
        data object Dns : Target
        /** A text carrying an aether:// link: [link] is the cut link, [text] the
         *  whole text it came from — the reader parses [text], so text that
         *  followed the link still reaches the user as its own note (3.5.53). */
        data class Settings(val link: String, val text: String = link) : Target
        /** A text carrying at least one V2Ray-family link (vless:// trojan:// ss://
         *  socks:// hysteria2:// vmess:// wireguard:// masque://); [text] is the
         *  whole clipboard text, so a subscription body imports in one go. */
        data class V2(val text: String) : Target
        data object Unrecognized : Target
    }

    fun detect(text: String): Target = detectAll(text).firstOrNull() ?: Target.Unrecognized

    /**
     * 3.5.49 item 29: every family a text carries, each for its own destination —
     * a mixed clipboard no longer leaves the other families behind in silence.
     * A DNS payload still comes first, so [detect] keeps its old answer.
     */
    fun detectAll(text: String): List<Target> {
        val out = ArrayList<Target>()
        if (SlipNetCrypto.isBundle(text) || MasterDnsConfigs.extractShareLinks(text).isNotEmpty()) out.add(Target.Dns)
        // 3.5.51 item 3: every aether:// link on the line comes out.
        // 3.5.54: each link once, in order, with only its own following text, so
        // its card reports the text after that link, not the first link's.
        for (found in AetherLink.linksWithTextIn(text)) out.add(Target.Settings(found.link, found.text))
        // 3.5.51 item 3: a base64 subscription body on the clipboard is decoded
        // here so it reaches the V2 import instead of "not recognised".
        val v2Text = if (V2Configs.looksLikeLink(text)) text else {
            val decoded = try {
                com.msnguard.vpn.shard.ShardUtils.decode(text.trim())
            } catch (_: Exception) {
                ""
            }
            if (decoded.isNotEmpty() && V2Configs.looksLikeLink(decoded)) decoded else null
        }
        if (v2Text != null) out.add(Target.V2(v2Text))
        return out
    }

    /**
     * 3.5.51 piece-two item 3: every scheme this clipboard path reads, taken
     * from the parsers' own lists so the "not recognised" message can never
     * drift from what is actually read.
     */
    fun allSchemes(): List<String> =
        (MasterDnsConfigs.clipboardSchemes() + V2Configs.recognisedSchemes() + AetherLink.SCHEME)
            .distinctBy { it.lowercase() }

    fun allSchemesText(): String = allSchemes().joinToString(", ")
}
