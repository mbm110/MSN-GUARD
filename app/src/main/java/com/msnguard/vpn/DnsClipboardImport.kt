package com.msnguard.vpn

/** Clipboard routing only: no storage, settings writes or connection side effects. */
object DnsClipboardImport {
    sealed interface Target {
        data object Dns : Target
        data class Settings(val link: String) : Target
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
        AetherLink.linkIn(text)?.let { out.add(Target.Settings(it)) }
        if (V2Configs.looksLikeLink(text)) out.add(Target.V2(text))
        return out
    }
}
