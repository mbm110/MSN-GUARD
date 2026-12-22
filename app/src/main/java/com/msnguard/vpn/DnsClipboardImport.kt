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

    fun detect(text: String): Target = when {
        SlipNetCrypto.isBundle(text) || MasterDnsConfigs.extractShareLinks(text).isNotEmpty() -> Target.Dns
        else -> AetherLink.linkIn(text)?.let { Target.Settings(it) }
            ?: if (V2Configs.looksLikeLink(text)) Target.V2(text) else Target.Unrecognized
    }
}
