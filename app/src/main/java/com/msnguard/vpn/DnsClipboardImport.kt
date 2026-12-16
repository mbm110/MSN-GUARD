package com.msnguard.vpn

/** Clipboard routing only: no storage, settings writes or connection side effects. */
object DnsClipboardImport {
    sealed interface Target {
        data object Dns : Target
        data class Settings(val link: String) : Target
        data object Unrecognized : Target
    }

    fun detect(text: String): Target = when {
        SlipNetCrypto.isBundle(text) || MasterDnsConfigs.extractShareLinks(text).isNotEmpty() -> Target.Dns
        else -> AetherLink.linkIn(text)?.let { Target.Settings(it) } ?: Target.Unrecognized
    }
}
