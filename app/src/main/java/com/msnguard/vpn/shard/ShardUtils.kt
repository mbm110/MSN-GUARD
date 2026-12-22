package com.msnguard.vpn.shard

import java.net.IDN
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.util.Locale
import java.util.UUID

internal object ShardUtils {
    /** 3.5.49 item 21: the spellings a link uses for a boolean flag. */
    fun boolOf(value: String?): Boolean? = when (value?.trim()?.lowercase()) {
        "1", "true", "yes", "on" -> true
        "0", "false", "no", "off" -> false
        else -> null
    }

    fun decode(text: String?): String = tryDecodeBase64(text) ?: text?.trimEnd('=')?.let { tryDecodeBase64(it) }.orEmpty()

    private fun tryDecodeBase64(text: String?): String? {
        if (text.isNullOrEmpty()) return null
        val compact = text.filterNot { it == '\n' || it == '\r' || it == ' ' || it == '\t' }
        if (compact.isEmpty()) return null
        val rem = compact.length % 4
        if (rem == 1) return null
        val padded = if (rem == 0) compact else compact + "=".repeat(4 - rem)
        try { return java.util.Base64.getDecoder().decode(padded).toString(Charsets.UTF_8) } catch (_: Exception) {}
        try { return java.util.Base64.getUrlDecoder().decode(padded).toString(Charsets.UTF_8) } catch (_: Exception) {}
        return null
    }

    fun encode(text: String, removePadding: Boolean = false): String = try {
        val e = java.util.Base64.getEncoder().encodeToString(text.toByteArray(Charsets.UTF_8))
        if (removePadding) e.trimEnd('=') else e
    } catch (_: Exception) { "" }

    fun decodeURIComponent(url: String): String = try {
        URLDecoder.decode(url.replace("+", "%2B"), Charsets.UTF_8.toString())
    } catch (_: Exception) { url }

    fun encodeURIComponent(url: String): String = try {
        URLEncoder.encode(url, Charsets.UTF_8.toString()).replace("+", "%20")
    } catch (_: Exception) { url }

    fun fixIllegalUrl(str: String): String = str.replace(" ", "%20").replace("|", "%7C")

    fun getIpv6Address(address: String?): String {
        if (address.isNullOrEmpty()) return ""
        return if (address.contains(":") && !address.contains("[") && !address.contains("]")) "[$address]" else address
    }

    fun isPureIpAddress(value: String): Boolean {
        if (value.isEmpty()) return false
        val v = value.removeSurrounding("[", "]")
        if (v.matches(Regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}$"))) return true
        if (!v.contains(":")) return false
        // URI validates the literal without DNS. A hex-only check misses valid
        // IPv4-embedded forms (::ffff:192.0.2.1) and treats them as TLS names.
        return try { URI("http://[$v]").host != null } catch (_: Exception) { false }
    }

    fun isDomainName(input: String?): Boolean {
        if (input.isNullOrEmpty()) return false
        if (isPureIpAddress(input)) return false
        return input.contains(".") && !input.contains(" ") && !input.contains("/")
    }

    fun isValidUrl(url: String?): Boolean {
        if (url.isNullOrEmpty()) return false
        return try { URI(url); true } catch (_: Exception) { false }
    }

    fun toIdnDomain(domain: String): String = try { IDN.toASCII(domain) } catch (_: Exception) { domain }

    fun idnHost(uri: URI): String = uri.host?.removeSurrounding("[", "]").orEmpty()

    fun getUuid(): String = try { UUID.randomUUID().toString().replace("-", "") } catch (_: Exception) { "" }
}

internal fun String?.nullIfBlank(): String? = if (this.isNullOrBlank()) null else this
internal fun String?.isNotNullEmpty(): Boolean = !this.isNullOrEmpty()
