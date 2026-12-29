package com.msnguard.vpn.proton

import org.json.JSONArray
import org.json.JSONObject

/** WireGuard peer endpoint plus the local-agent TLS name for one catalogue node. */
data class ProtonResolvedEndpoint(val host: String, val port: Int, val tlsName: String)

/**
 * Pure endpoint resolution for one physical catalogue entry. No socket, no DNS.
 *
 * IPv4 source: EntryPerProtocol.WireGuardUDP.IPv4 when that protocol object exists,
 * otherwise the physical EntryIP. A malformed explicit WireGuardUDP entry never
 * falls back to EntryIP. The address must be a canonical public IPv4 literal; a
 * domain is never resolved for WireGuard.
 *
 * Port: the first of the node's own Ports list when present and not null, else
 * the first default WireGuard UDP port. No rotation.
 *
 * TLS name: the physical Domain only. It is never used as the WireGuard host.
 *
 * Unusable entries fail with the same reason the selection path reports when a
 * node yields nothing (no_free_wireguard_nodes). Malformed default ports fail
 * with invalid_client_configuration.
 */
object ProtonEndpoint {
    const val MAX_PORTS = 32

    fun resolve(physical: JSONObject, clientConfig: JSONObject): ProtonResolvedEndpoint {
        val defaults = defaultPorts(clientConfig)
        val protocols = physical.opt("EntryPerProtocol")
        var entry: JSONObject? = null
        if (protocols != null && protocols != JSONObject.NULL) {
            if (protocols !is JSONObject) throw unusable()
            if (protocols.has("WireGuardUDP")) {
                entry = protocols.optJSONObject("WireGuardUDP") ?: throw unusable()
            }
        }
        val addressText = if (entry != null) entry.opt("IPv4") as? String else physical.opt("EntryIP") as? String
        val host = addressText?.let { ProtonDirectory.parseIpv4(it) } ?: throw unusable()
        if (!ProtonDirectory.isPublic(host)) throw unusable()
        val ports: List<Int> = when (val raw = entry?.opt("Ports")) {
            null, JSONObject.NULL -> defaults
            is JSONArray -> readPorts(raw) ?: throw unusable()
            else -> throw unusable()
        }
        val port = ports.first()
        val domain = physical.opt("Domain") as? String ?: throw unusable()
        if (!validDomain(domain)) throw unusable()
        return ProtonResolvedEndpoint(host = host, port = port, tlsName = domain)
    }

    /** The client-config WireGuard UDP defaults: 1..32 entries, each 1..65535. */
    fun defaultPorts(clientConfig: JSONObject): List<Int> {
        val raw = clientConfig.optJSONObject("DefaultPorts")
            ?.optJSONObject("WireGuard")
            ?.optJSONArray("UDP")
            ?: throw ProtonFailure("invalid_client_configuration")
        return readPorts(raw) ?: throw ProtonFailure("invalid_client_configuration")
    }

    private fun readPorts(raw: JSONArray): List<Int>? {
        if (raw.length() !in 1..MAX_PORTS) return null
        val out = ArrayList<Int>(raw.length())
        for (index in 0 until raw.length()) {
            out.add(portOf(raw.opt(index)) ?: return null)
        }
        return out
    }

    private fun portOf(value: Any?): Int? {
        val port = when (value) {
            is Int -> value
            is Long -> if (value in 0..65535) value.toInt() else return null
            else -> return null
        }
        return if (port in 1..65535) port else null
    }

    private fun validDomain(domain: String): Boolean {
        if (domain.isEmpty() || domain.length > 253 || !domain.all { it.code in 0x21..0x7e }) return false
        val labels = domain.split(".")
        if (labels.size < 2) return false
        return labels.all { label ->
            label.isNotEmpty() && label.length <= 63 && !label.startsWith("-") && !label.endsWith("-") &&
                label.all { (it in 'a'..'z') || (it in 'A'..'Z') || (it in '0'..'9') || it == '-' }
        }
    }

    private fun unusable(): ProtonFailure = ProtonFailure("no_free_wireguard_nodes")
}
