package com.msnguard.vpn.proton

import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

data class ProtonNodeMeta(
    val id: String,
    val name: String,
    val country: String,
    val city: String,
    val load: Int,
) {
    fun validate() {
        if (id.isEmpty() || id.length > 256 || id.any { it.code !in 0..126 || it.isISOControl() }) {
            throw ProtonFailure("invalid_node")
        }
        if (name.isEmpty() || name.length > 64 || name.any { it.isISOControl() }) throw ProtonFailure("invalid_node")
        if (city.length > 128 || city.any { it.isISOControl() }) throw ProtonFailure("invalid_node")
        if (country.length != 2 || !country.all { it in 'A'..'Z' }) throw ProtonFailure("invalid_node")
        if (load !in 0..100) throw ProtonFailure("invalid_node")
    }

    fun toJson(): JSONObject = JSONObject()
        .put("id", id)
        .put("name", name)
        .put("country", country)
        .put("city", city)
        .put("load", load)
}

/** One eligible logical server resolved to a WireGuard peer. */
data class ProtonNode(
    val meta: ProtonNodeMeta,
    val state: String,
    val domain: String,
    val host: String,
    val port: Int,
    val publicKey: String,
    val label: String?,
    /// False for an older cache snapshot saved without a state classification.
    val stateKnown: Boolean = true,
) {
    fun validate() {
        meta.validate()
        if (state.length > 128 || state.any { it.isISOControl() }) throw ProtonFailure("invalid_node")
        if (label != null && !ProtonDirectory.validLabel(label)) throw ProtonFailure("invalid_node")
        if (domain.isEmpty() || domain.length > 253 || domain.any { it.code > 126 }) throw ProtonFailure("invalid_node")
        val parts = domain.split(".")
        if (parts.size < 2) throw ProtonFailure("invalid_node")
        for (part in parts) {
            if (part.isEmpty() || part.length > 63 || part.startsWith("-") || part.endsWith("-") ||
                part.any { !((it in 'a'..'z') || (it in 'A'..'Z') || (it in '0'..'9') || it == '-') }
            ) {
                throw ProtonFailure("invalid_node")
            }
        }
        if (ProtonDirectory.parseIpv4(host) == null || port !in 1..65535 || publicKey.length != 44) {
            throw ProtonFailure("invalid_node")
        }
        // Peer key must be base64 of 32 bytes and not all-zero (reference wireguard.rs:82-97).
        val peer = try {
            Base64.getDecoder().decode(publicKey)
        } catch (_: IllegalArgumentException) {
            throw ProtonFailure("invalid_node")
        }
        if (peer.size != 32 || peer.all { it.toInt() == 0 }) throw ProtonFailure("invalid_node")
    }

    fun toJson(): JSONObject {
        val value = JSONObject()
            .put("id", meta.id)
            .put("name", meta.name)
            .put("country", meta.country)
            .put("city", meta.city)
            .put("load", meta.load)
            .put("domain", domain)
            .put("host", host)
            .put("port", port)
            .put("publicKey", publicKey)
            .put("label", label ?: JSONObject.NULL)
        if (stateKnown) value.put("state", state)
        return value
    }

    companion object {
        fun fromJson(value: JSONObject): ProtonNode? {
            val meta = ProtonNodeMeta(
                id = value.optString("id"),
                name = value.optString("name"),
                country = value.optString("country"),
                city = value.optString("city"),
                load = value.intField("load") ?: return null,
            )
            val stateKnown = value.has("state") && !value.isNull("state")
            val state = if (stateKnown) value.optString("state") else ""
            val label = if (value.has("label") && !value.isNull("label")) value.optString("label") else null
            val node = ProtonNode(
                meta = meta,
                state = state,
                domain = value.optString("domain"),
                host = value.optString("host"),
                port = value.intField("port") ?: return null,
                publicKey = value.optString("publicKey"),
                label = label,
                stateKnown = stateKnown,
            )
            return try {
                node.validate(); node
            } catch (_: ProtonFailure) {
                null
            }
        }
    }
}

/** The eligible-server rules the reference applies to the v2 directory. */
object ProtonDirectory {

    fun validLabel(label: String): Boolean {
        if (label.isEmpty() || label.length > 64) return false
        return label.all {
            (it in 'a'..'z') || (it in 'A'..'Z') || (it in '0'..'9') || it == '-' || it == '_' || it == '.'
        }
    }

    /** Strict dotted-quad, no leading zeros; the canonical text or null. */
    fun parseIpv4(text: String): String? {
        val parts = text.split('.')
        if (parts.size != 4) return null
        val numbers = IntArray(4)
        for (index in 0 until 4) {
            val part = parts[index]
            if (part.isEmpty() || part.length > 3) return null
            if (part.length > 1 && part[0] == '0') return null
            var value = 0
            for (c in part) {
                if (c !in '0'..'9') return null
                value = value * 10 + (c - '0')
            }
            if (value > 255) return null
            numbers[index] = value
        }
        return numbers.joinToString(".")
    }

    fun isPublic(ip: String): Boolean {
        val parts = ip.split('.').map { it.toInt() }
        val (a, b, c) = parts
        return !(
            a == 0 || a == 10 || a == 127 || a >= 224 ||
                (a == 100 && b in 64..127) ||
                (a == 169 && b == 254) ||
                (a == 172 && b in 16..31) ||
                (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)))) ||
                (a == 192 && b == 88 && c == 99) ||
                (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) ||
                (a == 203 && b == 0 && c == 113)
        )
    }

    private fun portOf(value: Any?): Int? {
        val port = when (value) {
            is Int -> value
            is Long -> if (value in 0..65535) value.toInt() else return null
            else -> return null
        }
        return if (port in 1..65535) port else null
    }

    /**
     * All logical servers the tier can use, sorted by load then name then id.
     * Each logical yields at most one peer; malformed entries are skipped, a
     * malformed client configuration or directory fails the whole task.
     */
    fun collectForTier(directory: JSONObject, config: JSONObject, maxTier: Int): List<ProtonNode> {
        val fallback = config.optJSONObject("DefaultPorts")
            ?.optJSONObject("WireGuard")
            ?.optJSONArray("UDP")
            ?: throw ProtonFailure("invalid_client_configuration")
        if (fallback.length() == 0 || fallback.length() > 32) throw ProtonFailure("invalid_client_configuration")
        for (index in 0 until fallback.length()) {
            if (portOf(fallback.opt(index)) == null) throw ProtonFailure("invalid_client_configuration")
        }
        val logicals = directory.optJSONArray("LogicalServers") ?: throw ProtonFailure("invalid_server_directory")
        if (logicals.length() > 20000) throw ProtonFailure("invalid_server_directory")
        val output = ArrayList<ProtonNode>()
        val seen = HashSet<String>()
        for (index in 0 until logicals.length()) {
            val logical = logicals.optJSONObject(index) ?: continue
            val tier = logical.longField("Tier") ?: continue
            if (tier > maxTier) continue
            if ((logical.longField("Status") ?: 1L) != 1L) continue
            val features = logical.longField("Features") ?: continue
            if (features and 33L != 0L) continue
            val logicalId = jsonText(logical.opt("ID"), 100) ?: continue
            if (seen.contains(logicalId)) continue
            val name = jsonText(logical.opt("Name"), 64) ?: continue
            val exit = logical.opt("ExitCountry") as? String ?: continue
            if (exit.length != 2 || !exit.all { it in 'A'..'Z' }) continue
            val physicals = logical.optJSONArray("Servers") ?: continue
            for (position in 0 until physicals.length()) {
                val physical = physicals.optJSONObject(position) ?: continue
                if (physical.longField("Status") != 1L) continue
                val protocols = physical.opt("EntryPerProtocol")
                var entry: JSONObject? = null
                if (protocols != null && protocols != JSONObject.NULL) {
                    if (protocols !is JSONObject) continue
                    if (protocols.has("WireGuardUDP")) {
                        entry = protocols.optJSONObject("WireGuardUDP") ?: continue
                    }
                }
                val addressText = if (entry != null) entry.opt("IPv4") as? String else physical.opt("EntryIP") as? String
                val address = addressText?.let { parseIpv4(it) } ?: continue
                if (!isPublic(address)) continue
                val ports: JSONArray
                if (entry != null) {
                    val rawPorts = entry.opt("Ports")
                    if (rawPorts == null || rawPorts == JSONObject.NULL) {
                        ports = fallback
                    } else if (rawPorts is JSONArray) {
                        ports = rawPorts
                    } else {
                        continue
                    }
                } else {
                    ports = fallback
                }
                if (ports.length() == 0 || ports.length() > 32) continue
                var portsOk = true
                for (portIndex in 0 until ports.length()) {
                    if (portOf(ports.opt(portIndex)) == null) portsOk = false
                }
                if (!portsOk) continue
                val port = portOf(ports.opt(0)) ?: continue
                val publicKey = physical.opt("X25519PublicKey") as? String ?: continue
                if (publicKey.length != 44) continue
                val raw = try {
                    Base64.getDecoder().decode(publicKey)
                } catch (_: Exception) {
                    continue
                }
                if (raw.size != 32 || raw.all { it.toInt() == 0 } ||
                    Base64.getEncoder().encodeToString(raw) != publicKey
                ) {
                    continue
                }
                val domain = jsonText(physical.opt("Domain"), 253) ?: continue
                val rawLabel = physical.opt("Label")
                val label: String?
                if (rawLabel == null || rawLabel == JSONObject.NULL) {
                    label = null
                } else if (rawLabel is String) {
                    if (rawLabel.trim().isEmpty()) {
                        label = null
                    } else if (validLabel(rawLabel)) {
                        label = rawLabel
                    } else {
                        continue
                    }
                } else {
                    continue
                }
                val node = ProtonNode(
                    meta = ProtonNodeMeta(
                        id = logicalId,
                        name = name,
                        country = exit,
                        city = jsonText(logical.opt("City"), 128) ?: "",
                        load = (logical.longField("Load") ?: 100L).coerceAtMost(100L).toInt(),
                    ),
                    state = jsonText(logical.opt("State"), 128) ?: "",
                    domain = domain,
                    host = address,
                    port = port,
                    publicKey = publicKey,
                    label = label,
                )
                val valid = try {
                    node.validate(); true
                } catch (_: ProtonFailure) {
                    false
                }
                if (valid) {
                    output.add(node)
                    seen.add(logicalId)
                    break
                }
            }
        }
        output.sortWith(compareBy<ProtonNode> { it.meta.load }.thenBy { it.meta.name }.thenBy { it.meta.id })
        val deduped = LinkedHashMap<String, ProtonNode>()
        for (node in output) if (!deduped.containsKey(node.meta.id)) deduped[node.meta.id] = node
        if (deduped.isEmpty()) throw ProtonFailure("no_free_wireguard_nodes")
        return deduped.values.toList()
    }
}
