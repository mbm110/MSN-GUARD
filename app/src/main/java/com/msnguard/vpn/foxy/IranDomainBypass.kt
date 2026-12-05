package com.msnguard.vpn.foxy

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.IDN
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

private const val TAG = "IranDomainBypass"

/** Shortest entry worth keeping: enough labels to name a real service. */
private const val MIN_ENTRY_LENGTH = 6
private const val MAX_ENTRY_LENGTH = 253
private const val MAX_RESOLVED_ADDRESSES = 4
private const val DIRECT_CONNECT_TIMEOUT_MS = 4_000

/** A stalled resolver must never hold a client connection open. */
private const val RESOLVE_TIMEOUT_MS = 2_500L

/**
 * Iranian hostname list used to bypass the Foxy relay for domestic services.
 *
 * Foxy answers DNS through its own mapdns range (100.64.0.0/10), so the kernel
 * never sees an Iranian IP; the only place a name is still visible is the SOCKS
 * CONNECT request. That makes this a Foxy-only bypass — the TUN transports
 * (MASQUE/WireGuard/WoW/Psiphon/Tor/SHARD) hand the kernel bare IPs.
 *
 * Fail-safe contract: a missing, unreadable or half-broken asset disables the
 * feature silently (the tunnel keeps running exactly as before). Loading happens
 * once at connect time; matching is a handful of hash lookups on the connect
 * path, never per packet.
 */
internal object IranDomainBypass {
    const val ASSET = "iran-domains.txt"

    private val domains = HashSet<String>(256)

    @Volatile private var loadAttempted = false

    @Volatile private var enabled = false

    fun ensureLoaded(context: Context): Boolean {
        if (loadAttempted) return enabled
        synchronized(this) {
            if (loadAttempted) return enabled
            loadAttempted = true
            var read = 0
            var skipped = 0
            try {
                context.applicationContext.assets.open(ASSET).bufferedReader().useLines { lines ->
                    lines.forEach { raw ->
                        val line = raw.substringBefore('#').trim()
                        if (line.isEmpty()) return@forEach
                        val normalized = normalizeDomain(line)
                        if (normalized == null) {
                            skipped++
                            return@forEach
                        }
                        domains.add(normalized)
                        read++
                    }
                }
            } catch (e: Exception) {
                domains.clear()
                enabled = false
                FoxyLog.w(TAG, "hostname bypass off: $ASSET unavailable (${e.message})")
                return false
            }
            enabled = domains.isNotEmpty()
            if (enabled) {
                FoxyLog.i(TAG, "hostname bypass ready: $read Iranian domains ($skipped skipped)")
            } else {
                FoxyLog.w(TAG, "hostname bypass off: $ASSET carried no usable entry")
            }
            return enabled
        }
    }

    /** Test/teardown hook: forget what was loaded so a new asset state is read. */
    fun reset() {
        synchronized(this) {
            domains.clear()
            loadAttempted = false
            enabled = false
        }
    }

    fun isEnabled(): Boolean = enabled

    fun size(): Int = domains.size

    /**
     * True when [host] is a listed domain or a subdomain of one. The match stops
     * at a dot, so `notbankmellat.ir` never matches `bankmellat.ir`.
     */
    fun matches(host: String): Boolean {
        if (!enabled || domains.isEmpty()) return false
        return matchesListedHost(host, domains)
    }

    private fun normalizeDomain(entry: String): String? {
        var value = entry.trim()
        if (value.startsWith("*.")) value = value.substring(2)
        if (value.startsWith(".")) value = value.substring(1)
        val normalized = normalizeHostname(value) ?: return null
        if (normalized.length < MIN_ENTRY_LENGTH) return null
        val labels = normalized.split('.')
        // A bare TLD ("ir") would send every domain of that suffix direct.
        if (labels.size < 2) return null
        if (labels.any { it.isEmpty() || it.length > 63 }) return null
        if (labels.any { label -> label.any { c -> !(c.isLetterOrDigit() || c == '-') } }) return null
        if (labels.any { it.startsWith('-') || it.endsWith('-') }) return null
        return normalized
    }
}

/** Normalises a hostname for list matching; null when it is not a plain name. */
internal fun normalizeHostname(host: String): String? {
    var value = host.trim().trimEnd('.').lowercase()
    if (value.isEmpty() || value.length > MAX_ENTRY_LENGTH) return null
    // IPv4 and IPv6 literals are never hostnames; the IP path owns them.
    if (value.contains(':')) return null
    if (value.all { it.isDigit() || it == '.' }) return null
    if (value.any { it.isWhitespace() || it == '/' || it == '\\' || it == '@' }) return null
    value = runCatching { IDN.toASCII(value, IDN.ALLOW_UNASSIGNED) }.getOrNull() ?: return null
    return value.lowercase()
}

/**
 * Label-boundary suffix match: `a.bankmellat.ir` and `bankmellat.ir` match the
 * entry `bankmellat.ir`, `notbankmellat.ir` does not.
 */
internal fun matchesListedHost(host: String, listed: Set<String>): Boolean {
    var candidate = normalizeHostname(host) ?: return false
    while (true) {
        if (listed.contains(candidate)) return true
        val dot = candidate.indexOf('.')
        if (dot <= 0 || dot == candidate.lastIndex) return false
        candidate = candidate.substring(dot + 1)
    }
}

/**
 * Opens a plain TCP connection to an Iranian destination OUTSIDE the tunnel.
 *
 * The socket is protected before connecting (the same `VpnService.protect` the
 * Foxy control plane uses for OkHttp/netty); without that it would be routed
 * back into the TUN and loop. Resolution also escapes the tunnel: Foxy's mapdns
 * answers are fake, so names are resolved on the underlying carrier/Wi-Fi
 * network when one is visible, and any address still inside the fake range is
 * dropped. Every failure returns null so the caller falls back to the relay.
 *
 * Public (not internal) because `LocalSocks5Server` is a public class and its
 * constructor cannot expose an internal type.
 */
class DirectIranDialer(
    private val context: Context,
    private val protector: (Socket) -> Boolean,
) {
    suspend fun open(host: String, port: Int): Socket? {
        val addresses = withTimeoutOrNull(RESOLVE_TIMEOUT_MS) {
            withContext(Dispatchers.IO) { resolve(host) }
        }.orEmpty()
        if (addresses.isEmpty()) {
            FoxyLog.d(TAG, "iran-direct $host: no usable address outside the tunnel")
            return null
        }
        for (address in addresses.take(MAX_RESOLVED_ADDRESSES)) {
            val socket = Socket()
            try {
                if (!protector(socket)) {
                    // An unprotected direct socket would re-enter the TUN and
                    // loop: give up on the direct path instead of risking it.
                    runCatching { socket.close() }
                    FoxyLog.w(TAG, "iran-direct $host: protect() refused, staying on the relay")
                    return null
                }
                socket.connect(InetSocketAddress(address, port), DIRECT_CONNECT_TIMEOUT_MS)
                socket.soTimeout = 0
                socket.setTcpNoDelay(true)
                return socket
            } catch (e: Exception) {
                runCatching { socket.close() }
                FoxyLog.d(TAG, "iran-direct $host -> $address failed: ${e.message}")
            }
        }
        return null
    }

    private fun resolve(host: String): List<InetAddress> {
        val underlying = runCatching { underlyingNetworks() }.getOrDefault(emptyList())
        for (network in underlying) {
            val resolved = runCatching { network.getAllByName(host) }.getOrNull()
            val usable = resolved?.filter { it.isUsableDirectAddress() }.orEmpty()
            if (usable.isNotEmpty()) return usable
        }
        // Fallback: the process resolver may hand back mapdns fakes; they are
        // filtered out here, which simply leaves the relay path in charge.
        return runCatching { InetAddress.getAllByName(host) }
            .getOrDefault(emptyArray<InetAddress>())
            .filter { it.isUsableDirectAddress() }
    }

    @Suppress("DEPRECATION")
    private fun underlyingNetworks(): List<android.net.Network> {
        val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return emptyList()
        val networks = manager.allNetworks
            .filter { network ->
                val caps = manager.getNetworkCapabilities(network) ?: return@filter false
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            }
        // Wi-Fi first: on Iranian mobile networks the carrier DNS is the one
        // that returns the domestic address for a domestic name.
        return networks.sortedBy { network ->
            val caps = manager.getNetworkCapabilities(network)
            when {
                caps == null -> 2
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 0
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 1
                else -> 2
            }
        }
    }

    private fun InetAddress.isUsableDirectAddress(): Boolean {
        if (isAnyLocalAddress || isLoopbackAddress || isLinkLocalAddress || isMulticastAddress) {
            return false
        }
        val raw = address
        if (raw.size == 4) {
            val a = raw[0].toInt() and 0xFF
            val b = raw[1].toInt() and 0xFF
            // 100.64/10 is Foxy's mapdns range: a fake answer, not a destination.
            if (a == 100 && b in 64..127) return false
            if (a == 10 || a == 127 || a >= 224) return false
            if (a == 169 && b == 254) return false
            if (a == 172 && b in 16..31) return false
            if (a == 192 && b == 168) return false
        }
        return true
    }
}
