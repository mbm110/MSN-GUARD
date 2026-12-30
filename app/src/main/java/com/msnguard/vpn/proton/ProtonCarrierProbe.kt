package com.msnguard.vpn.proton

import java.util.concurrent.TimeUnit

/**
 * Reads one Proton node's game ping through a carrier SOCKS UDP association.
 * Every timeout and packet size comes from the existing ping or chain
 * constants; no retry and no alternate endpoint is added.
 */
class ProtonCarrierProbe(
    private val nodeFor: (ProtonNodeMeta) -> ProtonNode?,
    private val carrierHost: String,
    private val carrierPort: Int,
    private val sockets: CarrierSockets = DefaultCarrierSockets,
    private val nowSeconds: () -> Long = { System.currentTimeMillis() / 1000L },
    private val nowNanos: () -> Long = { System.nanoTime() },
) : ProtonProbe {
    override fun roundTripMillis(node: ProtonNodeMeta): Long? {
        val full = nodeFor(node) ?: return null
        val host = ProtonDirectory.parseIpv4(full.host) ?: return null
        val destinationIp = host.split('.').map { it.toInt().toByte() }.toByteArray()
        if (destinationIp.size != 4) return null
        val timeout = ProtonPing.EXCHANGE_TIMEOUT_MILLIS.toInt()
        val association = try {
            ProtonCarrierSocks.openUdpAssociation(
                sockets = sockets,
                carrierHost = carrierHost,
                carrierPort = carrierPort,
                clientHost = ProtonInnerWireGuard.CLIENT_ADDRESS.substringBefore('/'),
                clientPort = 0,
                connectTimeoutMs = timeout,
                readTimeoutMs = timeout,
                bufferBytes = ProtonPing.PACKET_BYTES,
            )
        } catch (_: Throwable) {
            return null
        }
        try {
            val packet = ProtonPing.packet(full.publicKey, nowSeconds())
            val sent = nowNanos()
            val deadline = sent + TimeUnit.MILLISECONDS.toNanos(timeout.toLong())
            association.send(destinationIp, full.port, packet)
            while (true) {
                val remaining = TimeUnit.NANOSECONDS.toMillis(deadline - nowNanos())
                if (remaining <= 0) return null
                association.readTimeout(remaining.toInt())
                val answer = try {
                    association.receive()
                } catch (_: Throwable) {
                    return null
                }
                if (answer == null || !ProtonPing.isResponse(answer.payload)) continue
                val nanos = ProtonPing.roundTripNanos(sent, nowNanos())
                return TimeUnit.NANOSECONDS.toMillis(nanos)
            }
        } catch (_: Throwable) {
            return null
        } finally {
            association.close()
        }
    }
}
