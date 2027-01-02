package com.msnguard.vpn.proton

import java.util.concurrent.TimeUnit

/**
 * Reads one Proton node's game ping through a carrier SOCKS UDP association.
 * Every timeout and packet size comes from the existing ping or chain
 * constants; no retry and no alternate endpoint is added.
 *
 * Each sample opens a new association (a distinct source port, because the
 * fixed three-byte reply carries no nonce) and samples from one probe instance
 * are paced [ProtonPing.SEND_SPACING_MILLIS] apart. A datagram is accepted only
 * from the addressed node endpoint and only when it is the exact reply.
 */
class ProtonCarrierProbe(
    private val nodeFor: (ProtonNodeMeta) -> ProtonNode?,
    private val carrierHost: String,
    private val carrierPort: Int,
    private val sockets: CarrierSockets = DefaultCarrierSockets,
    private val nowSeconds: () -> Long = { System.currentTimeMillis() / 1000L },
    private val nowNanos: () -> Long = { System.nanoTime() },
    private val generation: () -> Long? = { 0L },
) : ProtonProbe {
    private val pacing = Object()
    private var nextSendNanos = 0L

    override fun generation(): Long? = generation()

    override fun roundTripMillis(node: ProtonNodeMeta): Long? {
        val current = generation() ?: throw ProtonFailure("underlay_changed")
        checkGeneration(current)
        val full = nodeFor(node) ?: return null
        val host = ProtonDirectory.parseIpv4(full.host) ?: throw ProtonFailure("invalid_server_directory")
        val destinationIp = host.split('.').map { it.toInt().toByte() }.toByteArray()
        if (destinationIp.size != 4) throw ProtonFailure("invalid_server_directory")
        val timeout = ProtonPing.EXCHANGE_TIMEOUT_MILLIS.toInt()
        // Timestamp and server key are validated before any socket is opened.
        val packet = ProtonPing.packet(full.publicKey, nowSeconds())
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
        } catch (e: ProtonFailure) {
            throw e
        } catch (_: Throwable) {
            checkGeneration(current)
            return null
        }
        try {
            pace()
            checkGeneration(current)
            val sent = nowNanos()
            try {
                association.send(destinationIp, full.port, packet)
            } catch (e: ProtonFailure) {
                throw e
            } catch (_: Throwable) {
                checkGeneration(current)
                return null
            }
            val deadline = sent + TimeUnit.MILLISECONDS.toNanos(timeout.toLong())
            while (true) {
                checkGeneration(current)
                val remaining = TimeUnit.NANOSECONDS.toMillis(deadline - nowNanos())
                if (remaining <= 0) return null
                association.readTimeout(remaining.toInt())
                val answer = try {
                    association.receive()
                } catch (e: ProtonFailure) {
                    throw e
                } catch (_: Throwable) {
                    checkGeneration(current)
                    return null
                }
                if (answer == null) continue
                if (!answer.sourceIp.contentEquals(destinationIp) || answer.sourcePort != full.port) continue
                if (!ProtonPing.isResponse(answer.payload)) continue
                val nanos = ProtonPing.roundTripNanos(sent, nowNanos())
                checkGeneration(current)
                return TimeUnit.NANOSECONDS.toMillis(nanos)
            }
        } catch (e: ProtonFailure) {
            throw e
        } catch (_: Throwable) {
            return null
        } finally {
            association.close()
        }
    }

    private fun checkGeneration(expected: Long) {
        if (Thread.interrupted()) throw ProtonFailure("cancelled")
        if (generation() != expected) throw ProtonFailure("underlay_changed")
    }

    /** Waits for this probe's next send slot and reserves the following spacing gap. */
    private fun pace() {
        synchronized(pacing) {
            val waitNanos = nextSendNanos - nowNanos()
            if (waitNanos > 0) {
                val millis = TimeUnit.NANOSECONDS.toMillis(waitNanos)
                val nanos = (waitNanos - TimeUnit.MILLISECONDS.toNanos(millis)).toInt()
                try {
                    Thread.sleep(millis, nanos)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw ProtonFailure("cancelled")
                }
            }
            nextSendNanos = nowNanos() + TimeUnit.MILLISECONDS.toNanos(ProtonPing.SEND_SPACING_MILLIS)
        }
    }
}
