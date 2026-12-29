package com.msnguard.vpn.proton

import java.util.Base64

/**
 * Pure builder of the inner WireGuard session parameters for the selected Proton node.
 *
 * Copied from the reference: node configuration format (proton_vpn/nodes.rs:209-223),
 * key derivation (proton_vpn/crypto.rs:548), seed choice (proton_vpn.rs:446-449, tunnel seed
 * first), cached-profile binding (proton_vpn/renew.rs:609-615), MTU default (chain_exit/wireguard.rs:155-163).
 * Certificate state is not an input: the reference WireGuard configuration takes none.
 */
object ProtonInnerWireGuard {
    const val CLIENT_ADDRESS = "10.2.0.2/32"
    const val DNS_SERVER = "10.2.0.1"
    const val ALLOWED_IPS = "0.0.0.0/0, ::/0"
    const val PERSISTENT_KEEPALIVE_SECONDS = 60
    const val MTU = 1280

    data class Params(
        val privateKey: String,
        val publicKey: String,
        val address: String,
        val dns: String,
        val endpoint: String,
        val allowedIps: String,
        val persistentKeepalive: Int,
        val mtu: Int,
    ) {
        override fun toString(): String =
            "ProtonInnerWireGuard.Params(privateKey=[redacted], publicKey=$publicKey, endpoint=$endpoint)"
    }

    /**
     * Builds the parameters from the stored record and the resolver output.
     * Fails with a fixed reason code; key material is never part of a reason.
     */
    fun build(record: ProtonRecord, resolved: ProtonResolvedEndpoint): Params {
        val node = record.node
        node.validate()
        if (resolved.host != node.host || resolved.port != node.port) {
            throw ProtonFailure("profile_revision_mismatch")
        }
        val seed = try {
            Base64.getDecoder().decode(record.tunnelSeed ?: record.ed25519Seed)
        } catch (_: IllegalArgumentException) {
            throw ProtonFailure("invalid_saved_key")
        }
        if (seed.size != 32) throw ProtonFailure("invalid_saved_key")
        val keys = ProtonCrypto.KeyMaterial.fromSeed(seed) ?: throw ProtonFailure("invalid_proton_key")
        return Params(
            privateKey = Base64.getEncoder().encodeToString(keys.wireguardPrivate),
            publicKey = node.publicKey,
            address = CLIENT_ADDRESS,
            dns = DNS_SERVER,
            endpoint = "${resolved.host}:${resolved.port}",
            allowedIps = ALLOWED_IPS,
            persistentKeepalive = PERSISTENT_KEEPALIVE_SECONDS,
            mtu = MTU,
        )
    }
}
