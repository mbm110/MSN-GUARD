package com.msnguard.vpn.shard

import java.net.InetSocketAddress
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SNIServerName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * 3.5.42: the reference's "Fetch certificate fingerprint" button
 * (CertificateFingerprintManager.fetchForManualFill) for this build.
 *
 * The reference asks its libv2ray JNI for both halves: fetchTlsCertSha256 and
 * fetchQuicCertSha256. This build starts the core as an external process and
 * carries no QUIC client, so only the TLS half lives here — a plain TLS
 * handshake to server:port, the SHA-256 of the leaf certificate's DER as
 * lower-case hex, which is what the pinned core's `pcs` expects. The QUIC half
 * (Hysteria2, and MASQUE unless its alpn is h2 alone) is named by [usesQuic]:
 * the editor tells the user in the screen and the log that this build cannot
 * fetch it, rather than running a TCP handshake that cannot answer.
 */
internal object V2CertFingerprint {

    /**
     * 3.5.43: the reference's CertificateFingerprintManager.useQuic — Hysteria2
     * always, MASQUE when h2 is not in its alpn or h3 is.
     */
    fun usesQuic(type: ShardType, alpn: String?): Boolean {
        if (type == ShardType.HYSTERIA2) return true
        if (type != ShardType.MASQUE) return false
        val parts = alpn.orEmpty().split(',').map { it.trim() }.filter { it.isNotEmpty() }
        return "h2" !in parts || "h3" in parts
    }

    fun fetchTls(server: String, port: Int, sni: String?, timeoutMs: Int = 5000): String? = try {
        val trustAll = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<TrustManager>(trustAll), SecureRandom())
        val socket = ctx.socketFactory.createSocket() as SSLSocket
        socket.soTimeout = timeoutMs
        socket.connect(InetSocketAddress(server, port), timeoutMs)
        // The SNI is the box's sni, else the server when it is a name (an IP
        // literal cannot be an SNIHostName, as the reference's inferServerName).
        val name = sni?.trim()?.takeIf { it.isNotEmpty() }
            ?: server.takeIf { s -> s.isNotEmpty() && !s.contains(":") && !s.all { c -> c == '.' || c.isDigit() } }
        if (name != null) {
            try {
                val params = socket.sslParameters
                val names = ArrayList<SNIServerName>()
                names.add(SNIHostName(name))
                params.serverNames = names
                socket.sslParameters = params
            } catch (_: Exception) {
            }
        }
        socket.startHandshake()
        val leaf = socket.session.peerCertificates.firstOrNull()
        try {
            socket.close()
        } catch (_: Exception) {
        }
        if (leaf == null) null else MessageDigest.getInstance("SHA-256").digest(leaf.encoded)
            .joinToString("") { b -> String.format("%02x", b) }
    } catch (_: Exception) {
        null
    }
}
