package com.msnguard.vpn.proton

import android.content.Context
import com.msnguard.vpn.ConnectionLog
import com.msnguard.vpn.CoreConfig
import com.msnguard.vpn.NativeCore
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * The inner Proton tunnel for the page-two chain.
 *
 * Writes the caller-owned identity file the Aether proton arm expects, starts
 * the core as a proxy job with the carrier as its upstream, and reports the
 * handshake as complete only once a real HTTP round trip crosses the tunnel.
 * The core binds its listener before the tunnel exists, so a listener that
 * accepts is not evidence of anything.
 */
class ProtonAetherTunnel(
    context: Context,
    recordId: String,
    private val params: ProtonInnerWireGuard.Params,
    private val endpoint: ProtonResolvedEndpoint,
    private val carrierSocksPort: Int,
) : ChainTunnel {
    private val app = context.applicationContext
    private val identityFile = File(app.filesDir, "proton-$recordId.toml")
    private var started = false

    override fun handshake(): Boolean {
        if (!started) start()
        if (!NativeCore.isRunning()) throw ProtonFailure("inner_tunnel_failed")
        val port = CoreConfig.SOCKS_PORT
        val elapsed = ProtonDataPath.probe(dial = {
            ProtonCarrierSocks.dialName(
                sockets = DefaultCarrierSockets,
                carrierHost = "127.0.0.1",
                carrierPort = port,
                name = ProtonDataPath.PROBE_HOST,
                port = ProtonDataPath.PROBE_PORT,
                connectTimeoutMs = TimeUnit.SECONDS.toMillis(ChainLimits.IO_BUDGET_SECONDS).toInt(),
                readTimeoutMs = TimeUnit.SECONDS.toMillis(ChainLimits.IO_BUDGET_SECONDS).toInt(),
            )
        })
        if (elapsed == null) {
            ConnectionLog.record("Proton: inner tunnel not verified - no http 204 through 127.0.0.1:$port")
            return false
        }
        ConnectionLog.record("Proton: inner tunnel verified - http 204 through 127.0.0.1:$port in ${elapsed}ms")
        return true
    }

    override fun rebuild() {
        if (started) {
            runCatching { NativeCore.stop() }
            started = false
        }
    }

    override fun close() {
        if (started) {
            runCatching { NativeCore.stop() }
            started = false
        }
        runCatching { identityFile.writeText("") }
        runCatching { identityFile.delete() }
    }

    private fun start() {
        val inner = params
        val carrier = "socks5://127.0.0.1:$carrierSocksPort"
        identityFile.parentFile?.mkdirs()
        identityFile.writeText(identity(inner))
        runCatching {
            identityFile.setReadable(false, false)
            identityFile.setWritable(false, false)
            identityFile.setReadable(true, true)
            identityFile.setWritable(true, true)
        }
        val env = LinkedHashMap(
            CoreConfig.env(
                app,
                protocol = "proton",
                listenOverride = CoreConfig.SOCKS_PORT,
                socksProxyForCore = carrier,
                localUdpAssociate = true,
            ),
        )
        env["AETHER_PROTON_IDENTITY"] = identityFile.absolutePath
        env["AETHER_PROTON_PEER"] = "${endpoint.host}:${endpoint.port}"
        CoreConfig.applyEnv(env)
        val config = CoreConfig.json(
            app,
            protocol = "proton",
            listenOverride = CoreConfig.SOCKS_PORT,
            socksProxyForCore = carrier,
        )
        val result = NativeCore.startProxy(config)
        if (result != 0) {
            close()
            throw ProtonFailure("inner_tunnel_failed")
        }
        started = true
    }

    private fun identity(inner: ProtonInnerWireGuard.Params): String =
        buildString {
            append("device_id = \"proton\"\n")
            append("access_token = \"\"\n")
            append("ipv4 = \"")
            append(inner.address.substringBefore('/'))
            append("\"\n")
            append("ipv6 = \"\"\n")
            append("wg_private_key = \"")
            append(inner.privateKey)
            append("\"\n")
            append("wg_peer_public_key = \"")
            append(inner.publicKey)
            append("\"\n")
            append("client_id = \"\"\n")
        }
}
