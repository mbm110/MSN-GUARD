package com.msnguard.vpn

import com.jcraft.jsch.ChannelDirectTCPIP
import com.jcraft.jsch.JSch
import com.jcraft.jsch.ProxySOCKS5
import com.jcraft.jsch.Session

/**
 * 3.4.51: the SSH hop of the four `*_ssh` SlipNet modes.
 *
 * The chain, per mode:
 *
 *   Hev → SlipNetSocksBridge (127.0.0.1:10886)
 *        → SSH session, itself dialled THROUGH the tunnel's SOCKS5
 *        → per-CONNECT `direct-tcpip` channel to (host, port)
 *
 * That last step is why JSch is here instead of a plain local port forward:
 * tun2socks sends arbitrary destinations, so each CONNECT needs its own
 * `direct-tcpip` channel. A fixed `setPortForwardingL` pair could not do it.
 *
 * The proxy in front of the SSH session is whatever the engine ended up being:
 *  - DNSTT / NoizDNS / VayDNS: the raw endpoint at [SlipNetEngine.ENGINE_PORT]
 *    becomes a Dante SOCKS5 after the bridge's greeting, and it authenticates
 *    with the profile's SOCKS credentials.
 *  - Soar: a real SOCKS5 with no auth.
 *
 * [SlipNetSettings.sshHost] is the host as seen FROM THE TUNNEL SERVER, which
 * is why its default is 127.0.0.1 — the usual setup is SSH on the same box.
 * The server must allow TCP forwarding (AllowTcpForwarding yes).
 *
 * Out of scope in 3.4.51 and therefore not applied: the TLS, WebSocket and
 * HTTP-proxy knock fields, and the raw payload. They are imported and stored so
 * a SlipNet profile survives a round trip, but the session above is plain SSH
 * over the engine.
 */
object SlipNetSsh {

    private const val CONNECT_TIMEOUT_MS = 20_000
    private const val CHANNEL_TIMEOUT_MS = 12_000

    @Volatile private var session: Session? = null

    val isConnected: Boolean get() = session?.isConnected == true

    fun start(
        config: MasterDnsConfigs.Config,
        s: SlipNetSettings,
        upstreamIsSocks5: Boolean,
    ): Boolean {
        stop()
        val host = s.sshHost.trim().ifBlank { SlipNetSettings.DEFAULT_SSH_HOST }
        val user = s.sshUsername.trim()
        if (user.isEmpty()) {
            ConnectionLog.record("SlipNet SSH: username is empty")
            return false
        }
        return try {
            val jsch = JSch()
            if (s.sshAuthType == SlipNetSettings.AUTH_KEY) {
                val pem = s.sshPrivateKey.trim()
                if (pem.isEmpty()) {
                    ConnectionLog.record("SlipNet SSH: key auth selected but no private key")
                    return false
                }
                val pass = if (s.sshKeyPassphrase.isEmpty()) {
                    null
                } else {
                    s.sshKeyPassphrase.toByteArray(Charsets.UTF_8)
                }
                jsch.addIdentity("slipnet", pem.toByteArray(Charsets.UTF_8), null, pass)
            }

            val sess = jsch.getSession(user, host, s.sshPort)
            sess.setConfig("StrictHostKeyChecking", "no") // no known_hosts on mobile
            sess.setConfig("PreferredAuthentications", "password,publickey,keyboard-interactive")
            if (s.sshAuthType == SlipNetSettings.AUTH_PASSWORD) {
                sess.setPassword(s.sshPassword)
            }
            sess.setServerAliveInterval(15_000)
            sess.setServerAliveCountMax(3)

            // Both chains mirror SlipNet's own service exactly:
            //  - Soar already answers SOCKS5, so the session rides it
            //    (startOverSocks5Proxy, no auth) — the SSH server is dialled
            //    through the tunnel's own proxy.
            //  - DNSTT / NoizDNS / VayDNS expose a RAW endpoint that is itself
            //    the SSH pipe, so JSch connects to it directly (startOverProxy).
            //    Putting a SOCKS5 client in front of a raw pipe would deadlock.
            if (upstreamIsSocks5) {
                sess.setProxy(ProxySOCKS5("127.0.0.1", SlipNetEngine.ENGINE_PORT))
            }

            sess.connect(CONNECT_TIMEOUT_MS)
            session = sess
            ConnectionLog.record("SlipNet SSH: session up to $user@$host:${s.sshPort}")

            val opened = SlipNetSocksBridge.startWithFactory { targetHost, targetPort ->
                openChannel(targetHost, targetPort)
            }
            if (!opened) {
                stop()
                return false
            }
            true
        } catch (t: Throwable) {
            ConnectionLog.record("SlipNet SSH: " + (t.message ?: t.javaClass.simpleName))
            stop()
            false
        }
    }

    /** One CONNECT → one `direct-tcpip` channel on the live session. */
    private fun openChannel(host: String, port: Int): SlipNetSocksBridge.Link? {
        val sess = session ?: return null
        if (!sess.isConnected) return null
        return try {
            val ch = sess.openChannel("direct-tcpip") as ChannelDirectTCPIP
            ch.setHost(host)
            ch.setPort(port)
            // The SSH server reports this as the origin of the forward.
            ch.setOrgIPAddress("127.0.0.1")
            ch.setOrgPort(0)
            ch.connect(CHANNEL_TIMEOUT_MS)
            SlipNetSocksBridge.Link(ch.getInputStream(), ch.getOutputStream()) {
                try { ch.disconnect() } catch (_: Exception) {}
            }
        } catch (t: Throwable) {
            ConnectionLog.record("SlipNet SSH: direct-tcpip $host:$port failed: ${t.message}")
            null
        }
    }

    fun stop() {
        try { session?.disconnect() } catch (_: Exception) {}
        session = null
    }
}
