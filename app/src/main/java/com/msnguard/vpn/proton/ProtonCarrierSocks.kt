package com.msnguard.vpn.proton

import com.msnguard.vpn.SmartSocksWire
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/** An explicit carrier SOCKS5 failure. Never a silent fallback and never a retry. */
class CarrierSocksFailure(
    val reason: String,
    val replyCode: Int? = null,
    cause: Throwable? = null,
) : IOException(if (replyCode == null) reason else "$reason(code=$replyCode)", cause)

/** Socket factories, injected so the doors can be tested without a real socket. */
interface CarrierSockets {
    fun tcp(): Socket
    fun udp(): DatagramSocket
}

/** Production defaults: plain `java.net` sockets. */
object DefaultCarrierSockets : CarrierSockets {
    override fun tcp(): Socket = Socket()
    override fun udp(): DatagramSocket = DatagramSocket()
}

/** One datagram as the association delivered it, header stripped. */
class CarrierDatagram(
    val sourceIp: ByteArray,
    val sourcePort: Int,
    val payload: ByteArray,
)

/**
 * A live SOCKS5 UDP association through the carrier's own SOCKS listener.
 *
 * The datagrams the caller sends are placed in the carrier netstack, which
 * routes them over the carrier's own tunnel; they never touch a device TUN.
 * Exactly one association is opened and it stays open until [close].
 */
class ProtonUdpAssociation internal constructor(
    private val control: Socket,
    private val datagram: DatagramSocket,
    val relayHost: String,
    val relayPort: Int,
    private val bufferBytes: Int,
) {
    private var closed = false

    /** Datagrams dropped because FRAG was non-zero; such a fragment cannot be reassembled. */
    var droppedFragmented: Int = 0
        private set

    /** Datagrams dropped because the header was truncated or named an address shape we cannot build. */
    var droppedMalformed: Int = 0
        private set

    private fun fail(reason: String, cause: Throwable? = null): Nothing =
        throw CarrierSocksFailure(reason, null, cause)

    /**
     * The control connection carries nothing after the associate reply, so a
     * closed socket or a pending end-of-stream means the association is gone.
     */
    private fun checkControl() {
        if (closed) fail("association_closed")
        if (control.isClosed) fail("control_closed")
        val stream = try {
            control.getInputStream()
        } catch (e: IOException) {
            fail("control_closed", e)
        }
        try {
            // A UDP control stream has no payload; reading is only ever an EOF probe.
            if (stream.available() > 0 && stream.read() < 0) fail("control_closed")
        } catch (e: IOException) {
            fail("control_closed", e)
        }
    }

    /** Wraps [payload] to [destinationIp]:[destinationPort] and hands it to the relay. */
    fun send(destinationIp: ByteArray, destinationPort: Int, payload: ByteArray) {
        checkControl()
        val packet = try {
            SmartSocksWire.udpHeader(destinationIp, destinationPort, payload)
        } catch (e: IllegalArgumentException) {
            fail("bad_destination", e)
        }
        val target = try {
            InetSocketAddress(InetAddress.getByName(relayHost), relayPort)
        } catch (e: IOException) {
            fail("relay_unresolved", e)
        }
        try {
            datagram.send(DatagramPacket(packet, packet.size, target))
        } catch (e: IOException) {
            fail("send_failed", e)
        }
    }

    /** Returns the next usable datagram, or null when one was dropped (and counted). */
    fun receive(): CarrierDatagram? {
        checkControl()
        val buffer = ByteArray(bufferBytes)
        val packet = DatagramPacket(buffer, buffer.size)
        try {
            datagram.receive(packet)
        } catch (e: IOException) {
            fail("receive_failed", e)
        }
        val raw = buffer.copyOf(packet.length)
        // FRAG is byte 2 of the SOCKS UDP header; parseUdp rejects it too, but
        // the two drop kinds are reported separately so a caller can tell a
        // fragment from a malformed header.
        if (raw.size > 2 && raw[2].toInt() and 0xFF != 0) {
            droppedFragmented++
            return null
        }
        val parsed = SmartSocksWire.parseUdp(raw)
        if (parsed == null) {
            droppedMalformed++
            return null
        }
        return CarrierDatagram(parsed.address, parsed.port, parsed.payload)
    }

    /** Bounds one [receive] wait; the caller owns the timeout value. */
    fun readTimeout(milliseconds: Int) {
        datagram.soTimeout = milliseconds
    }

    /** Closes the control connection and the datagram socket. */
    fun close() {
        if (closed) return
        closed = true
        try {
            datagram.close()
        } catch (_: Throwable) {
        }
        try {
            control.close()
        } catch (_: Throwable) {
        }
    }
}

/**
 * Client doors onto the carrier's SOCKS5 listener. The listener address is a
 * parameter everywhere: the caller decides which carrier port it holds.
 */
object ProtonCarrierSocks {

    /** Reads the 2-byte method reply that follows [SmartSocksWire.greet]. */
    private fun acceptMethodReply(input: InputStream) {
        val reply = SmartSocksWire.readExact(input, 2)
            ?: throw CarrierSocksFailure("greeting_timeout")
        if (reply[0].toInt() and 0xFF != SmartSocksWire.VERSION) {
            throw CarrierSocksFailure("bad_version")
        }
        if (reply[1].toInt() and 0xFF != SmartSocksWire.METHOD_NONE) {
            throw CarrierSocksFailure("method_rejected")
        }
    }

    /** Reads VER/REP/RSV/ATYP, returning the reply code and the address type. */
    private fun readReplyHead(input: InputStream, failure: String): Pair<Int, Int> {
        val head = SmartSocksWire.readExact(input, 4)
            ?: throw CarrierSocksFailure("${failure}_timeout")
        if (head[0].toInt() and 0xFF != SmartSocksWire.VERSION) {
            throw CarrierSocksFailure("bad_version")
        }
        val code = head[1].toInt() and 0xFF
        if (code != SmartSocksWire.REP_SUCCESS) throw CarrierSocksFailure(failure, code)
        return code to (head[3].toInt() and 0xFF)
    }

    /** Consumes a reply's bound address and returns it as text plus its port. */
    private fun readBoundEndpoint(input: InputStream, addressType: Int): Pair<String, Int> {
        val target = SmartSocksWire.readAddress(input, addressType)
            ?: throw CarrierSocksFailure("bad_bound_address")
        val portBytes = SmartSocksWire.readExact(input, 2)
            ?: throw CarrierSocksFailure("bad_bound_address")
        val port = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)
        val host = when (target) {
            is SmartSocksWire.Target.Ipv4 -> SmartSocksWire.ipv4Text(target.bytes)
                ?: throw CarrierSocksFailure("bad_bound_address")
            is SmartSocksWire.Target.Ipv6 -> ipv6Text(target.bytes)
            is SmartSocksWire.Target.Domain -> target.name
        }
        return host to port
    }

    /**
     * Dotted text for 16 address bytes. The wire helper converts IPv4 only, so
     * the IPv6 form is built here and nowhere else.
     */
    fun ipv6Text(bytes: ByteArray): String {
        require(bytes.size == 16) { "ipv6 address must be 16 bytes, was ${bytes.size}" }
        val groups = IntArray(8) { index ->
            ((bytes[index * 2].toInt() and 0xFF) shl 8) or (bytes[index * 2 + 1].toInt() and 0xFF)
        }
        val text = StringBuilder()
        for (index in 0 until 8) {
            if (index > 0) text.append(':')
            text.append(Integer.toHexString(groups[index]))
        }
        return text.toString()
    }

    private fun connectControl(
        sockets: CarrierSockets,
        carrierHost: String,
        carrierPort: Int,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
    ): Socket {
        val control = sockets.tcp()
        try {
            control.connect(InetSocketAddress(carrierHost, carrierPort), connectTimeoutMs)
            control.tcpNoDelay = true
            control.soTimeout = readTimeoutMs
        } catch (e: IOException) {
            try { control.close() } catch (_: Throwable) {}
            throw CarrierSocksFailure("carrier_unreachable", null, e)
        }
        return control
    }

    private fun handshake(control: Socket): Pair<InputStream, OutputStream> {
        val input = try {
            control.getInputStream()
        } catch (e: IOException) {
            throw CarrierSocksFailure("carrier_unreachable", null, e)
        }
        val output = try {
            control.getOutputStream()
        } catch (e: IOException) {
            throw CarrierSocksFailure("carrier_unreachable", null, e)
        }
        try {
            output.write(SmartSocksWire.greet())
            output.flush()
        } catch (e: IOException) {
            throw CarrierSocksFailure("greeting_failed", null, e)
        }
        acceptMethodReply(input)
        return input to output
    }

    /**
     * Opens one UDP association and returns it ready to carry datagrams.
     * [clientHost]/[clientPort] are the address datagrams will come from, the
     * unknown-at-request-time form being `0.0.0.0:0`.
     */
    fun openUdpAssociation(
        sockets: CarrierSockets,
        carrierHost: String,
        carrierPort: Int,
        clientHost: String,
        clientPort: Int,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
        bufferBytes: Int,
    ): ProtonUdpAssociation {
        require(bufferBytes > 0) { "bufferBytes must be positive, was $bufferBytes" }
        val control = connectControl(sockets, carrierHost, carrierPort, connectTimeoutMs, readTimeoutMs)
        val datagram = sockets.udp()
        try {
            val (input, output) = handshake(control)
            output.write(SmartSocksWire.requestUdpAssociate(clientHost, clientPort))
            output.flush()
            val (_, addressType) = readReplyHead(input, "associate_refused")
            val (host, port) = readBoundEndpoint(input, addressType)
            if (port !in 1..65535) throw CarrierSocksFailure("bad_bound_address")
            return ProtonUdpAssociation(control, datagram, host, port, bufferBytes)
        } catch (e: Throwable) {
            try { datagram.close() } catch (_: Throwable) {}
            try { control.close() } catch (_: Throwable) {}
            throw e
        }
    }

    /**
     * Dials [name]:[port] through the carrier and returns the connected
     * socket, positioned for whatever the caller speaks next. The name is
     * carried as a SOCKS name, so the carrier resolves it inside the tunnel and
     * the device never looks it up.
     */
    fun dialName(
        sockets: CarrierSockets,
        carrierHost: String,
        carrierPort: Int,
        name: String,
        port: Int,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
    ): Socket {
        val control = connectControl(sockets, carrierHost, carrierPort, connectTimeoutMs, readTimeoutMs)
        try {
            val (input, output) = handshake(control)
            output.write(SmartSocksWire.request(SmartSocksWire.CMD_CONNECT, name, port))
            output.flush()
            val (_, addressType) = readReplyHead(input, "connect_refused")
            readBoundEndpoint(input, addressType)
            return control
        } catch (e: Throwable) {
            try { control.close() } catch (_: Throwable) {}
            throw e
        }
    }

    /**
     * Dials [destinationIp]:[destinationPort] through the carrier and returns
     * the connected socket, positioned for whatever the caller speaks next.
     */
    fun dial(
        sockets: CarrierSockets,
        carrierHost: String,
        carrierPort: Int,
        destinationIp: ByteArray,
        destinationPort: Int,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
    ): Socket {
        require(destinationIp.size == 4) { "destination must be IPv4, was ${destinationIp.size} bytes" }
        val control = connectControl(sockets, carrierHost, carrierPort, connectTimeoutMs, readTimeoutMs)
        try {
            val (input, output) = handshake(control)
            output.write(SmartSocksWire.requestIpv4(SmartSocksWire.CMD_CONNECT, destinationIp, destinationPort))
            output.flush()
            val (_, addressType) = readReplyHead(input, "connect_refused")
            readBoundEndpoint(input, addressType)
            return control
        } catch (e: Throwable) {
            try { control.close() } catch (_: Throwable) {}
            throw e
        }
    }
}
