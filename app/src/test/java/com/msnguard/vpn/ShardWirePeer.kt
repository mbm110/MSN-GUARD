package com.msnguard.vpn

import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.KeyFactory
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.ExtendedSSLSession
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

/** All peers bind loopback. CONNECT targets are only inspected, NEVER dialled. */
internal class ShardWirePeer(
    val dns: (ByteArray, ByteArray) -> ByteArray? = { _, q -> answer(q) },
    val http: String = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    val rejectV4: Boolean = false,
    val trickle: Boolean = false,
) : AutoCloseable {
    data class Target(val address: ByteArray, val port: Int)
    private val listener = ServerSocket(0, 50, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))
    val port: Int get() = listener.localPort
    val targets = CopyOnWriteArrayList<Target>()
    val failures = CopyOnWriteArrayList<Throwable>()
    val requests = CopyOnWriteArrayList<String>()
    val names = CopyOnWriteArrayList<String>()
    val dnsCount = AtomicInteger()
    val premature = AtomicInteger()
    val closedClients = AtomicInteger()
    private val sockets = CopyOnWriteArrayList<Socket>()
    private val stop = CountDownLatch(1)
    private val pool = Executors.newCachedThreadPool { task -> Thread(task, "fake-shard-peer").apply { isDaemon = true } }

    init {
        pool.execute {
            try {
                while (!listener.isClosed) {
                    val socket = listener.accept()
                    sockets.add(socket)
                    pool.execute { serve(socket) }
                }
            } catch (_: Exception) { }
        }
    }

    private fun serve(socket: Socket) {
        try {
            socket.use {
                socket.soTimeout = 2000
                val input = DataInputStream(socket.getInputStream())
                val output = DataOutputStream(socket.getOutputStream())
                check(read(input, 3).contentEquals(byteArrayOf(5, 1, 0)))
                // A real wire observation: the request must wait for the greeting reply.
                socket.soTimeout = 30
                try {
                    if (input.read() < 0) return // A losing resolver may be cancelled here.
                    premature.incrementAndGet()
                    error("CONNECT pipelined before greeting reply")
                } catch (_: SocketTimeoutException) { }
                socket.soTimeout = 2000
                output.write(byteArrayOf(5, 0)); output.flush()
                check(input.readUnsignedByte() == 5)
                check(input.readUnsignedByte() == 1)
                check(input.readUnsignedByte() == 0)
                val address = when (input.readUnsignedByte()) {
                    1 -> read(input, 4)
                    4 -> read(input, 16)
                    else -> error("numeric CONNECT required; carrier/domain DNS forbidden")
                }
                val targetPort = input.readUnsignedShort()
                targets.add(Target(address, targetPort))
                if (targetPort == 443 && rejectV4 && address.size == 4) {
                    output.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0)); output.flush()
                    return
                }
                // Both legal BND forms, including the domain-length regression.
                if (address.last().toInt() and 1 == 1) {
                    output.write(byteArrayOf(5, 0, 0, 3, 2, 108, 111, 0, 0))
                } else {
                    output.write(byteArrayOf(5, 0, 0, 4) + ByteArray(18))
                }
                output.flush()
                when (targetPort) {
                    53 -> {
                        check(address.contentEquals(byteArrayOf(1, 1, 1, 1)) || address.contentEquals(byteArrayOf(8, 8, 8, 8)))
                        val query = read(input, input.readUnsignedShort())
                        dnsCount.incrementAndGet()
                        val response = dns(address, query)
                        if (response == null) {
                            if (input.read() < 0) closedClients.incrementAndGet()
                        } else {
                            val frame = byteArrayOf((response.size ushr 8).toByte(), response.size.toByte()) + response
                            frame.forEach { b ->
                                output.writeByte(b.toInt()); output.flush()
                                if (trickle) stop.await(20, TimeUnit.MILLISECONDS)
                            }
                        }
                    }
                    443 -> {
                        val ssl = serverContext.socketFactory.createSocket(socket, "github.com", 443, true) as SSLSocket
                        ssl.use {
                            ssl.useClientMode = false
                            ssl.soTimeout = 2000
                            ssl.startHandshake()
                            val session = ssl.session as ExtendedSSLSession
                            names.addAll(session.requestedServerNames.filterIsInstance<SNIHostName>().map { it.asciiName })
                            val request = StringBuilder()
                            val tlsInput = ssl.inputStream
                            while (!request.endsWith("\r\n\r\n") && request.length < 8192) {
                                val b = tlsInput.read()
                                if (b < 0) return
                                request.append(b.toChar())
                            }
                            requests.add(request.toString())
                            ssl.outputStream.write(http.toByteArray(Charsets.US_ASCII))
                            ssl.outputStream.flush()
                        }
                    }
                    else -> error("unexpected CONNECT port $targetPort")
                }
            }
        } catch (e: Exception) {
            // TLS rejection and losing-race socket closes are expected, assertion failures are not.
            if (e is IllegalStateException || e is IllegalArgumentException) failures.add(e)
        }
    }

    override fun close() {
        stop.countDown()
        listener.close()
        sockets.forEach { try { it.close() } catch (_: Exception) {} }
        pool.shutdownNow()
        pool.awaitTermination(2, TimeUnit.SECONDS)
    }

    companion object {
        private const val CERT = "MIIC/jCCAeagAwIBAgIUV/C44M7KILF8HPokHPxEnp86YycwDQYJKoZIhvcNAQELBQAwIzEhMB8GA1UEAwwYU0hBUkQgbG9vcGJhY2sgdGVzdCByb290MB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowIzEhMB8GA1UEAwwYU0hBUkQgbG9vcGJhY2sgdGVzdCByb290MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuop1iQGUeebV5jExJ0QMQ8N8tiPIr0HUGKTp2zQXj+m/ZGFvc55sA3A5fTbcUgfLb/qsIfxIvK5+SimU4cZk3S5JEMHrXPHGi6MsHTfZinnmiFo42yfVM/prCTJte52V1/FGvjXZ3hzcElMzh5zfh5lXX81DW+GIvKcBIAdwsG53aQZu8DBngD/hP1W7GpTdomQx8YyozEp/M12333iI93AJyTlhbHhGVsVI5q6IfKEXLeAQ8DQG6J/p3NTaBRF1R7TTfmSiC4GGDlrKfvd77iYwG/vUrcGSg+C4+Hngm5UOpTWE5VMRNb06pRv2DLQ8sKTt2D7mcHJPlJk62vGqHwIDAQABoyowKDAVBgNVHREEDjAMggpnaXRodWIuY29tMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBACKEi4NBtu4V28s9kkj4dFX7V/26Gx3VYf0FLN0xk8dKyhPd03Dl9bcMj0P9w/7CWcCTO+6o5pvnDehoOPyb7Xg2FZZi7SbrqlIJ1gbFtMoCyXRWdMwi8mdPU12rD5yGkicnwm7CNCoCyXQgurWD6cHoknErbq8DyjWyi70FIlnUF/gDhS6oc7w6Ra7ScsaH/qCQw6KiwHlr8IxIhANHqckNluvfA9bI8JcYdhC4QWHAPZaBJNkRr9+IhH+lnvT/AOu3xefI04cxHPfNjGTeW/aySCdqI3qf5QehU3WscXVQMs1fX/xJxhQI88uPeZwfbe+j21hsHeSOojVZhyVgel0="
        // Public, nonproduction fixture key; trusted ONLY by trustedFactory below.
        private const val KEY = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC6inWJAZR55tXmMTEnRAxDw3y2I8ivQdQYpOnbNBeP6b9kYW9znmwDcDl9NtxSB8tv+qwh/Ei8rn5KKZThxmTdLkkQwetc8caLoywdN9mKeeaIWjjbJ9Uz+msJMm17nZXX8Ua+NdneHNwSUzOHnN+HmVdfzUNb4Yi8pwEgB3CwbndpBm7wMGeAP+E/VbsalN2iZDHxjKjMSn8zXbffeIj3cAnJOWFseEZWxUjmroh8oRct4BDwNAbon+nc1NoFEXVHtNN+ZKILgYYOWsp+93vuJjAb+9StwZKD4Lj4eeCblQ6lNYTlUxE1vTqlG/YMtDywpO3YPuZwck+UmTra8aofAgMBAAECggEANdE3aqEBkI/H20MK7syjizNNehDl16Yyxi9h5qNnPtZNqOyxZlZozC8m7tiShLoJ99MGsUFjTMg82DGZ6e8+b09otgR0XlrEkMmxMvbHdLuJhoIdECE0Uewn0D3ztyu2LNhHtB2+LuX9me3WGoRoOutC+XkzO0FcnSzDVtW+ra+a93DFm4+Ph0lS2T29ThJDmZNCqFUD6ZY+zmhllNJnXv4APO12TJpQ+oSRwOLAZA2oZ2bsMOLi4N9kC24b5NbmwUWUB4XW37skJtWSAtF3vWqnBJPIj4+HT1DEKlrvzvibiEcqdtM7Brrb3ttdJvHb6ya6v85qBsfgq0f9OIOmNQKBgQDella5Fnjed0kWT4sl/MZISJOX05OuLu5RxmfbS6ib3Tf7nyEwAdV6/ppx7Q6sMZF0iwBG4Symtp6gIYcsf/wpVAdhlTs3O/WraxvJoBwtJvVAyc9VyEeun5F5Yv16EKWWA9F0ej2/jvlKjz33ic67s8XHrLvL0xskR/FSbu7tSwKBgQDWiuqe2VQqvZPZqrmCKCMB3AAAQjIIEljLQu5EHJwZypE14kHnzQUVfVAFyDfoD8+l0TWDlnGvZEfbh0u1zonNvXlXKzB+Ob50AEYQ/2m1rj03VcO1+kPVySJyMziNKK4AG/ZSiEPnadoumgKvtqNPg5GB8ppcSSqF4kzY584V/QKBgG18LXQlJZbnvb+HqL4qs61iZZbMr1uCIh9/JB6t/GWOTrcp8r0Waddx3K4lGI6CYzWcGarDn57xPN0vILo2yeXaOzc4nEPy7kg/CxAF/VYIT6Jqod1kAj5Wpsu6cUvVXF2Jy0Erz6ulu+F8y9IyqsmRB7vLryP21ublrEIL5uI5AoGBALt2nPX6Lpo+Fp++luQNEDHCu1l+fdshtOa+8BUh7qB2qRWtQys5sPSLD85NmdQzZJyeRqVZYrL/6+39tYECHNVid1Fckr3o1OrlhlO56fNvcVwVm7I6IOYAHxIsgYCOiCPeSwjounTNwHCx8CD7dI25B/7FLm3vHLHqAH4TZrc9AoGBALSf7g3xNuV+KYPlIiD1DAPCxHD7wnzf/a+nRACvuaxM5B8ZPZSjkGCQDMuCQo6gUeTMrD+v1blwfQ0mMIrEUrinZfy/Mf3F0RMg2QhuP92cwktPUBQUtlbojfw9pnECaQxcWBCmuo8c55/UkLZ42hqbUR5cKYEeaGulqo0WGLX5"
        private val certificate = CertificateFactory.getInstance("X.509")
            .generateCertificate(Base64.getDecoder().decode(CERT).inputStream())
        private val serverContext: SSLContext by lazy {
            val key = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(Base64.getDecoder().decode(KEY)))
            val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                setKeyEntry("fixture", key, "fixture".toCharArray(), arrayOf(certificate))
            }
            val km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
                init(store, "fixture".toCharArray())
            }
            SSLContext.getInstance("TLS").apply { init(km.keyManagers, null, null) }
        }
        val trustedFactory by lazy {
            val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                setCertificateEntry("fixture", certificate)
            }
            val tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
            SSLContext.getInstance("TLS").apply { init(null, tm.trustManagers, null) }.socketFactory
        }
        private fun read(input: DataInputStream, size: Int): ByteArray = ByteArray(size).also { input.readFully(it) }

        fun answer(query: ByteArray): ByteArray {
            val type = SmartDnsMessage.questionType(query)
            val address = if (type == 28) byteArrayOf(0x20, 0x01, 0x0d, 0xb8.toByte()) + ByteArray(11) + byteArrayOf(2)
                else byteArrayOf(192.toByte(), 0, 2, 1)
            val response = SmartDnsMessage.nodataResponse(query)
            response[7] = 1
            return response + byteArrayOf(0xc0.toByte(), 12, 0, type.toByte(), 0, 1, 0, 0, 0, 60, 0, address.size.toByte()) + address
        }
    }
}
