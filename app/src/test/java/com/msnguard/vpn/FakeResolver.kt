package com.msnguard.vpn

import java.io.ByteArrayOutputStream

/**
 * 3.4.62: a fake resolver for the scan's unit tests. Answers on the wire the
 * way a real resolver does (question echoed, then records), and each of the
 * six checks can be broken on its own.
 */
internal class FakeResolver(
    val alive: Boolean = true,
    val ns: Boolean = true,
    val txt: Boolean = true,
    val rnd: Boolean = true,
    val realism: Boolean = true,
    val edns: Boolean = true,
    val nxd: Boolean = true,
    /** A non-existent name answers NOERROR with a forged address. */
    val hijack: Boolean = false,
) : SlipNetProbe.DnsTransport {

    /** Every query this resolver saw, as `name/qtype` (+ `/edns`). */
    val queries = ArrayList<String>()

    override fun query(query: ByteArray): ByteArray? {
        if (query.size < 17) return null
        val id = ((query[0].toInt() and 0xFF) shl 8) or (query[1].toInt() and 0xFF)
        val arCount = ((query[10].toInt() and 0xFF) shl 8) or (query[11].toInt() and 0xFF)
        val hasEdns = arCount == 1
        val (labels, end) = readName(query, 12)
        val qtype = ((query[end].toInt() and 0xFF) shl 8) or (query[end + 1].toInt() and 0xFF)
        val name = labels.joinToString(".")
        synchronized(queries) { queries.add("$name/$qtype" + if (hasEdns) "/edns" else "") }
        if (!alive) return null

        // The NS query is FOR the parent zone (example.com), so the name
        // server it names lives IN that zone: ns1.<zone>.
        val zoneName = labels.joinToString(".")
        var rcode = 0
        var answers = ByteArray(0)
        var authority = ByteArray(0)
        var anCount = 0
        var nsCount = 0

        when {
            name.endsWith(".invalid") -> {
                when {
                    hijack -> {
                        answers = rr(name, 1, byteArrayOf(10, 10, 34, 34))
                        anCount = 1
                    }
                    nxd -> rcode = 3
                    else -> rcode = 0
                }
            }
            qtype == QTYPE_NS ->
                if (!ns) {
                    rcode = 5 // REFUSED
                } else {
                    authority = rr(name, QTYPE_NS, nameWire("ns1.$zoneName"))
                    nsCount = 1
                }
            qtype == QTYPE_TXT -> {
                // The tunnel-realism probe is the long name that ends in the
                // tunnel domain ("t.example.com" is THREE labels) and whose
                // labels before it are all base32.
                val payloadLabels = labels.dropLast(3)
                val longBase32 = name.length > 100 && payloadLabels.isNotEmpty() &&
                    payloadLabels.all { l -> l.isNotEmpty() && l.all { it in 'A'..'Z' || it in '2'..'7' } }
                if (longBase32 && !realism) return null
                if (!longBase32 && !txt) return null
                answers = rr(name, QTYPE_TXT, byteArrayOf(5) + "hello".toByteArray())
                anCount = 1
            }
            qtype == QTYPE_A -> {
                // The nested random name: two random labels UNDER the tunnel
                // domain (a.b.t.example.com), which is what proves delegation.
                if (labels.size == 5 && !rnd) return null
                answers = rr(name, QTYPE_A, byteArrayOf(192.toByte(), 0, 2, 1))
                anCount = 1
            }
        }

        val echoOpt = hasEdns && edns
        val out = ByteArrayOutputStream()
        val flags = 0x8180 or rcode
        out.write((id ushr 8) and 0xFF); out.write(id and 0xFF)
        out.write((flags ushr 8) and 0xFF); out.write(flags and 0xFF)
        out.write(0); out.write(1) // QDCOUNT
        out.write((anCount ushr 8) and 0xFF); out.write(anCount and 0xFF)
        out.write((nsCount ushr 8) and 0xFF); out.write(nsCount and 0xFF)
        out.write(0); out.write(if (echoOpt) 1 else 0) // ARCOUNT (high, low)
        out.write(query, 12, end + 4 - 12) // the question, echoed
        out.write(answers)
        out.write(authority)
        if (echoOpt) {
            out.write(0) // root name
            out.write(0); out.write(0x29) // TYPE OPT
            out.write((1232 ushr 8) and 0xFF); out.write(1232 and 0xFF) // payload size
            out.write(0); out.write(0); out.write(0); out.write(0); out.write(0); out.write(0)
        }
        return out.toByteArray()
    }

    private fun nameWire(name: String): ByteArray {
        val out = ByteArrayOutputStream()
        for (label in name.split(".")) {
            val b = label.toByteArray(Charsets.US_ASCII)
            out.write(b.size); out.write(b, 0, b.size)
        }
        out.write(0)
        return out.toByteArray()
    }

    private fun rr(name: String, type: Int, data: ByteArray): ByteArray = nameWire(name) + byteArrayOf(
        (type ushr 8).toByte(), type.toByte(),
        0, 1, // class IN
        0, 0, 0, 60, // TTL
        (data.size ushr 8).toByte(), data.size.toByte(),
    ) + data

    /** A wire name's labels, and the offset just after it. */
    private fun readName(data: ByteArray, start: Int): Pair<List<String>, Int> {
        val labels = ArrayList<String>()
        var off = start
        while (off < data.size) {
            val n = data[off].toInt() and 0xFF
            if (n == 0) return labels to off + 1
            if ((n and 0xC0) == 0xC0) return labels to off + 2
            labels.add(String(data, off + 1, n, Charsets.US_ASCII))
            off += 1 + n
        }
        return labels to off
    }

    private companion object {
        const val QTYPE_A = 1
        const val QTYPE_NS = 2
        const val QTYPE_TXT = 16
    }
}
