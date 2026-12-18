package com.msnguard.vpn

import java.io.File
import org.junit.Assert.assertTrue
import org.junit.Assert.assertEquals
import org.junit.Test

class HevConfigTest {
    private fun source(name: String): String {
        val path = "src/main/java/com/msnguard/vpn/$name.kt"
        return listOf(File(path), File("app/$path")).first { it.isFile }.readText()
    }

    private val hev = source("HevEngine")
    private val service = source("MsnGuardVpnService")
    private val manager = source("TunEngine")

    // start() builds the YAML inline after acquiring an Android fd. Read the entire
    // template, not just selected keys. Reject unknown statements or substitutions.
    private val rejectLine = "if (rejectUdp443) appendLine(\"  reject-udp443: true\")"

    private fun template(strict: Boolean, chain: Boolean, reject: Boolean = false): String {
        val constants = Regex("private const val ([A-Z_]+) = ([0-9]+)")
            .findAll(hev).associate { it.groupValues[1] to it.groupValues[2] }
        val body = hev.substringAfter("val yaml = buildString {").substringBefore("\n        }")
        val lines = body.lineSequence().map { it.trim() }
            .filterNot { it.isEmpty() || it.startsWith("//") }
            .filter { reject || it != rejectLine }
            .map { if (it == rejectLine) "appendLine(\"  reject-udp443: true\")" else it }
            .toList()
        val start = lines.indexOf("if (chainTuning) {")
        val otherwise = lines.indexOf("} else {")
        val end = lines.indexOf("}")
        check(start >= 0 && start < otherwise && otherwise < end)
        val branch = if (chain) lines.subList(start + 1, otherwise) else lines.subList(otherwise + 1, end)
        val cache = if (chain) "CHAIN_MAPDNS_CACHE_SIZE" else "DEFAULT_MAPDNS_CACHE_SIZE"
        return (lines.take(start) + branch + lines.drop(end + 1)).joinToString("\n", postfix = "\n") { line ->
            check(line.startsWith("appendLine(\"") && line.endsWith("\")")) { line }
            line.removePrefix("appendLine(\"").removeSuffix("\")")
                .replace("\\\"", "\"")
                .replace("\$mtu", "1280").replace("\$socksPort", "1080")
                .replace("\${if (strictSocks) \"tcp\" else \"udp\"}", if (strict) "tcp" else "udp")
                .replace("\${if (chainTuning) CHAIN_MAPDNS_CACHE_SIZE else DEFAULT_MAPDNS_CACHE_SIZE}", constants.getValue(cache))
                .replace(Regex("""[$]([A-Z_]+)""")) { constants.getValue(it.groupValues[1]) }
        }
    }

    private fun checkConfig(strict: Boolean, chain: Boolean, udp: String, misc: String, cache: Int, reject: Boolean = false) {
        val expected = """
            tunnel:
              name: tun0
              mtu: 1280
              ipv4: 198.18.0.1/32
              ipv6: "fd00::1/64"
              multi-queue: false
        """.trimIndent() + "\n" + (if (reject) "  reject-udp443: true\n" else "") + """
            socks5:
              address: 127.0.0.1
              port: 1080
              udp: $udp
            misc:
        """.trimIndent() + "\n" + misc.prependIndent("  ") + "\n" + listOf(
            "  connect-timeout: 5000",
            "  read-write-timeout: 60000",
            "  log-file: stderr",
            "  log-level: warn",
            "mapdns:",
            "  address: 198.18.0.2",
            "  port: 53",
            "  network: 100.64.0.0",
            "  netmask: 255.192.0.0",
            "  cache-size: $cache"
        ).joinToString("\n", postfix = "\n")
        assertEquals(expected, template(strict, chain, reject))
    }

    @Test fun mainAndRetry() {
        assertTrue(manager.contains("psiphon: Boolean = false"))
        assertTrue(manager.contains("!psiphon -> engine.start(fd, socksPort, mtu, dnsOnly)"))
        for (mtu in listOf("warpMtu", "mtu")) {
            assertTrue(service.contains("TunEngineManager.start(this, tun!!, socksForEngine, mtu = $mtu)"))
            checkConfig(false, false, "udp", "task-stack-size: 81920", 10000)
        }
    }

    @Test fun standaloneAndChainedPsiphon() {
        val call = "TunEngineManager.start(this, tunFd, enginePort, mtu = currentTunMtu, psiphon = true)"
        assertTrue(service.contains(call))
        assertTrue(service.substringBefore(call).contains("HevEngine.chainTuning = chainMode"))
        assertTrue(manager.contains("engine === HevEngine -> HevEngine.startPsiphon(fd, socksPort, mtu)"))
        checkConfig(true, false, "tcp", "task-stack-size: 81920", 10000)
        checkConfig(true, true, "tcp", "tcp-buffer-size: 262144\ntask-stack-size: 262144", 32000)
    }

    @Test fun shardOnlyRejectUdp443Line() {
        val call = hev.substringAfter("fun startShard(").substringBefore("override fun start(")
        assertTrue(call.contains("rejectUdp443 = true"))
        assertTrue(hev.contains("rejectUdp443: Boolean = false"))
        checkConfig(false, false, "udp", "task-stack-size: 81920", 10000, reject = true)
    }

    @Test fun defaultsAfterTeardown() {
        assertTrue(hev.contains("var chainTuning: Boolean = false"))
        assertTrue(hev.substringAfter("fun startPsiphon(").substringBefore("override fun start(")
            .substringAfter("finally {").contains("strictSocks = false"))
        assertEquals(listOf("HevEngine.chainTuning = chainMode", "HevEngine.chainTuning = false"),
            service.lineSequence().map { it.trim() }.filter { it.startsWith("HevEngine.chainTuning =") }.toList())
        checkConfig(false, false, "udp", "task-stack-size: 81920", 10000)
    }
}
