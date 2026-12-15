package com.msnguard.vpn

import com.msnguard.vpn.HevEngine.Profile
import org.junit.Assert.assertEquals
import org.junit.Test

class HevConfigTest {
    private fun checkConfig(profile: Profile, udp: String, misc: String, cache: Int) {
        val expected = """
            tunnel:
              name: tun0
              mtu: 1280
              ipv4: 198.18.0.1/32
              ipv6: "fd00::1/64"
              multi-queue: false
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
        assertEquals(expected, HevEngine.configYaml(1080, 1280, profile))
    }

    private val tuned = """
        tcp-buffer-size: 262144
        task-stack-size: 262144
        max-session-count: 4096
    """.trimIndent()

    @Test fun mainAndRetry() = checkConfig(Profile.MAIN, "udp", tuned, 32768)

    @Test fun standaloneAndChainedPsiphon() = checkConfig(Profile.PSIPHON, "tcp", tuned, 32768)

    @Test fun defaultsAfterEachTunedStart() {
        for (previous in listOf(Profile.PSIPHON, Profile.MAIN)) {
            HevEngine.configYaml(1080, 1280, previous)
            checkConfig(Profile.DEFAULT, "udp", "task-stack-size: 81920", 10000)
        }
    }
}
