package com.msnguard.vpn

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The SHARD real delay test, value for value against the reference:
 *
 *   * patterniha/AndroidLibXrayLite, libv2ray_utils.go, measureInstDelay:
 *     delayProbeTimeout 12 s, tls.Config HandshakeTimeout 6 s, two attempts,
 *     HTTP 200/204 with io.Copy(io.Discard, resp.Body), duration measured from
 *     before client.Do to after the body read, min of the successful attempts;
 *   * PattNG V2rayNG, AppConfig.DELAY_TEST_URL (https://www.gstatic.com/generate_204),
 *     SettingsManager realPingConcurrency default 16, RealPingWorkerService.
 *
 * Every number below is a constant of ShardRealDelayTester / ShardProbe, so this
 * fails the moment one of them drifts from the reference. It also pins that no
 * extra condition was put back on health (web gate, site-specific rule, TCP-only
 * phase) and that the failed start stays for the user to retry.
 */
class ShardRealDelayParityTest {

    private fun source(path: String): String =
        listOf(File(path), File("app/$path")).first { it.isFile }.readText()

    private fun configSource(): String =
        source("src/main/java/com/msnguard/vpn/ShardConfigs.kt")

    private fun testerSource(): String =
        source("src/main/java/com/msnguard/vpn/ShardRealDelayTester.kt")

    private fun managerSource(): String =
        source("src/main/java/com/msnguard/vpn/ShardManager.kt")

    private fun serviceSource(): String =
        source("src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt")

    @Test
    fun destinationIsTheReferenceDefaultUrl() {
        assertEquals("https://www.gstatic.com/generate_204", ShardRealDelayTester.DELAY_TEST_URL)
        assertEquals(ShardProbe.PROBE_URL, ShardRealDelayTester.DELAY_TEST_URL)
        // The probe requests that same URL: no other host, no other path.
        val probe = source("src/main/java/com/msnguard/vpn/ShardProbe.kt")
        assertTrue(probe.contains("const val HOST = \"www.gstatic.com\""))
        assertTrue(probe.contains("const val PATH = \"/generate_204\""))
        assertTrue(probe.contains("const val PORT = 443"))
    }

    @Test
    fun budgetsAttemptsConcurrencyAndTlsMatchTheReference() {
        assertEquals(12_000, ShardRealDelayTester.TIMEOUT_MS)
        assertEquals(2, ShardRealDelayTester.ATTEMPTS)
        assertEquals(16, ShardRealDelayTester.CONCURRENCY)
        assertEquals(6_000, ShardProbe.TLS_HANDSHAKE_TIMEOUT_MS)
    }

    @Test
    fun healthCriterionIs200or204WithBodyReadAndNothingElse() {
        val probe = source("src/main/java/com/msnguard/vpn/ShardProbe.kt")
        // 200 or 204 only, then the whole body by HTTP/1.1 framing.
        assertTrue(probe.contains("if (code != 200 && code != 204)"))
        assertTrue(probe.contains("readBody(sslIn, code, headers)"))
        assertTrue(probe.contains("if (code == 204 || code == 304) return"))
        // The delay test runs the probe twice and keeps the faster success.
        val tester = testerSource()
        assertTrue(tester.contains("for (attempt in 0 until ATTEMPTS)"))
        assertTrue(tester.contains("ShardProbe.timed(port, deadline)"))
        assertTrue(tester.contains("if (best < 0 || probe.ms < best) best = probe.ms"))
        // It must not consult anything else for health.
        assertFalse(tester.contains("ShardWebProbe"))
        assertFalse(tester.contains("robots.txt"))
        assertFalse(tester.contains("github.com"))
    }

    @Test
    fun webGateIsDeletedAndNoSiteRuleRemains() {
        val gate = File("src/main/java/com/msnguard/vpn/ShardWebProbe.kt")
        val gateFromRoot = File("app/src/main/java/com/msnguard/vpn/ShardWebProbe.kt")
        assertFalse(gate.isFile || gateFromRoot.isFile)
        val config = configSource()
        // The github.com rule lived only inside browserProxyRules; the stale
        // comment naming github elsewhere in the file is not a routing rule.
        val rulesFn = config.substringAfter("private fun browserProxyRules")
            .substringBefore("\n    }\n", missingDelimiterValue = "")
        assertFalse(rulesFn.contains("github.com"))
        assertFalse(rulesFn.contains("put(\"domain\""))
        assertFalse(config.contains("full:github.com"))
        assertFalse(config.contains("ShardWebProbe"))
        // The DNS-over-TCP rule that makes in-tunnel name resolution work stays.
        assertTrue(config.contains("put(\"port\", 53)"))
        for (path in listOf(
            "src/main/java/com/msnguard/vpn/ShardManager.kt",
            "src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt",
            "src/main/java/com/msnguard/vpn/ShardProbe.kt",
        )) {
            assertFalse("$path must not reference the web gate", source(path).contains("ShardWebProbe"))
        }
    }

    @Test
    fun everyHealthyConfigLogsItsFamilyAndCountsAreExplicit() {
        val manager = managerSource()
        assertTrue(manager.contains("ip=\${addressFamily(node)}"))
        assertTrue(manager.contains("ip=\${addressFamily(r.node)}"))
        assertTrue(manager.contains("\${ordered.size}/\$total healthy"))
        assertTrue(manager.contains("fastest \${it.delayMs} ms"))
        // The family is read from the node address (v4 literal, v6 literal, domain).
        assertTrue(manager.contains("node.address.contains(':') -> \"IPv6\""))
        assertTrue(manager.contains("isPureIpAddress(node.address) -> \"IPv4\""))
    }

    @Test
    fun fallingConfigGoesToNextHealthyWithoutAnySiteCheck() {
        val manager = managerSource()
        // rotation: next healthy in the queue, no web check between them
        assertTrue(manager.contains("rotating to next healthy config (\${queueIndex + 1}/\${healthyQueue.size})"))
        assertTrue(manager.contains("remaining healthy \${healthyQueue.size - queueIndex}"))
        // the connected path has no website gate after connectOne
        assertFalse(manager.contains("website check failed"))
        assertFalse(manager.contains("website health failed"))
        assertFalse(manager.contains("ShardWebProbe"))
        // live health check is the same reference request again
        assertTrue(manager.contains("ShardProbe.checkDetailed(listenPort, PROBE_TIMEOUT_MS)"))
    }

    @Test
    fun failedStartIsTerminalAndNeverRetriedAutomatically() {
        val manager = managerSource()
        assertTrue(manager.contains("var lastFailureTerminal: Boolean = false"))
        // set true on each of the three failed-start roads
        assertTrue(manager.contains("lastFailureTerminal = true"))
        assertTrue(manager.contains("every healthy config failed (\${healthyQueue.size} tried)"))
        assertTrue(manager.contains("connection stopped, no automatic retry"))

        val service = serviceSource()
        // start failure passes the terminal flag to failAndStop, which honours it
        assertTrue(service.contains("failAndStop(e.message ?: \"SHARD start failed\", allowAutoReconnect = !terminal)"))
        assertTrue(service.contains("failAndStop(detail, allowAutoReconnect = false)"))
        assertTrue(service.contains("val mayRetry = allowAutoReconnect && willAutoReconnect()"))
        assertTrue(service.contains("if (!(sealing && mayRetry)) {"))
        assertTrue(service.contains("if (mayRetry) {"))
    }

    @Test
    fun subscriptionIsAlwaysFreshWithNoCacheNo304NoPreviousList() {
        val sub = source("src/main/java/com/msnguard/vpn/ShardSubscription.kt")
        assertFalse(sub.contains("If-None-Match"))
        assertFalse(sub.contains("If-Modified-Since"))
        assertFalse(sub.contains("cacheDir"))
        assertFalse(sub.contains("ETag"))
        assertTrue(sub.contains("setRequestProperty(\"Cache-Control\", \"no-cache, no-store, max-age=0\")"))
        assertTrue(sub.contains("connection must stop, no previous list"))
        // The manager never keeps a previous list as a fallback, and its failure
        // line says out loud that there is no automatic retry.
        val manager = managerSource()
        assertTrue(manager.contains("no previous list, no automatic retry"))
        assertTrue(manager.contains("healthyQueue = emptyList()"))
        assertTrue(manager.contains("subscription update failed"))
        assertFalse(manager.contains("previous list as fallback") && !manager.contains("never a fallback"))
    }
}
