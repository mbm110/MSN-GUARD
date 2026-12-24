package com.msnguard.vpn

import android.content.ContextWrapper
import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.lang.reflect.Proxy

/** Exercises the real generator and JSON objects, not a source-text mirror of its rules. */
class ShardBrowserRoutingTest {
    @get:Rule val files = TemporaryFolder()

    // The generator only reads preferences/cache here. No Android runtime or network is needed.
    private val preferences = Proxy.newProxyInstance(
        SharedPreferences::class.java.classLoader,
        arrayOf(SharedPreferences::class.java),
    ) { _, method, args ->
        when (method.name) {
            "getString", "getStringSet", "getInt", "getLong", "getFloat", "getBoolean" -> args!![1]
            "contains" -> false
            "getAll" -> emptyMap<String, Any>()
            else -> error("Unexpected preferences operation: ${method.name}")
        }
    } as SharedPreferences

    private val context = object : ContextWrapper(null) {
        override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = preferences
        override fun getFilesDir(): File = files.root
    }

    private val node: ShardNode
        get() = ShardConfigs.parseCounted(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
                "?encryption=none&security=tls&type=ws&host=example.com&path=%2Fws&sni=example.com#test",
        ).first.single()

    private fun profile() = SmartSplit.FragmentProfile(
        key = "test", name = "test", masks = JSONArray(),
        probeBudgetMs = ShardProbe.TLS_HANDSHAKE_TIMEOUT_MS,
    )

    private fun config(
        browserDnsTcp: Boolean = false,
        split: Boolean = false,
        dialViaPort: Int? = null,
        reverseChain: Boolean = false,
        reverseUdp: Boolean = false,
    ) = JSONObject(ShardConfigs.tunnelConfig(
        context, node, "127.0.0.1", 1080, "warning",
        smartSplit = if (split) profile() else null,
        dialViaPort = dialViaPort,
        reverseChain = reverseChain,
        reverseUdp = reverseUdp,
        browserDnsTcp = browserDnsTcp,
    ))

    // Android's JSONObject lacks keySet()/similar(), even when a JVM JSON jar
    // supplies them at runtime. Keep comparisons on the shared Android API.
    private fun JSONObject.keySet(): Set<String> = keys().asSequence().toSet()
    private fun JSONObject.similar(other: JSONObject): Boolean = jsonSame(this, other)
    private fun JSONArray.similar(other: JSONArray): Boolean = jsonSame(this, other)
    private fun jsonSame(a: Any?, b: Any?): Boolean = when {
        a is JSONObject && b is JSONObject -> a.keySet() == b.keySet() &&
            a.keySet().all { jsonSame(a.get(it), b.get(it)) }
        a is JSONArray && b is JSONArray -> a.length() == b.length() &&
            (0 until a.length()).all { jsonSame(a.get(it), b.get(it)) }
        else -> a == b
    }

    private fun JSONArray.objects(): List<JSONObject> = (0 until length()).map { getJSONObject(it) }
    private fun JSONArray.strings(): List<String> = (0 until length()).map { getString(it) }
    private fun rules(config: JSONObject) = config.getJSONObject("routing").getJSONArray("rules").objects()

    private fun assertBrowserPrefix(config: JSONObject) {
        val rules = rules(config)
        val dns = rules[0]
        assertEquals(setOf("type", "network", "ip", "port", "outboundTag"), dns.keySet())
        assertEquals("field", dns.getString("type"))
        assertEquals("tcp", dns.getString("network"))
        assertEquals(53, dns.getInt("port"))
        assertEquals(listOf("1.1.1.1", "8.8.8.8"), dns.getJSONArray("ip").strings())
        assertEquals("proxy", dns.getString("outboundTag"))
        // Exactly one rule is prefixed: plaintext DNS over TCP. The web gate and
        // its github.com rule are gone, so no rule names a site here.
        assertFalse(rules.any { it.has("domain") && it.getJSONArray("domain").strings().contains("full:github.com") })
        assertTrue(rules.indexOfFirst { it.optString("outboundTag") == "dns-out" } > 0)
    }

    @Test fun plainBrowserOptInPrecedesDnsAndRetainsFakeDnsReverseMapping() {
        val before = config()
        val after = config(browserDnsTcp = true)
        assertBrowserPrefix(after)
        assertEquals(2, rules(after).size)
        assertTrue(rules(before).single().similar(rules(after).last()))
        for (key in listOf("fakedns", "dns", "inbounds", "outbounds", "policy")) {
            assertTrue("$key must not change", JSONObject().put(key, before.get(key))
                .similar(JSONObject().put(key, after.get(key))))
        }
        assertEquals("198.18.0.0/16", after.getJSONArray("fakedns").getJSONObject(0).getString("ipPool"))
        assertEquals("fakedns", after.getJSONObject("dns").getJSONArray("servers")
            .getJSONObject(0).getString("address"))
        assertTrue(after.getJSONArray("inbounds").getJSONObject(0).getJSONObject("sniffing")
            .getJSONArray("destOverride").strings().contains("fakedns"))
        // UDP/53 and non-bootstrap TCP/53 still reach the unchanged DNS catch-all.
        assertEquals(setOf("type", "port", "outboundTag"), rules(after).last().keySet())
    }

    @Test fun smartSplitBrowserOptInPrecedesEveryDirectRuleAndKeepsRuleTail() {
        val before = config(split = true)
        val after = config(browserDnsTcp = true, split = true)
        assertBrowserPrefix(after)
        val tail = rules(after).drop(1)
        assertEquals(rules(before).size, tail.size)
        rules(before).zip(tail).forEach { (old, new) -> assertTrue(old.similar(new)) }
        assertTrue(before.getJSONObject("dns").similar(after.getJSONObject("dns")))
        assertTrue(before.getJSONArray("inbounds").similar(after.getJSONArray("inbounds")))
        val outbounds = after.getJSONArray("outbounds").objects()
        assertEquals("outbound tags must be unique", outbounds.size, outbounds.map { it.getString("tag") }.toSet().size)
        val dns = outbounds.single { it.getString("tag") == "dns-out" }.getJSONObject("settings")
        assertEquals("drop", dns.getString("nonIPQuery"))
        assertEquals(1, dns.getInt("userLevel"))
    }

    @Test fun defaultParameterAndExplicitFalseRemainIdentical() {
        for (split in listOf(false, true)) {
            val omitted = JSONObject(ShardConfigs.tunnelConfig(
                context, node, "127.0.0.1", 1080, "warning", smartSplit = if (split) profile() else null,
            ))
            assertTrue(omitted.similar(config(browserDnsTcp = false, split = split)))
            assertFalse(rules(omitted).any { it.has("domain") && it.getJSONArray("domain").strings().contains("full:github.com") })
            assertFalse(rules(omitted).any { it.optJSONArray("ip")?.strings() == listOf("1.1.1.1", "8.8.8.8") })
        }
        assertEquals(1, rules(config()).size)
        assertEquals("dns-out", rules(config()).single().getString("outboundTag"))
    }

    @Test fun sharedExitDialerReverseChainAndReverseUdpKeepTheirDefaults() {
        for (reverseChain in listOf(false, true)) {
            for (reverseUdp in listOf(false, true)) {
                val omitted = JSONObject(ShardConfigs.tunnelConfig(
                    context, node, "127.0.0.1", 1080, "warning",
                    dialViaPort = 1081, reverseChain = reverseChain, reverseUdp = reverseUdp,
                ))
                val explicit = config(dialViaPort = 1081, reverseChain = reverseChain, reverseUdp = reverseUdp)
                assertTrue(omitted.similar(explicit))
                val outbounds = explicit.getJSONArray("outbounds").objects()
                assertEquals("proxy", outbounds.first().getString("tag"))
                assertEquals(!reverseChain, outbounds.any { it.getString("tag") == "warp-upstream" })
                // 3.5.52: mux is the config's own (PattNG CoreOutboundBuilder.kt:131),
                // never the reverse-chain flag; this node carries no mux.
                assertFalse(outbounds.first().getJSONObject("settings").has("multiplex"))
                if (reverseChain) {
                    assertFalse(explicit.has("fakedns"))
                    assertEquals("mixed", explicit.getJSONArray("inbounds").getJSONObject(0).getString("protocol"))
                    assertEquals(1, rules(explicit).size)
                    assertEquals(listOf("in"), rules(explicit).single().getJSONArray("inboundTag").strings())
                    assertEquals("proxy", rules(explicit).single().getString("outboundTag"))
                }
            }
        }
    }
}
