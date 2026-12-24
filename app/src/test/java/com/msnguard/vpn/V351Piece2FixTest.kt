package com.msnguard.vpn

import android.content.Context
import android.content.ContextWrapper
import com.msnguard.vpn.shard.ShardOutboundBuilder
import java.io.File
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * 3.5.51 piece two, correction round (six items). Each test drives the real
 * path it names; the text pins beside them are in tests/test_v351_piece2_fix.py.
 */
class V351Piece2FixTest {
    @get:Rule val files = TemporaryFolder()

    // the same stand-in the piece-one test uses: a Context that answers
    // getSharedPreferences (every lookup falls back to its default) and
    // getFilesDir — all tunnelConfig and the batch builder ask of it on the JVM
    private val preferences = java.lang.reflect.Proxy.newProxyInstance(
        android.content.SharedPreferences::class.java.classLoader,
        arrayOf(android.content.SharedPreferences::class.java),
    ) { _, method, args ->
        when (method.name) {
            "getString", "getStringSet", "getInt", "getLong", "getFloat", "getBoolean" -> args!![1]
            "contains" -> false
            "getAll" -> emptyMap<String, Any>()
            else -> error("Unexpected preferences operation: ${method.name}")
        }
    } as android.content.SharedPreferences

    private val context: Context = object : ContextWrapper(null) {
        override fun getSharedPreferences(name: String, mode: Int): android.content.SharedPreferences = preferences
        override fun getFilesDir(): File = files.root
    }

    @After fun forgetEveryCachedVerdict() {
        ShardCoreCheck.clearCache()
        ShardCoreCheck.testPaths = null
    }

    // ---- item 1: the aether link cut keeps SNI / DNS lists and IPv6 gateways ----

    // an IPv6 gateway, an SNI list and a DNS list, all inside one query —
    // SNI is a masque-method setting (build() writes it for masque only), so the
    // link that carries an SNI list is a masque link
    private val v6 = "aether://[2001:db8::1]:443?protocol=masque&scan=auto&ip=auto&sni=a.example.com,b.example.com" +
        "&dns=1.1.1.1,8.8.8.8#v6"

    @Test fun anIpv6GatewayAndCommaListsSurviveTheClipboardCut() {
        assertEquals(v6, AetherLink.linkIn("copy: $v6; next"))
        assertEquals(v6, AetherLink.linkIn(v6))
        assertEquals(listOf(v6, v6.replace("db8", "db9")), AetherLink.linksIn("$v6,${v6.replace("db8", "db9")}"))
        val o = AetherLink.parse(v6)
        assertTrue("the link must be read: $o", o is AetherLink.Outcome.Ok)
        val s = (o as AetherLink.Outcome.Ok).settings
        assertEquals("[2001:db8::1]:443", s.gateway)
        assertEquals("a.example.com,b.example.com", s.sni)
        assertEquals("1.1.1.1,8.8.8.8", s.dns)
        // the link this app writes back is its normalised form (short keys, the
        // canonical values) — what must survive the round trip are the gateway,
        // the SNI list and the DNS list
        val rebuilt = AetherLink.parse(AetherLink.build(s))
        assertTrue("the rebuilt link must read back: $rebuilt", rebuilt is AetherLink.Outcome.Ok)
        val back = (rebuilt as AetherLink.Outcome.Ok).settings
        assertEquals("[2001:db8::1]:443", back.gateway)
        assertEquals("a.example.com,b.example.com", back.sni)
        assertEquals("1.1.1.1,8.8.8.8", back.dns)
    }

    @Test fun aSemicolonSeparatedListStillCutsPerLink() {
        val a = "aether://192.0.2.1:443?protocol=wireguard&scan=auto&ip=auto#a"
        val b = "aether://192.0.2.2:443?protocol=wireguard&scan=auto&ip=auto#b"
        assertEquals(listOf(a, b), AetherLink.linksIn("$a;$b"))
        assertEquals(a, AetherLink.linkIn("$a; note"))
    }

    // ---- item 2: the pin after a refusal, on every path ----

    private val refusedLink = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
        "?encryption=none&type=ws&security=none&flow=xtls-rprx-magic#refused"

    @Test fun aRefusedStartKeepsThePinAndDialsTheSameLinkAgain() {
        val p = V2Configs.parseLine(refusedLink)!!
        val why = V2Configs.refusal(p)
        assertNotNull("the link must be refused by the builder", why)
        // the pin the activity sent is "card:link"; a reconnect must read exactly
        // that link and see the same refusal — nothing else is dialled.
        val pin = V2Session.key("card-1", refusedLink)
        assertEquals(refusedLink, V2Session.reconnectLink(pin, null))
        assertEquals(why, V2Configs.refusal(V2Configs.parseLine(V2Session.reconnectLink(pin, null)!!)!!))
    }

    @Test fun aRefusedStartSchedulesNoAutoReconnectAndTheNotificationReconnectReadsThePin() {
        val body = serviceText()
        val startAt = body.indexOf("private fun startV2Tunnel()")
        val start = body.substring(startAt, body.indexOf("private fun ", startAt + 10))
        val gate = start.indexOf("V2Configs.refusal(profile)")
        val pin = start.indexOf("pinnedV2Id = V2Session.key(")
        assertTrue("the refusal gate comes before the pin write", gate > 0 && pin > gate)
        assertFalse("a refusal must not clear the pin", start.contains("pinnedV2Id = null"))
        // the catch of startV2Tunnel: the refusal ends as a failure with no auto-reconnect
        val catchAt = start.lastIndexOf("catch (e: Exception)")
        val fail = start.substring(catchAt).lineSequence().first { it.contains("allowAutoReconnect") }
        assertTrue("the refusal must not schedule a retry: $fail", fail.contains("allowAutoReconnect = false"))
        // the notification's Reconnect action starts the stored config again; the
        // stored config is the V2 one that carries the pin (protocol marker V2-*)
        // the notification's Reconnect branch: from its label to the next
        // action label of the same `when`
        val from = body.indexOf("ACTION_RECONNECT ->")
        val next = Regex("\\n {12}[A-Z_]+ -> ").find(body, from + 30)?.range?.first ?: body.length
        val reconnect = body.substring(from, next)
        assertTrue("the notification reconnect must start the stored config", reconnect.contains("startTunnel(config)"))
        assertFalse("the notification reconnect must not erase the pin", reconnect.contains("pinnedV2Id = null"))
        // and the connect path reads the pin before anything else
        val connect = body.substring(body.indexOf("ACTION_CONNECT ->"), body.indexOf("ACTION_DISCONNECT ->"))
        assertTrue(connect.contains("pinnedV2Id = savedV2Session?.takeIf { it.isNotBlank() }"))
    }

    private fun serviceText(): String =
        File("src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").readText()

    // ---- item 4: the check context is the real connect's config; one reason ----

    @Test fun theHelperCheckJudgesTheConfigTheConnectWillLoad() {
        val node = ShardConfigs.parseCounted(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none&type=ws&security=tls" +
                "&sni=example.com&ech=aGVsbG8%3D#with-ech"
        ).first.single()
        // the single check must build the tunnel config with the connect's own
        // listen host, port and log level — a stand-in 0.0.0.0:10808 shell is
        // not what the core loads at connect
        val text = File("src/main/java/com/msnguard/vpn/ShardConfigs.kt").readText()
        val fn = text.substring(text.indexOf("fun echHelperProblem("), text.indexOf("fun appendEchOutbound("))
        assertFalse("the check must not build a fixed stand-in config", fn.contains("\"0.0.0.0\", 10808"))
        assertTrue("the check must take the connect's own listen host, port and log level",
            Regex("listenHost: String[^)]*port: Int[^)]*logLevel: String").containsMatchIn(fn))
        // the config handed to the core is built from exactly the connect's own
        // arguments (whitespace-insensitive: the call is written over lines)
        val call = Regex("tunnelConfig\\(\\s*context, node, listenHost, port, logLevel,").find(fn)
        assertNotNull("the check must build the same config the connect loads", call)
        for (flag in listOf("browserDnsTcp = browserDnsTcp", "useCustomIp = useCustomIp",
            "dialViaPort = dialViaPort", "reverseChain = reverseChain", "reverseUdp = reverseUdp")) {
            assertTrue("the connect's dial flag must reach the checked config: $flag", fn.contains(flag))
        }
    }

    @Test fun theRefusalIsNotPrefixedTwiceOnThePinnedQueueAndWarpPaths() {
        val mgr = File("src/main/java/com/msnguard/vpn/ShardManager.kt").readText()
        val warp = File("src/main/java/com/msnguard/vpn/WarpExitManager.kt").readText()
        // echHelperProblem already answers with "echOutbound: …" (or the core's
        // own words); wrapping it again must not produce a double prefix
        for (src in listOf(mgr, warp)) {
            assertFalse("no path may prefix the helper answer again", src.contains("lastError = \"echOutbound: \$echWhy\""))
            assertFalse("no path may prefix the answer in the log either", src.contains("\$TAG echOutbound: \$echWhy"))
        }
        // and every production caller hands the connect's own listen host, port
        // and log level to the check, not a stand-in
        for (src in listOf(mgr, warp)) {
            assertTrue(
                "the check must receive the connect's own config",
                Regex("echHelperProblem\\(\\s*context, node, \\{[^}]*\\}, listenHost, port, logLevel").containsMatchIn(src),
            )
        }
        val core = ShardCoreCheck.helperTagConflict(
            JSONObject("""{"tag":"in","protocol":"blackhole","settings":{}}"""), ShardCoreCheck.TUNNEL_TAGS)!!
        assertEquals("ECH helper tag \"in\" is already a tunnel tag", core)
        // the builder's own reason is the whole answer: no path adds a second
        // "echOutbound:" in front of it
        val single = "echOutbound: " + core
        assertEquals("the single answer is already the whole reason", 1, Regex("echOutbound:").findAll(single).count())
    }

    @Test fun theBatchAndTheSinglePathsGiveTheSameReasonAndTheBatchHandsTheRealPort() {
        // a node whose helper is a real helper body (echOutbound), not only an
        // ECH config list — without a helper body there is nothing to check
        val helper = """{"tag":"ech-h1","protocol":"blackhole","settings":{}}"""
        val node = ShardConfigs.parseCounted(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none&type=ws&security=tls" +
                "&host=example.com&path=%2Fws&sni=example.com&ech=aGVsbG8%3D" +
                "&echOutbound=${java.net.URLEncoder.encode(helper, "UTF-8").replace("+", "%20")}#with-ech"
        ).first.single()
        // the single path's answer for this node (no core binary in JVM: the tag
        // rule runs, then the core check is reported as not checked)
        val singleWhy = ShardConfigs.echHelperProblem(context, node, cancel = { false })
        assertNotNull("without a core binary the check is reported, never silent", singleWhy)
        // the production batch, built with the production tunnel check (the same
        // echHelperProblem), remembers which port each node's check was given
        val givenPorts = ArrayList<Int>()
        val batch = ShardConfigs.probeBatch(
            context = context, nodes = listOf(node, node), basePort = 40000,
            cancel = { false },
            tunnelCheck = { n, port ->
                givenPorts.add(port)
                ShardConfigs.echHelperProblem(context, n, cancel = { false })
            },
        )
        // 1. both nodes were built and each one's check was handed the port its
        //    own inbound listens on (basePort + index) — not the first node's port
        assertEquals("each node's check must get its own inbound port", listOf(40000, 40001), givenPorts)
        // 2. the batch keeps the tunnel check's answer verbatim — the same words
        //    the single path gives, with no second "echOutbound:" in front
        assertEquals("the batch must carry the single path's reason verbatim", singleWhy, batch.buildErrors[0])
        assertEquals("the second node carries the same reason", singleWhy, batch.buildErrors[1])
        assertEquals("no second prefix", 1, Regex("echOutbound:").findAll(batch.buildErrors[0]!!).count())
        // 3. a refused helper leaves its node out of the batch config
        assertEquals("a refused node gets no port", -1, batch.ports[0])
        // 4. the text pins: the batch does not wrap the tunnel check's answer
        val cfg = File("src/main/java/com/msnguard/vpn/ShardConfigs.kt").readText()
        val batchFn = cfg.substring(cfg.indexOf("fun probeBatch("))
        assertTrue(
            "the batch must keep the tunnel check's answer verbatim",
            batchFn.contains(
                "if (tunnelCheck != null || why.startsWith(" + '"' + "echOutbound" + '"' + ")) why else " +
                    '"' + "echOutbound: " + '$' + "why" + '"',
            ),
        )
        assertTrue("the batch must hand the node's real port to the check", batchFn.contains("tunnelCheck.invoke(node, basePort + index)"))
    }

    @Test fun theSmartSplitPathAsksTheCoreAboutItsOwnCandidateConfig() {
        val mgr = File("src/main/java/com/msnguard/vpn/ShardManager.kt").readText()
        val splitStart = mgr.indexOf("private fun startSmartSplit(")
        assertTrue("startSmartSplit must exist", splitStart >= 0)
        val splitEnd = Regex("\\n    (?:private |internal )?fun ").find(mgr, splitStart + 10)?.range?.first ?: mgr.length
        val split = mgr.substring(splitStart, splitEnd)
        // the Smart Split path asks the core about the candidate's own config —
        // the one it writes and launches below — not the node-only config
        assertTrue("Smart Split must ask the core about its own candidate config", split.contains("ShardCoreCheck.configProblem(context, splitConfig)"))
        // a definite refusal drops the candidate; an unfinished check does not
        assertTrue("Smart Split must refuse only a definite refusal", split.contains("!splitWhy.startsWith(\"not checked:\")"))
        // and the config it checks is the one it launches
        val checkAt = split.indexOf("ShardCoreCheck.configProblem(context, splitConfig)")
        val launchAt = split.indexOf("val splitFile = ShardConfigs.writeConfig(context, \"tunnel.json\", splitConfig)")
        assertTrue("the check must come before the launch of the same config", checkAt in 0 until launchAt)
    }

    // ---- item 6: the note for none is exact ----

    @Test fun theNonePickHasItsOwnExactNote() {
        val draft = V2Configs.parseLine("hysteria2://pw@192.0.2.1:443?obfs=salamander&obfs-password=s3cr3t#hy2-e")!!
        val st = V2Configs.editorState(draft)
        val saved = V2Configs.fromEditor(
            draft, draft.configType, HashMap(st.texts), HashMap(st.picks).apply { put("obfs", "none") }, st.switches,
        )
        assertNull("none must store no mask", saved.obfs)
        assertNull("none must drop the password that came with the mask", saved.obfsPassword)
        // 3.5.51 piece-two fix item 6: the drop is recorded on the profile at the
        // save, so it is named at the next connect and never read as an unknown
        // mask.
        assertTrue(
            "the saved profile must carry the none note: ${saved.parseNotes}",
            saved.parseNotes?.lines()?.any { it == "obfs=none: the mask was removed by the user; no mask is written" } == true,
        )
        val notes = ShardOutboundBuilder.notes(saved)
        assertTrue("the none pick must be named: $notes", notes.any { it.contains("obfs=none") })
        assertFalse("none must not be called an unknown mask: $notes", notes.any { it.contains("unknown obfuscation") })
        val note = notes.first { it.contains("obfs=none") }
        assertTrue("the note must say the mask was removed, not kept: $note", note.contains("removed"))
        assertTrue("the note must say no mask is written: $note", note.contains("no mask is written"))
    }
}
