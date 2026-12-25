package com.msnguard.vpn

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import com.msnguard.vpn.shard.ShardOutboundBuilder
import com.msnguard.vpn.shard.ShardProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.lang.reflect.Proxy

/**
 * 3.5.56 item «رد صریح و دلیل ورود»:
 * an unknown encryption/security/network/flow/headerType/mode/obfs value imports
 * and stays editable but the connect refuses it by name and never rewrites it;
 * socks4 is refused at connect instead of being dialled as socks5; an unreadable
 * link names its cause and carries no link, id or password; every refused link
 * keeps its own reason; and a corrupt size text is refused by name instead of
 * emptying in silence.
 */
class V3556RefusalReasonsTest {
    @get:Rule val files = TemporaryFolder()

    private val store = HashMap<String, Any?>()

    private val editor: SharedPreferences.Editor = object : SharedPreferences.Editor {
        override fun putString(key: String, value: String?): SharedPreferences.Editor {
            store[key] = value
            return this
        }

        override fun putStringSet(key: String, values: MutableSet<String>?): SharedPreferences.Editor {
            store[key] = values
            return this
        }

        override fun putInt(key: String, value: Int): SharedPreferences.Editor {
            store[key] = value
            return this
        }

        override fun putLong(key: String, value: Long): SharedPreferences.Editor {
            store[key] = value
            return this
        }

        override fun putFloat(key: String, value: Float): SharedPreferences.Editor {
            store[key] = value
            return this
        }

        override fun putBoolean(key: String, value: Boolean): SharedPreferences.Editor {
            store[key] = value
            return this
        }

        override fun remove(key: String): SharedPreferences.Editor {
            store.remove(key)
            return this
        }

        override fun clear(): SharedPreferences.Editor {
            store.clear()
            return this
        }

        override fun commit(): Boolean = true

        override fun apply() {}
    }

    private val preferences = Proxy.newProxyInstance(
        SharedPreferences::class.java.classLoader,
        arrayOf(SharedPreferences::class.java),
    ) { _, method, args ->
        val key = args?.getOrNull(0) as? String
        when (method.name) {
            "getString" -> (store[key] as? String) ?: args!![1]
            "getStringSet" -> (store[key] as? Set<*>) ?: args!![1]
            "getInt" -> (store[key] as? Int) ?: args!![1]
            "getLong" -> (store[key] as? Long) ?: args!![1]
            "getFloat" -> (store[key] as? Float) ?: args!![1]
            "getBoolean" -> (store[key] as? Boolean) ?: args!![1]
            "contains" -> store.containsKey(key)
            "getAll" -> HashMap(store)
            "edit" -> editor
            else -> error("Unexpected preferences operation: ${method.name}")
        }
    } as SharedPreferences

    private val context: Context = object : ContextWrapper(null) {
        override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = preferences
        override fun getFilesDir(): File = files.root
    }

    private val id = "11111111-2222-3333-4444-555555555555"

    private fun import(text: String): V2Configs.ImportResult = V2Configs.importText(context, text)

    private fun profileOf(link: String): ShardProfile =
        V2Configs.parseLine(link) ?: error("link did not parse: $link")

    /** Open the editor, save untouched, read the link the save wrote back. */
    private fun editorRoundTrip(p: ShardProfile): ShardProfile {
        val st = V2Configs.editorState(p)
        val saved = V2Configs.fromEditor(p, p.configType, st.texts, st.picks, st.switches)
        return profileOf(V2Configs.toLink(saved))
    }

    // ---- 1: encryption ----

    @Test fun unknownVlessEncryptionImportsAndIsRefusedAtConnect() {
        val link = "vless://$id@192.0.2.1:443?encryption=banana&type=ws&security=tls#enc"
        val r = import(link)
        assertEquals("an unknown encryption must still import", 1, r.added)
        val p = profileOf(link)
        assertEquals("the value must be kept as written", "banana", p.method)
        val why = V2Configs.refusal(p)
        assertNotNull("an unknown encryption must be refused at connect", why)
        assertTrue("the refusal must name the field and the value: $why",
            why!!.contains("encryption") && why.contains("banana"))
    }

    // ---- 2: security / network / flow / headerType / mode / obfs ----

    @Test fun unknownValuesImportStayEditableAndAreRefusedAtConnect() {
        val cases = listOf(
            Triple("security", "vless://$id@192.0.2.1:443?encryption=none&type=ws&security=banana#s", "banana"),
            Triple("network", "vless://$id@192.0.2.1:443?encryption=none&type=carrier-pigeon&security=tls#n", "carrier-pigeon"),
            Triple("flow", "vless://$id@192.0.2.1:443?encryption=none&type=ws&security=tls&flow=xtls-rprx-magic#f", "xtls-rprx-magic"),
            Triple("headerType", "vless://$id@192.0.2.1:443?encryption=none&type=tcp&headerType=banana&security=tls#h", "banana"),
            Triple("mode", "vless://$id@192.0.2.1:443?encryption=none&type=grpc&security=tls&mode=banana&serviceName=svc#m", "banana"),
            Triple("obfs", "hysteria2://pw@192.0.2.1:443?security=tls&obfs=mud&obfs-password=x#o", "mud"),
        )
        for ((field, link, value) in cases) {
            val r = import(link)
            assertEquals("$field=$value must import, not vanish", 1, r.added)
            val p = profileOf(link)
            val why = V2Configs.refusal(p)
            assertNotNull("$field=$value must be refused at connect", why)
            assertTrue("the refusal must name $field=$value: $why", why!!.contains(value))
            val back = editorRoundTrip(p)
            val kept = when (field) {
                "security" -> back.security
                "network" -> back.network
                "flow" -> back.flow
                "headerType" -> back.headerType
                "mode" -> back.mode
                else -> back.obfs
            }
            assertEquals("$field=$value must survive the editor unchanged", value, kept)
        }
    }

    // ---- 3: socks4 ----

    @Test fun socks4IsRefusedAtConnectNotDialledAsSocks5() {
        val link = "socks4://192.0.2.1:1080#s4"
        val r = import(link)
        assertEquals("socks4 must import (the user may keep it)", 1, r.added)
        val p = profileOf(link)
        assertEquals(4, p.socksVersion)
        val why = V2Configs.refusal(p)
        assertNotNull("socks4 must be refused at connect", why)
        assertTrue("the refusal must name socks4: $why", why!!.contains("socks4"))
        val thrown = try {
            ShardOutboundBuilder.outbound(p, "proxy")
            null
        } catch (e: ShardOutboundBuilder.Unsupported) {
            e.message
        }
        assertNotNull("no socks5 outbound may be built for a socks4 link", thrown)
    }

    // ---- 4: unreadable link reason ----

    @Test fun anUnreadableLinkNamesItsCauseAndCarriesNoLinkIdOrPassword() {
        val secretId = "9f3c7a1e-secret-id-42"
        val r = import("vless://$secretId@192.0.2.1?security=tls#no-port")
        assertEquals(0, r.added)
        assertEquals(1, r.reasons.size)
        val why = r.reasons[0]
        assertFalse("the reason must not carry the link: $why", why.contains("vless://"))
        assertFalse("the reason must not carry the id: $why", why.contains(secretId))
        assertTrue("the reason must name the cause: $why", why.contains("port", ignoreCase = true))

        // An unrecognised scheme is outside the V2 link list on purpose
        // (AetherLinkIntactTest: aether:// must stay out of linksInText), so the
        // import says nothing about it; the parser still names its cause and
        // carries neither the scheme, the password nor the link.
        val weird = "weird://user:hunter2@192.0.2.1:443#x"
        val none = import(weird)
        assertEquals(0, none.added)
        assertTrue("a scheme outside the V2 list is not a refused V2 link", none.reasons.isEmpty())
        val parsed = V2Configs.parseWithReason(weird)
        assertNull(parsed.profile)
        val whyScheme = parsed.why ?: ""
        assertTrue("the reason must say the scheme is not recognised: $whyScheme",
            whyScheme.contains("scheme is not recognised", ignoreCase = true))
        assertFalse("the reason must not carry the password: $whyScheme", whyScheme.contains("hunter2"))
        assertFalse("the reason must not carry the link: $whyScheme", whyScheme.contains("weird://"))

        val noUser = V2Configs.parseWithReason("vless://192.0.2.1:443?security=tls#no-id")
        assertNull(noUser.profile)
        val whyUser = noUser.why ?: ""
        assertTrue("the reason must name the missing id or password: $whyUser",
            whyUser.contains("id", ignoreCase = true) || whyUser.contains("password", ignoreCase = true))
        assertFalse("the reason must not carry the link: $whyUser", whyUser.contains("vless://"))
    }

    // ---- 5: every reason is kept ----

    @Test fun everyRefusedLinkKeepsItsOwnReason() {
        val text = listOf(
            "vless://$id@192.0.2.1?security=tls#no-port",
            "vless://$id@192.0.2.1:443?encryption=none&type=kcp&mtu=lots&security=tls#bad-mtu",
        ).joinToString("\n")
        val r = import(text)
        assertEquals("nothing in this text is importable", 0, r.added)
        assertEquals("both reasons must be kept, not only the first", 2, r.reasons.size)
        assertTrue("the port reason must be there: ${r.reasons}", r.reasons.any { it.contains("port", ignoreCase = true) })
        assertTrue("the mtu reason must be there: ${r.reasons}", r.reasons.any { it.contains("mtu") })
    }

    // ---- 6: corrupt size text ----

    @Test fun corruptSizeTextIsRefusedByNameNotEmptied() {
        for (key in listOf("mtu", "tti")) {
            val link = "vless://$id@192.0.2.1:443?encryption=none&type=kcp&$key=lots&security=tls#bad-$key"
            val p = profileOf(link)
            val why = V2Configs.inputProblem(p)
            assertNotNull("$key=lots must be refused in words, not emptied", why)
            assertTrue("the reason must name $key: ${why!!.second}",
                why.second.contains(key) && why.second.contains("lots"))
            val r = import(link)
            assertEquals("$key=lots must not import", 0, r.added)
            assertTrue("the import must name $key: ${r.reasons}", r.reasons.any { it.contains(key) })
        }
        for (key in listOf("muxMaxInnerConns", "muxMaxReuseTimes")) {
            val link = "vless://$id@192.0.2.1:443?encryption=none&type=ws&security=tls&$key=lots#bad-$key"
            val p = profileOf(link)
            val why = V2Configs.inputProblem(p)
            assertNotNull("$key=lots must be refused in words, not emptied", why)
            assertTrue("the reason must name $key: ${why!!.second}", why.second.contains(key))
        }
        val tut = profileOf("vless://$id@192.0.2.1:443?encryption=none&type=ws&security=tls&tut=lots#bad-tut")
        val whyTut = V2Configs.inputProblem(tut)
        assertNotNull("tut=lots must be refused in words, not emptied", whyTut)
        assertTrue("the reason must name tut: ${whyTut!!.second}", whyTut.second.contains("tut"))
    }

    @Test fun corruptSizeTextTypedInTheEditorBlocksTheSaveWithItsName() {
        val draft = profileOf("vless://$id@192.0.2.1:443?encryption=none&type=kcp&mtu=1350&security=tls#kcp")
        val st = V2Configs.editorState(draft)
        val texts = HashMap(st.texts)
        texts["kcpMtu"] = "lots"
        val saved = V2Configs.fromEditor(draft, draft.configType, texts, st.picks, st.switches)
        val why = V2Configs.inputProblem(saved)
        assertNotNull("a corrupt size typed in the editor must block the save, not empty", why)
        assertTrue("the reason must name mtu: ${why!!.second}",
            why.second.contains("mtu") && why.second.contains("lots"))
    }

    @Test fun corruptGeckoPacketSizeIsRefusedByName() {
        val link = "hysteria2://pw@192.0.2.1:443?security=tls&obfs=gecko&obfs-password=x&minPacketSize=lots&maxPacketSize=1200#g"
        val p = profileOf(link)
        val why = V2Configs.inputProblem(p)
        assertNotNull("minPacketSize=lots must be refused in words", why)
        assertTrue("the reason must name minPacketSize: ${why!!.second}", why.second.contains("minPacketSize"))
    }
}
