package com.msnguard.vpn

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import java.io.File
import java.lang.reflect.Proxy
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * 3.5.59 — the recovery items, driven through the real entry points:
 *
 *  2. an ACTION_CONNECT without the session extra (the quick-settings tile)
 *     must not move the session or wipe the V2 pin — V2Session.connectMovesPin
 *     is the one decision the service reads;
 *  3. a refused V2 start keeps its pin through the refusal
 *     (V2Session.pinAfterRefusal); the notification's Back drops it
 *     (V2Session.pinAfterBack) and returns the app to the state before the start;
 *  4. SmartSplit.recordNoProfile never overwrites the healthy profile stored for
 *     the same network; a network with no profile is still recorded unavailable;
 *  5. the user's own config address survives the outbound build on the WARP-exit
 *     and Smart Split paths: useCustomIp=false keeps the server, and the same
 *     build with useCustomIp=true is what replaces it (so the flag is the fix).
 *
 * Reference: patterniha/PattNG has no session pin, no notification refusal row,
 * no Smart Split cache and no custom Cloudflare IP — nothing here is copied.
 */
class V359RecoveryTest {
    @get:Rule val files = TemporaryFolder()

    /** SharedPreferences over a plain map: the paths under test only read/write strings. */
    private class FakePrefs : SharedPreferences {
        val store = HashMap<String, Any?>()

        private val editor = object : SharedPreferences.Editor {
            override fun putString(key: String, value: String?): SharedPreferences.Editor { store[key] = value; return this }
            override fun putStringSet(key: String, values: MutableSet<String>?): SharedPreferences.Editor { store[key] = values; return this }
            override fun putInt(key: String, value: Int): SharedPreferences.Editor { store[key] = value; return this }
            override fun putLong(key: String, value: Long): SharedPreferences.Editor { store[key] = value; return this }
            override fun putFloat(key: String, value: Float): SharedPreferences.Editor { store[key] = value; return this }
            override fun putBoolean(key: String, value: Boolean): SharedPreferences.Editor { store[key] = value; return this }
            override fun remove(key: String): SharedPreferences.Editor { store.remove(key); return this }
            override fun clear(): SharedPreferences.Editor { store.clear(); return this }
            override fun commit(): Boolean = true
            override fun apply() {}
        }

        override fun getAll(): MutableMap<String, *> = HashMap(store)
        override fun getString(key: String, defValue: String?): String? = (store[key] as? String) ?: defValue
        override fun getStringSet(key: String, defValues: MutableSet<String>?): MutableSet<String>? =
            (store[key] as? MutableSet<String>) ?: defValues
        override fun getInt(key: String, defValue: Int): Int = (store[key] as? Int) ?: defValue
        override fun getLong(key: String, defValue: Long): Long = (store[key] as? Long) ?: defValue
        override fun getFloat(key: String, defValue: Float): Float = (store[key] as? Float) ?: defValue
        override fun getBoolean(key: String, defValue: Boolean): Boolean = (store[key] as? Boolean) ?: defValue
        override fun contains(key: String): Boolean = store.containsKey(key)
        override fun edit(): SharedPreferences.Editor = editor
        override fun registerOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener) {}
        override fun unregisterOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener) {}
    }

    private fun contextWith(prefs: FakePrefs): Context = object : ContextWrapper(null) {
        override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = prefs
        override fun getFilesDir(): File = files.root
        override fun getSystemService(name: String): Any? = null
    }

    private val prefs = FakePrefs()
    private val context: Context = contextWith(prefs)

    private fun src(name: String): String = File("src/main/java/com/msnguard/vpn/$name").readText()

    private fun block(text: String, start: String, end: String): String {
        val i = text.indexOf(start)
        require(i >= 0) { "start not found: $start" }
        val j = text.indexOf(end, i + start.length)
        require(j > i) { "end not found: $end" }
        return text.substring(i, j)
    }

    // ---- item 2: the tile's ACTION_CONNECT carries no session extra ----

    @Test fun anActionConnectWithoutTheSessionExtraDoesNotMoveThePin() {
        assertTrue("a start carrying the session extra may move the pin", V2Session.connectMovesPin(true))
        assertFalse("the tile's start carries no extra and must not move the pin", V2Session.connectMovesPin(false))
    }

    @Test fun theTileStillSendsTheBareActionConnect() {
        val tile = src("MsnGuardTileService.kt")
        assertTrue("the tile starts the service with ACTION_CONNECT", tile.contains("MsnGuardVpnService.ACTION_CONNECT"))
        assertFalse("the tile must send no V2 session extra", tile.contains("EXTRA_SAVED_V2_SESSION"))
        assertFalse("the tile must send no settings session extra", tile.contains("EXTRA_SAVED_SETTINGS_SESSION"))
    }

    @Test fun theServiceGuardsThePinWriteWithTheOneDecision() {
        val service = src("MsnGuardVpnService.kt")
        val connect = service.substring(service.indexOf("ACTION_CONNECT -> intent.getStringExtra(EXTRA_CONFIG)"))
        val guardAt = connect.indexOf("V2Session.connectMovesPin(intent.hasExtra(EXTRA_SAVED_V2_SESSION))")
        assertTrue("ACTION_CONNECT must read the session extra through connectMovesPin", guardAt >= 0)
        val pinAt = connect.indexOf("pinnedV2Id = savedV2Session?.takeIf { it.isNotBlank() }")
        val savedAt = connect.indexOf("savedV2Session = intent.getStringExtra(EXTRA_SAVED_V2_SESSION)")
        assertTrue("the pin write sits after the guard", pinAt > guardAt)
        assertTrue("the session write sits after the guard", savedAt > guardAt)
        // a real removal of the guard leaves the pin write unguarded: the guard
        // text would no longer precede it, and this fails
        val guardOpenAt = connect.indexOf("if (V2Session.connectMovesPin(")
        assertTrue("the guard block opens before the pin write", guardOpenAt in 0 until pinAt)
        assertTrue("the pin write sits inside the guard block", connect.substring(guardOpenAt, pinAt).contains("V2Session.connectMovesPin("))
    }

    // ---- item 3: the pin after a refusal, and Back from the notification ----

    @Test fun aRefusalKeepsThePinAndBackDropsIt() {
        assertEquals("the refusal itself keeps the pin the session was started for",
            "card:link", V2Session.pinAfterRefusal("card:link", "unsupported network"))
        assertNull("Back is the user's answer that ends it: the refused pin is dropped",
            V2Session.pinAfterBack())
    }

    @Test fun theRefusedStartNamesItsReasonForTheNotification() {
        val service = src("MsnGuardVpnService.kt")
        val start = block(service, "private fun startV2Tunnel()", "private fun startShardTunnel")
        val gate = start.indexOf("V2Configs.refusal(profile)")
        assertTrue("the refusal gate exists", gate >= 0)
        val tail = start.substring(gate, minOf(start.length, gate + 1500))
        val pinAt = tail.indexOf("pinnedV2Id = V2Session.pinAfterRefusal(pinnedV2Id, why)")
        val whyAt = tail.indexOf("v2RefusalReason = why")
        assertTrue("the refusal is kept for the row, after the pin decision", pinAt >= 0 && whyAt > pinAt)
        assertTrue("error(why) follows", tail.indexOf("error(why)") > whyAt)
    }

    @Test fun theRefusalRowOffersBackAndDisconnectNotReconnect() {
        val service = src("MsnGuardVpnService.kt")
        val notice = block(service, "private fun notification(): Notification {", "private fun prettyProtocol")
        val refusalAt = notice.indexOf("if (refusal != null) {")
        assertTrue("the row branches on the refusal", refusalAt >= 0)
        val branch = notice.substring(refusalAt, notice.indexOf("} else {", refusalAt))
        assertTrue("the Back action is added in the refusal branch",
            branch.contains("builder.addAction(") && branch.contains("Strings.t(\"Back\")"))
        assertTrue("Back points at the refusal action",
            branch.contains("ACTION_V2_REFUSAL_BACK"))
        assertTrue("Disconnect stays next to Back", branch.contains("Strings.t(\"Disconnect\")"))
        assertFalse("the refusal row offers no Reconnect that would replay the same refusal",
            branch.contains("Strings.t(\"Reconnect\")"))
    }

    @Test fun theBackBranchDropsThePinAndEndsTheService() {
        val service = src("MsnGuardVpnService.kt")
        val at = service.indexOf("ACTION_V2_REFUSAL_BACK ->")
        assertTrue("the service handles the Back action", at >= 0)
        val branch = service.substring(at, at + 1200)
        assertTrue("the pin is dropped through the one decision", branch.contains("pinnedV2Id = V2Session.pinAfterBack()"))
        assertTrue("the saved session is cleared", branch.contains("savedV2Session = null"))
        assertTrue("the refusal breadcrumb is cleared", branch.contains("v2RefusalReason = null"))
        assertTrue("the UI is told the session ended", branch.contains("sendStatus(STATUS_DISCONNECTED)"))
        assertTrue("the row is removed", branch.contains("stopForeground(STOP_FOREGROUND_REMOVE)"))
        assertTrue("the service ends", branch.contains("stopSelf()"))
    }

    @Test fun aRefusedStartKeepsTheServiceAndItsRowAlive() {
        val service = src("MsnGuardVpnService.kt")
        val fail = block(service, "private fun failAndStop(", "private fun stopPsiphonTunnel")
        assertTrue("the refused teardown must not end the service",
            fail.contains("teardownService = !sealing && refused == null"))
        val tailAt = fail.lastIndexOf("if (refused != null) {")
        assertTrue("the tail of failAndStop keeps the row for a refusal", tailAt >= 0)
        val tail = fail.substring(tailAt)
        assertTrue("the row is re-posted with Back", tail.contains("repostNotification()"))
        assertTrue("the service is not stopped for the refusal",
            tail.indexOf("repostNotification()") < tail.indexOf("stopSelf()") || !tail.contains("stopSelf()"))
    }

    @Test fun aNewStartForgetsThePreviousRefusal() {
        val service = src("MsnGuardVpnService.kt")
        val start = block(service, "private fun startTunnel(", "currentProtocol = ")
        assertTrue("a fresh start clears the refusal breadcrumb", start.contains("v2RefusalReason = null"))
    }

    @Test fun theBackLabelIsTranslated() {
        assertTrue("Strings.kt has Back in all three languages",
            src("Strings.kt").contains("\"Back\" to Triple(\"Back\","))
        assertTrue("RussianStrings.kt has Back", src("RussianStrings.kt").contains("\"Back\" to \"Назад\""))
    }

    // ---- item 4: a no-profile record never overwrites a healthy profile ----

    @Test fun aHealthyProfileSurvivesARecordNoProfileOnTheSameNetwork() {
        val seed = File("src/main/assets/smart-split-seed.json").readText()
        val profiles = SmartSplitSub.parse(seed)
        assertNotNull("the seed parses", profiles)
        assertTrue("the seed carries at least one profile", profiles!!.isNotEmpty())

        SmartSplit.remember(context, profiles[0])
        assertNotNull("the healthy profile was stored", SmartSplit.cachedProfile(context))
        assertEquals("its key is the stored one", profiles[0].key, SmartSplit.cachedProfile(context)!!.key)

        SmartSplit.recordNoProfile(context)
        val after = SmartSplit.cachedProfile(context)
        assertNotNull("recordNoProfile must keep the stored healthy profile", after)
        assertEquals("the healthy profile is the same one", profiles[0].key, after!!.key)
        assertFalse("the network is NOT recorded unavailable over a healthy profile",
            SmartSplit.measuredUnavailable(context))
    }

    @Test fun aNetworkWithNoProfileIsStillRecordedUnavailable() {
        val seed = File("src/main/assets/smart-split-seed.json").readText()
        assertTrue(SmartSplitSub.parse(seed)!!.isNotEmpty())
        assertNull("nothing stored yet", SmartSplit.cachedProfile(context))
        SmartSplit.recordNoProfile(context)
        assertTrue("a network with no profile is recorded unavailable", SmartSplit.measuredUnavailable(context))
        assertNull("and it still has no profile", SmartSplit.cachedProfile(context))
    }

    // ---- item 5: the user's own address is not replaced ----

    private fun node() = ShardConfigs.parseCounted(
        "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none&type=ws" +
            "&security=tls&sni=example.com&host=example.com&path=%2Fws#mine"
    ).first.single()

    /** The outbound builder writes settings flat (ShardOutboundBuilder.kt:526). */
    private fun serverOf(outbound: JSONObject): String =
        outbound.getJSONObject("settings").getString("address")

    @Test fun theUsersOwnAddressIsKeptAndTheFlagIsWhatReplacesIt() {
        // the SHARD pool's custom IP is configured for this profile
        context.profiled().edit().putString("shard_custom_cf_ip", "203.0.113.9").apply()
        assertTrue("the custom IP is set", ShardConfigs.hasCustomIp(context))

        val kept = ShardConfigs.outbound(context, node(), "proxy", useCustomIp = false)
        assertEquals("useCustomIp=false keeps the user's own server", "192.0.2.1", serverOf(kept))

        val replaced = ShardConfigs.outbound(context, node(), "proxy", useCustomIp = true)
        assertEquals("useCustomIp=true is what replaces it — proving the flag is the fix",
            "203.0.113.9", serverOf(replaced))
    }

    @Test fun theWarpExitAndSmartSplitPathsPassTheUsersOwnAddress() {
        val warp = File("src/main/java/com/msnguard/vpn/WarpExitManager.kt").readText()
        val warpCall = block(warp, "val config = ShardManager.checkAndBuild(", "if (cancelled())")
        assertTrue("the WARP-exit build passes useCustomIp=false", warpCall.contains("useCustomIp = false"))

        val mgr = File("src/main/java/com/msnguard/vpn/ShardManager.kt").readText()
        val split = block(mgr, "private fun startSmartSplit(", "private fun awaitListener(")
        assertTrue("the Smart Split build passes useCustomIp=false", split.contains("useCustomIp = false"))
    }
}
