package com.msnguard.vpn

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import java.io.File
import java.lang.reflect.Proxy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * 3.5.54 bug 1 (the wg-over-masque arming): applying a settings link that asks
 * for WireGuard-in-MASQUE must arm the WireGuard carrier itself, so the outer
 * and inner hops really run. The reference arms it through its own switch; here
 * the link's shape reaches AetherLinkSettings.write, and write must set
 * CoreConfig.WG_OVER_MASQUE_PREF. RED on 087e576: write sets only the WoW pref
 * (GOOL_OVER_MASQUE_PREF) through setWowMode, never WG_OVER_MASQUE_PREF.
 */
class WgOverMasqueArmTest {
    @get:Rule val files = TemporaryFolder()

    private val store = HashMap<String, Any?>()

    private val editor: SharedPreferences.Editor = Proxy.newProxyInstance(
        SharedPreferences.Editor::class.java.classLoader,
        arrayOf(SharedPreferences.Editor::class.java),
    ) { proxy, method, args ->
        when (method.name) {
            "putString", "putStringSet", "putInt", "putLong", "putFloat", "putBoolean" -> {
                store[args!![0] as String] = args[1]
                proxy
            }
            "remove" -> { store.remove(args!![0] as String); proxy }
            "clear" -> { store.clear(); proxy }
            "commit" -> true
            "apply" -> null
            else -> error("Unexpected editor operation: ${method.name}")
        }
    } as SharedPreferences.Editor

    private val preferences: SharedPreferences = Proxy.newProxyInstance(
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

    private fun applied(link: String): Boolean {
        val outcome = AetherLink.parse(link)
        val settings = (outcome as AetherLink.Outcome.Ok).settings
        AetherLinkSettings.write(context, AetherLinkSettings.plan(settings))
        return CoreConfig.wgOverMasque(context)
    }

    @Test fun aWireGuardInMasqueLinkArmsTheWireGuardCarrier() {
        val wgOverMasque = AetherLink.build(
            AetherLink.Settings(method = AetherLink.Method.WIREGUARD_IN_MASQUE, outer = "192.0.2.10:443"),
        )
        assertTrue("wg-over-masque must arm WG_OVER_MASQUE_PREF so the outer and inner hops run", applied(wgOverMasque))
    }

    @Test fun aPlainWireGuardLinkLeavesTheCarrierOff() {
        val plain = AetherLink.build(AetherLink.Settings(method = AetherLink.Method.WIREGUARD))
        assertEquals("a plain WireGuard link must not arm the carrier", false, applied(plain))
    }
}
