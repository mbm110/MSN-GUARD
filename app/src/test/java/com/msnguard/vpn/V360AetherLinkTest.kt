package com.msnguard.vpn

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * 3.5.60 item 2 — the settings card's moves as executable tests:
 * the preview ([AetherLinkSettings.plan]) decides and writes nothing, the
 * confirmed plan ([AetherLinkSettings.write] — what the card's Apply calls)
 * lands in the very prefs the engine reads, and applying a link keeps the
 * user's V2 config selected: the way back the 3.5.59 item 1 promise is about
 * (MainActivity.applySettingsLink never touches V2Configs.SELECTED_KEY, so the
 * card the user had stays selected and selectable).
 *
 * Reference: patterniha/PattNG has no settings link and no apply/preview card;
 * nothing here is copied from it. Every pin is on this app's own promise.
 */
class V360AetherLinkTest {
    @get:Rule val files = TemporaryFolder()

    private val prefs = V359FakePrefs()
    private val context: Context = object : ContextWrapper(null) {
        override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = prefs
        override fun getFilesDir(): File = files.root
        override fun getSystemService(name: String): Any? = null
    }

    private val settings = AetherLink.Settings(
        method = AetherLink.Method.MASQUE,
        transport = AetherLink.Transport.H2,
        transportStated = true,
        ip = AetherLink.IpMode.V6,
        scan = AetherLink.Scan.THOROUGH,
        print = AetherLink.Print.FIREFOX,
        sni = "a.example",
        dns = "1.1.1.1",
    )

    @Test fun thePreviewDecidesButWritesNothing() {
        val plan = AetherLinkSettings.plan(settings)
        assertFalse("the preview must show what would change", plan.empty)
        assertEquals("masque", plan.method)
        assertEquals("h2", plan.transport)
        // 3.5.55: the family is not a choice — the plan applies none and says so.
        assertNull(plan.ip)
        assertTrue("the skipped family is reported", plan.skipped.contains("ip"))
        assertEquals("thorough", plan.scan)
        assertEquals("firefox", plan.fingerprint)
        assertTrue("nothing may be written before the user confirms: ${prefs.store}", prefs.store.isEmpty())
    }

    @Test fun theConfirmedPlanLandsInThePrefsTheEngineReads() {
        val plan = AetherLinkSettings.plan(settings)
        assertNotNull("the plan must carry the transport", plan.transport)
        AetherLinkSettings.write(context, plan)
        // the engine reads through context.profiled() (keys land under p0_…)
        val read = context.profiled()
        assertEquals("h2", read.getString(AetherLinkSettings.TRANSPORT_PREF, null))
        // 3.5.55: the family is not a choice any more — a link that names one
        // applies nothing to the removed key.
        assertNull(read.getString(CoreConfig.WARP_IP_VERSION_PREF, null))
        assertEquals("thorough", read.getString(AetherLinkSettings.SCAN_PREF, null))
        assertEquals("firefox", read.getString(AetherLinkSettings.FINGERPRINT_PREF, null))
        assertEquals("a.example", read.getString(AetherLinkSettings.SNI_PREF, null))
        assertEquals("1.1.1.1", read.getString(AetherLinkSettings.DNS_PREF, null))
    }

    @Test fun applyingALinkKeepsTheUsersV2ConfigSelected() {
        prefs.store[V2Configs.SELECTED_KEY] = "v2-card-1"
        AetherLinkSettings.write(context, AetherLinkSettings.plan(settings))
        assertEquals("the way back to the user's V2 config must outlive the apply",
            "v2-card-1", prefs.store[V2Configs.SELECTED_KEY])
    }
}
