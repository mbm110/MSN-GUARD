package com.msnguard.vpn

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.50 item 8: WireGuard, MASQUE, h2/http/quic and xdrive must be saved
 * without argument; only the connect refuses them, with the reason.
 */
class V2SaveRefusalTest {

    private fun source(path: String): String =
        listOf(File(path), File("app/$path")).first { it.isFile }.readText()

    private val activity: String get() = source("src/main/java/com/msnguard/vpn/MainActivity.kt")
    private val service: String get() = source("src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt")

    private fun saveGate(): String {
        val from = activity.indexOf("val link = V2Configs.toLink(out)")
        assertTrue("the editor save path must be found", from >= 0)
        val to = activity.indexOf("val sort = V2Configs.typeLabel(out.configType)", from)
        assertTrue("the end of the save gate must be found", to > from)
        return activity.substring(from, to)
    }

    @Test fun theSavePathDoesNotRefuseAProfileTheBuilderCannotDial() {
        val gate = saveGate()
        assertFalse(
            "the editor must store a WireGuard/MASQUE/h2/quic/xdrive profile and let connect refuse it",
            gate.contains("V2Configs.refusal("),
        )
        assertTrue("the save must still reach the store", gate.contains("V2Configs.save(") || gate.contains("V2Configs.update("))
    }

    @Test fun theConnectPathStillRefusesAndTheSessionIsCancelled() {
        val svc = service
        assertTrue(
            "connect must still refuse an undialable profile in words",
            svc.contains("V2Configs.refusal(profile)?.let { error(it) }"),
        )
        val body = svc.substringAfter("private fun startV2Tunnel")
        val refusalAt = body.indexOf("V2Configs.refusal(profile)")
        assertTrue("the refusal must guard the session start", refusalAt >= 0)
        val after = body.substring(refusalAt)
        assertTrue(
            "a refused profile must not stay pinned as the running session",
            after.contains("pinnedV2Id = null") || after.contains("pinnedV2Id = null;"),
        )
    }
}
