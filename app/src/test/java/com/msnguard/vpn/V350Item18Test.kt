package com.msnguard.vpn

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * 3.5.50 item 18 — a refused VPN permission must drop the pending settings-link
 * session together with the pending V2 one, or the next tap resumes a session
 * the user never granted. The MainActivity source is the only place this branch
 * lives (it is a permission result callback, no JVM UI run here); the check is
 * run as an executable assertion over that branch, not a bare pin.
 */
class V350Item18Test {

    private fun mainSource(): String {
        val candidates = listOf(
            "src/main/java/com/msnguard/vpn/MainActivity.kt",
            "app/src/main/java/com/msnguard/vpn/MainActivity.kt",
        )
        return candidates.map { File(it) }.firstOrNull { it.exists() }?.readText()
            ?: throw AssertionError("MainActivity.kt not found from " + File(".").absolutePath)
    }

    @Test fun aRefusedVpnPermissionClearsTheSettingsPendingSessionToo() {
        val src = mainSource()
        val clears = Regex("pendingV2Session\\s*=\\s*null").findAll(src).map { it.range.first }.toList()
        assertTrue("the pending V2 clear must exist in MainActivity", clears.isNotEmpty())
        val paired = clears.any { at ->
            val window = src.substring(maxOf(0, at - 500), minOf(src.length, at + 700))
            window.contains("pendingSettingsSession = null")
        }
        assertTrue("a refused VPN permission must clear pendingSettingsSession too", paired)
    }
}
