package com.msnguard.vpn

import java.io.File
import org.junit.Assert
import org.junit.Test

/**
 * Proton method selection must only select. Setup and connect run only on the
 * main connect press, and picking another method must drop a running Proton
 * carrier so MASQUE cannot carry it.
 */
class ProtonSelectOnlyTest {

    private val activity: String by lazy {
        listOf(File("src/main/java/com/msnguard/vpn/MainActivity.kt"), File("app/src/main/java/com/msnguard/vpn/MainActivity.kt"))
            .first { it.isFile }.readText()
    }

    private fun isTrue(message: String, condition: Boolean) = Assert.assertTrue(message, condition)
    private fun isFalse(message: String, condition: Boolean) = Assert.assertFalse(message, condition)

    /** Body of a member function, from its signature to the next member declaration. */
    private fun bodyOf(signature: String): String {
        val start = activity.indexOf(signature)
        isTrue("missing: $signature", start >= 0)
        val rest = activity.substring(start + signature.length)
        val next = Regex("\n    (private |/\\*\\*|@)").find(rest)?.range?.first ?: rest.length
        return rest.substring(0, next)
    }

    @Test
    fun proton_cell_pick_selects_without_connecting() {
        val rail = activity.substringAfter("protonRail = TransportRail(").substringBefore("methodPager = MethodPager")
        isFalse("cell pick must not run connect", rail.contains("onProtonCellTapped()"))
        isTrue("cell pick must only select", rail.contains("onProtonCellSelected()"))
        val select = bodyOf("private fun onProtonCellSelected()")
        isTrue("selection must set the Proton flag", select.contains("protonSelectedForDial = true"))
        isFalse("selecting must not start setup", select.contains("startProtonConnect("))
        isFalse("selecting must not disconnect", select.contains("disconnectProton("))
    }

    @Test
    fun main_connect_press_runs_proton_only_when_proton_is_selected() {
        val dial = bodyOf("private fun onMainDialTapped()")
        val gate = dial.indexOf("if (protonSelectedForDial")
        isTrue("main dial must branch on the Proton selection", gate >= 0)
        isTrue("main dial must run the Proton connect press", dial.indexOf("onProtonCellTapped()") in 0 until dial.indexOf("toggleTunnel()"))
        isTrue("the Proton branch must come before the tunnel toggle", gate < dial.indexOf("toggleTunnel()"))
    }

    @Test
    fun method_pick_clears_proton_selection_and_drops_proton_carrier() {
        val update = bodyOf("private fun updateConnectionMode(protocol: Protocol)")
        val clear = update.indexOf("protonSelectedForDial = false")
        isTrue("a method pick must clear the Proton selection", clear >= 0)
        isTrue("the clear must run even when the method is unchanged",
            clear < update.indexOf("if (selectedProtocol == protocol) return"))
        isTrue("a method pick must drop a running Proton carrier", update.contains("stopProtonForOtherMethod()"))
        val stop = bodyOf("private fun stopProtonForOtherMethod()")
        isTrue("the stop must disconnect Proton", stop.contains("disconnectProton()"))
        isTrue("the stop must cancel an in-flight connect", stop.contains("protonConnecting"))
    }

    @Test
    fun proton_selection_is_a_field_with_a_false_default() {
        isTrue("missing Proton selection field", activity.contains("private var protonSelectedForDial = false"))
    }
}
