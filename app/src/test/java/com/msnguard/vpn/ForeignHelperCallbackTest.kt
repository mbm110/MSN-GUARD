package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

class ForeignHelperCallbackTest {
    @Test fun eachConnectionDeliversOneSignal() {
        val type = Class.forName("com.msnguard.vpn.MsnGuardVpnService\$ForeignHelperHost")
        val constructor = type.declaredConstructors.single().apply { isAccessible = true }
        var calls = 0
        val ready: () -> Unit = { calls++ }
        val host = constructor.newInstance(
            { error("No Android context needed for readiness") }, "",
            { _: Long -> false }, { _: Int -> Unit }, ready,
            { error("unexpected exit") }, { _: List<String> -> Unit }, { _: String -> Unit },
        ) as ca.psiphon.PsiphonTunnel.HostService
        assertEquals(0, calls)
        host.onConnected()
        assertEquals(1, calls)
        host.onConnected()
        assertEquals(2, calls)
    }
}
