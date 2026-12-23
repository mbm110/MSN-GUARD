package com.msnguard.vpn

import org.json.JSONObject
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 item 2 — an ECH helper whose tag clashes with any tunnel inbound or
 * outbound tag is refused with the same clear reason in the batch as in the
 * tunnel.
 */
class V351Item2Test {

    private val tunnelTags = listOf(
        "in", "in-http", "blackhole", "dns-out", "proxy", "direct-plain", "warp-upstream",
    )

    @Test fun everyTunnelTagIsRefusedInTheHelperCheck() {
        for (tag in tunnelTags) {
            val helper = JSONObject().put("tag", tag).put("protocol", "vless")
            val why = ShardCoreCheck.helperTagConflict(helper, tunnelTags)
            assertNotNull("helper tag $tag must be refused", why)
            assertTrue("the reason must name the tag: $why", why!!.contains(tag))
        }
    }

    @Test fun aFreeTagPasses() {
        val helper = JSONObject().put("tag", "ech-helper").put("protocol", "vless")
        assertNull(ShardCoreCheck.helperTagConflict(helper, tunnelTags))
    }
}
