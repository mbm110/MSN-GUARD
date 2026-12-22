package com.msnguard.vpn

import com.msnguard.vpn.shard.ShardOutboundBuilder
import com.msnguard.vpn.shard.ShardProfile
import com.msnguard.vpn.shard.ShardType
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.49 item 25: a save names every drop and ignore. The notes the builder
 * produces for a saved profile must be the same set the save logs, so an
 * ignored parameter is never silent at save time.
 */
class V2SaveNotesTest {

    private fun hy2(obfs: String?, obfsPassword: String?): ShardProfile =
        ShardProfile.create(ShardType.HYSTERIA2).apply {
            remarks = "hy"
            server = "192.0.2.1"
            serverPort = "443"
            password = "pw"
            this.obfs = obfs
            this.obfsPassword = obfsPassword
        }

    @Test fun savedNotesNameAnObfsWithoutItsPassword() {
        val p = hy2("salamander", null)
        val saved = V2Configs.saveNotes(p)
        assertTrue("save must name the mask it did not write: $saved",
            saved.any { it.contains("obfs-password") })
    }

    @Test fun savedNotesMatchTheBuilderNotes() {
        val p = hy2("salamander", null)
        assertTrue(V2Configs.saveNotes(p) == ShardOutboundBuilder.notes(p))
    }
}
