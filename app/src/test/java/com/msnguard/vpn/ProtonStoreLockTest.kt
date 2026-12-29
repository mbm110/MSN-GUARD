package com.msnguard.vpn

import com.msnguard.vpn.proton.ProtonCipher
import com.msnguard.vpn.proton.ProtonStore
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Test

class ProtonStoreLockTest {

    private fun newStore(): Pair<ProtonStore, File> {
        val dir = Files.createTempDirectory("proton-lock").toFile()
        dir.deleteOnExit()
        val store = ProtonStore(dir, object : ProtonCipher {
            override fun seal(id: String, plain: ByteArray): ByteArray = plain
            override fun open(id: String, sealed: ByteArray): ByteArray = sealed
        })
        return store to dir
    }

    /**
     * The poll path reads the store while a writer holds the store's lock file.
     * Reads must not wait for that lock: a poll that does wait fails with session_busy,
     * and on Linux closing its extra channel can also drop the writer's lock.
     */
    @Test
    fun pollReadsDoNotTakeTheWriteLock() {
        val (store, dir) = newStore()
        val holder = RandomAccessFile(File(dir, "catalog.json"), "rw").channel
        try {
            val lock = holder.lock()
            try {
                assertEquals(emptyList<Any>(), store.summaries())
                assertEquals(emptySet<String>(), store.unreadable())
            } finally {
                lock.release()
            }
        } finally {
            holder.close()
        }
    }
}
