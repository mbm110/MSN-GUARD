package com.msnguard.vpn

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Stand-in processes for 3.5.57's WARP-cancel tests (V3557WarpCancelTest).
 *
 * They live in their own file with no @Test on purpose: the suite's expected
 * method scanner pairs every `class X` declaration in a .kt file holding @Test
 * with the @Test funs until the next class, so a nested stand-in declared
 * inside the test class would claim every test after it.
 */

/** A process the tests can watch: destroy() flips [destroyed], waitFor ends at once. */
internal class FakeProcess : Process() {
    @Volatile var destroyed = false
    private val alive = AtomicBoolean(true)
    override fun destroy() {
        destroyed = true
        alive.set(false)
    }
    override fun destroyForcibly(): Process {
        destroy()
        return this
    }
    override fun isAlive(): Boolean = alive.get()
    override fun exitValue(): Int =
        if (alive.get()) throw IllegalThreadStateException() else 0
    override fun waitFor(): Int {
        alive.set(false)
        return 0
    }
    override fun waitFor(timeout: Long, unit: TimeUnit): Boolean {
        alive.set(false)
        return true
    }
    override fun getOutputStream(): OutputStream = ByteArrayOutputStream()
    override fun getInputStream(): InputStream = ByteArrayInputStream(ByteArray(0))
    override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))
}

/** A process that refuses to die: destroy() does nothing, waitFor times out. */
internal class StuckProcess : Process() {
    override fun destroy() {}
    override fun isAlive(): Boolean = true
    override fun exitValue(): Int = throw IllegalThreadStateException()
    override fun waitFor(): Int = throw IllegalThreadStateException()
    override fun waitFor(timeout: Long, unit: TimeUnit): Boolean = false
    override fun getOutputStream(): OutputStream = ByteArrayOutputStream()
    override fun getInputStream(): InputStream = ByteArrayInputStream(ByteArray(0))
    override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))
}
