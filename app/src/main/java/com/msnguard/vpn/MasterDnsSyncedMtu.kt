package com.msnguard.vpn

/**
 * 3.4.80: the session's synced MTU, kept where a later log can still show it.
 *
 * The engine fixes the session's MTU from its own scan and says so once, at the
 * top of the session:
 *
 * ```
 * MTU state applied: UP=140 DOWN=3000
 * [MTU RESULTS] Selected Synced Upload MTU: 140 | Selected Synced Download MTU: 3000
 * ```
 *
 * Both lines went by in the ring and out of every export window, which made two
 * very different sessions look identical afterwards: a 20 KB/s session could not
 * be told apart from one whose synced download MTU had been dragged to its floor
 * by a single bad resolver — the suspected cause. This object reads the numbers
 * and repeats them; it never changes one, never feeds the scan, and never touches
 * a connection.
 *
 * The shapes are the engine's own, taken from its log literals, and both are
 * accepted because either may be the only one a build prints. A line without
 * these numbers changes nothing, and half a pair is never published.
 */
object MasterDnsSyncedMtu {

    private val lock = Any()

    /** -1 until the engine has said. */
    @Volatile private var up = -1
    @Volatile private var down = -1

    /** The last line written, so a repeat of the same pair is not written twice. */
    @Volatile private var lastLogged = ""

    /** "not reported" is worth saying once, not every minute. */
    @Volatile private var notReportedLogged = false

    private val stateLine = Regex("""MTU state applied:\s*UP\s*=\s*(\d+)\s+DOWN\s*=\s*(\d+)""")
    private val uploadLine = Regex("""Selected Synced Upload MTU:\s*(\d+)""")
    private val downloadLine = Regex("""Selected Synced Download MTU:\s*(\d+)""")

    /** A new session starts with nothing measured, exactly like the scan bars. */
    fun reset() {
        synchronized(lock) {
            up = -1
            down = -1
            lastLogged = ""
            notReportedLogged = false
        }
    }

    /** Current pair, or null while the engine has not reported both halves. */
    fun pair(): Pair<Int, Int>? = synchronized(lock) {
        if (up > 0 && down > 0) up to down else null
    }

    /**
     * Called for every engine line, before the log's clamp.
     *
     * A line is taken only when it carries BOTH numbers: the engine prints them
     * together in either shape, and merging a lone half would quietly blend two
     * different reports into a pair that never existed. Writes the app-level line
     * the moment a complete pair arrives, and only when that pair differs from
     * the last one written.
     */
    fun offer(line: String) {
        val state = stateLine.find(line)
        val newUp = state?.groupValues?.get(1)?.toIntOrNull()
            ?: uploadLine.find(line)?.groupValues?.get(1)?.toIntOrNull()
        val newDown = state?.groupValues?.get(2)?.toIntOrNull()
            ?: downloadLine.find(line)?.groupValues?.get(1)?.toIntOrNull()
        if (newUp == null || newDown == null || newUp <= 0 || newDown <= 0) return
        val text = synchronized(lock) {
            up = newUp
            down = newDown
            val line = "Synced MTU — upload $up / download $down"
            if (line == lastLogged) return
            lastLogged = line
            line
        }
        ConnectionLog.record(text)
    }

    /**
     * The 60 s beat: the same pair again, so any log window carries it.
     *
     * Null once "not reported" has been said for this session — repeating an
     * absence every minute would bury the lines that matter.
     */
    fun beat(): String? = synchronized(lock) {
        if (up > 0 && down > 0) {
            "Synced MTU — upload $up / download $down"
        } else if (!notReportedLogged) {
            notReportedLogged = true
            "Synced MTU — not reported by engine"
        } else {
            null
        }
    }
}
