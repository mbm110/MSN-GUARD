package com.msnguard.vpn

/**
 * 3.4.71: the resolver-scan numbers a DNS connect shows while it is scanning.
 *
 * The field log for 3.4.69 (StormDNS, 2026-12-08 11:34) spends 46 seconds
 * scanning 7629 resolvers before the first healthy one and 15 more before the
 * engine declares the early connect. Through all of that the UI said a bare
 * "Connecting…", because the engine's own progress lines only went to
 * [MasterDnsEngine.record] and on into the log. This object is the live copy:
 * it is fed from that same `record()` tap and read by the DNS bar and the MAIN
 * screen, so what is shown is what the engine actually reported.
 *
 * Only lines that carry a real count are accepted. The engine also prints
 * `WD_PROGRESS phase=… percent=…`, which has no counts at all — a percentage
 * with no denominator is not turned into "3 / 7", so a session that has printed
 * nothing else keeps the plain "Connecting…" row the prompt asks for instead of
 * showing `0 / 0`.
 */
object DnsScanProgress {

    data class State(val done: Int, val total: Int, val healthy: Int)

    @Volatile
    private var state: State? = null

    private val lock = Any()

    /** ANSI SGR, as the engine emits on a colour-capable stdout. */
    private val ansi = Regex("\u001B\\[[0-9;]*m")

    /** The engine's inline colour markup: `<cyan>`, `</green>`, … */
    private val tag = Regex("</?[a-zA-Z]+>")

    /**
     * ` Accepted (16/7629): <ip> via <method> | upload=… | download=… |
     *   totals: valid=8, rejected=2101`
     *
     * The counter is the engine's own: the first number is how many resolvers it
     * has settled a verdict on, the second is the list it is working through.
     */
    private val verdict = Regex("""\b(Accepted|Rejected) \((\d+)/(\d+)\)""")

    private val totals = Regex("""totals: valid=(\d+), rejected=(\d+)""")

    /** `WD_SCAN event=complete total=7629 valid=41 rejected=7588` */
    private val complete =
        Regex("""WD_SCAN event=complete total=(\d+) valid=(\d+) rejected=(\d+)""")

    /**
     * The same three facts under a keyed spelling. The shipped binaries print
     * the two shapes above; accepting this one means a newer engine that starts
     * printing counts this way shows up in the UI without a client change.
     */
    private val keyed =
        Regex("""WD_PROGRESS\b.*\bcompleted=(\d+).*\btotal=(\d+).*\bvalid=(\d+)""")

    fun reset() {
        synchronized(lock) { state = null }
    }

    fun current(): State? = state

    /**
     * 3.4.72: the same state from a caller that already holds the three
     * numbers — the SlipNet display scan — through the same sanity gate, so a
     * wrong figure is refused here exactly as it is on the engine's lines.
     */
    fun update(done: Int, total: Int, healthy: Int) {
        val next = sane(done, total, healthy) ?: return
        synchronized(lock) { state = next }
    }

    /**
     * 3.4.72: one tick of the SlipNet display scan. `done` is the scan's
     * `settled` (final verdicts, 3.4.66), so it reaches the total only when the
     * scan has really finished. False once the run is cancelled — Connected, a
     * disconnect, or the scan ending — and then nothing is painted.
     */
    fun updateFrom(settled: Int, total: Int, healthy: Int, cancelled: Boolean): Boolean {
        if (cancelled) return false
        update(settled, total, healthy)
        return true
    }

    /**
     * Feeds one engine line. Anything that does not carry a full, sane set of
     * numbers leaves the state untouched.
     */
    fun offer(line: String) {
        if (line.isEmpty()) return
        val text = tag.replace(ansi.replace(line, ""), "")
        val next = parse(text) ?: return
        synchronized(lock) { state = next }
    }

    private fun parse(text: String): State? {
        complete.find(text)?.let { m ->
            val total = m.groupValues[1].toIntOrNull() ?: return null
            val valid = m.groupValues[2].toIntOrNull() ?: return null
            return sane(total, total, valid)
        }
        keyed.find(text)?.let { m ->
            val done = m.groupValues[1].toIntOrNull() ?: return null
            val total = m.groupValues[2].toIntOrNull() ?: return null
            val valid = m.groupValues[3].toIntOrNull() ?: return null
            return sane(done, total, valid)
        }
        verdict.find(text)?.let { m ->
            val done = m.groupValues[2].toIntOrNull() ?: return null
            val total = m.groupValues[3].toIntOrNull() ?: return null
            // A verdict line always carries the running totals; without them the
            // healthy count is unknown, and an unknown count is not painted.
            val valid = totals.find(text)?.groupValues?.get(1)?.toIntOrNull() ?: return null
            return sane(done, total, valid)
        }
        return null
    }

    /**
     * Refuses anything the engine could not have meant: no denominator, a
     * counter past its own total, or more healthy resolvers than settled ones.
     * A wrong number on this row is worse than no number.
     */
    private fun sane(done: Int, total: Int, healthy: Int): State? =
        if (total > 0 && done in 0..total && healthy in 0..done) State(done, total, healthy) else null

    /**
     * The one line both surfaces print:
     * `Connecting… · Scanning resolvers 16 / 7629 · 8 healthy`.
     *
     * [label] is the row's own word ("Connecting…" or "Verifying…") and
     * [template] is the translated `Scanning resolvers %s / %s · %s healthy`, so
     * the activity can hand in either language and the numbers stay the same.
     * Null when nothing has been measured yet.
     */
    fun line(label: String, template: String): String? {
        val s = state ?: return null
        var out = template.replace("%d", "%s")
        val parts = out.split("%s")
        val sb = StringBuilder()
        val args = listOf(s.done, s.total, s.healthy)
        for ((i, p) in parts.withIndex()) {
            sb.append(p.replace("%%", "%"))
            if (i < args.size && i < parts.size - 1) sb.append(args[i].toString())
        }
        return "$label · $sb"
    }
}
