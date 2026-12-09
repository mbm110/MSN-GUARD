package com.msnguard.vpn

/**
 * The Advance-setting page is GENERATED from the engine's own tuning file.
 *
 * Why generated and not a hand-written list: the tuning base is the engine's
 * schema. A hand-typed form drifts the moment the base changes — a key gets
 * added to the engine and silently becomes un-editable, or worse, the form
 * writes a key the engine no longer reads. Parsing
 * [TUNING_BASE_ASSET] means the form can never disagree with the file that is
 * actually appended to the config TOML.
 *
 * The base file is also the source of the DEFAULT value of every key, so the
 * editor only ever stores the user's DIFFERENCES from it: a config that was
 * never touched stays empty and keeps inheriting improved defaults, instead of
 * freezing today's numbers into every profile.
 */
object MasterDnsTuning {

    /** Asset the parser reads; also appended verbatim by MasterDnsEngine. */
    const val TUNING_BASE_ASSET = "masterdns_tuning_base.toml"

    /**
     * Owned by the Basic tab (it has its own field and help text), so the
     * Advance page must not render it — two widgets writing one key would
     * produce a duplicate key in the TOML, and the parser rejects that.
     */
    const val MTU_PARALLELISM_KEY = "MTU_TEST_PARALLELISM_RESOLVERS"

    /**
     * 3.4.84 (work 2): the logs-phase twin of [MTU_PARALLELISM_KEY].
     *
     * One box in the Basic tab, two engine keys. Both are written from that one
     * value ([render]), and neither may fall back to a literal: a fixed 32 in
     * this key was what made the boot-from-logs scan ignore the field.
     */
    const val MTU_PARALLELISM_LOGS_KEY = "MTU_TEST_PARALLELISM_LOGS"

    /**
     * 3.4.81: the one number the editor field writes and the base asset ships.
     *
     * parse() deliberately skips [MTU_PARALLELISM_KEY], so the field list never
     * carries it and every reader needs a default of its own. Keeping that
     * default here — instead of a literal 50 in three places and a base that
     * said 32 — is what makes an empty or invalid box land on the same value the
     * engine runs with.
     */
    const val DEFAULT_MTU_PARALLELISM = 50

    enum class Kind { BOOL, INT, FLOAT, TEXT, BALANCING, COMPRESSION }

    /** One editable key, with the value the base file ships. */
    data class Field(
        val section: String,
        val key: String,
        val defaultRaw: String,
        val kind: Kind,
    )

    /**
     * Keys rendered as a dropdown rather than a number box, because the engine
     * only accepts a small closed set and a typo there kills the session.
     * Values are the engine's own integers.
     */
    val BALANCING_OPTIONS: List<Pair<Int, String>> = listOf(
        1 to "Random",
        2 to "Round Robin",
        3 to "Least Loss",
        4 to "Lowest Latency",
        5 to "Hybrid Score",
        6 to "Loss Then Latency",
        7 to "Least Loss Top Random",
        8 to "Least Loss Top Round Robin",
    )

    val COMPRESSION_OPTIONS: List<Pair<Int, String>> = listOf(
        0 to "OFF",
        1 to "ZSTD",
        2 to "LZ4",
        3 to "ZLIB",
    )

    /**
     * Parses the tuning base. Section titles come from the `# --- title ---`
     * comments so the page's grouping is the file's own, and every key is
     * classified from its literal (true/false, quoted, integer, decimal).
     *
     * Identity keys are already absent from the base (the app prepends them),
     * but they are filtered here anyway: if a future base ever grows one, it
     * must not become user-editable and shadow the profile.
     */
    fun parse(toml: String): List<Field> {
        val out = mutableListOf<Field>()
        var section = ""
        for (raw in toml.lineSequence()) {
            val line = raw.trim()
            if (line.startsWith("# ---")) {
                section = line.removePrefix("#").trim().trim('-').trim()
                continue
            }
            if (line.isEmpty() || line.startsWith("#")) continue
            val key = line.substringBefore('=').trim()
            if (key.isEmpty() || !KEY_RE.matches(key)) continue
            if (MasterDnsEngine.isReserved(key)) continue
            if (key == MTU_PARALLELISM_KEY) continue
            // 3.4.84 (work 2): same reason — [render] is the only writer of
            // this key. If a future base ships one, it must not also become an
            // editable field, or the config would define it twice.
            if (key == MTU_PARALLELISM_LOGS_KEY) continue
            val value = line.substringAfter('=').trim()
            out.add(Field(section, key, value, kindOf(key, value)))
        }
        return out
    }

    /** Textual keys with a fixed, engine-defined set of values. */
    const val LOG_LEVEL_KEY = "LOG_LEVEL"

    /**
     * LOG_LEVEL values the engine's own parser recognises
     * (internal/logger/logger.go, parseLevel): DEBUG, INFO, WARN, ERROR.
     * WARNING and CRITICAL are accepted as aliases of WARN and ERROR, so the
     * canonical four are what the page offers.
     */
    val LOG_LEVELS: List<String> = listOf("DEBUG", "INFO", "WARN", "ERROR")

    /**
     * What the page shows for a stored value.
     *
     * The tuning base writes TEXT values in TOML quoting (`LOG_LEVEL = "INFO"`)
     * and parse() keeps the literal byte for byte, so the raw form would put
     * quotes on screen. Storage is untouched: format() re-adds them on write,
     * and sameValue() already compares with the quotes trimmed.
     */
    fun display(kind: Kind, raw: String): String =
        if (kind == Kind.TEXT) raw.trim().trim('"') else raw.trim()

    private val KEY_RE = Regex("^[A-Z][A-Z0-9_]*$")

    private fun kindOf(key: String, value: String): Kind = when {
        key == "RESOLVER_BALANCING_STRATEGY" -> Kind.BALANCING
        key.endsWith("COMPRESSION_TYPE") -> Kind.COMPRESSION
        value == "true" || value == "false" -> Kind.BOOL
        value.startsWith("\"") -> Kind.TEXT
        value.contains('.') -> Kind.FLOAT
        else -> Kind.INT
    }

    /** Values the user already overrode, parsed out of a stored advanced TOML. */
    fun overrides(advanced: String): Map<String, String> {
        val out = mutableMapOf<String, String>()
        for (raw in advanced.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val key = line.substringBefore('=').trim()
            if (key.isEmpty()) continue
            out[key] = line.substringAfter('=').trim()
        }
        return out
    }

    /**
     * Renders the advanced TOML to store for this config.
     *
     * Only differences from the base are written, plus [mtuParallelism] which
     * the Basic tab owns. [MasterDnsEngine.mergeTuningBase] drops the base's
     * copy of every key written here, so the result never carries a duplicate
     * key — the config parser rejects those outright.
     */
    fun render(fields: List<Field>, user: Map<String, String>, mtuParallelism: Int): String {
        val lines = mutableListOf<String>()
        for (field in fields) {
            val raw = user[field.key]?.trim().orEmpty()
            if (raw.isEmpty()) continue
            if (sameValue(field, raw, field.defaultRaw)) continue
            val rendered = format(field.kind, raw) ?: continue
            lines.add("${field.key} = $rendered")
        }
        lines.add("$MTU_PARALLELISM_KEY = $mtuParallelism")
        // 3.4.84 (work 2): the SAME number under the logs-phase key. The field is
        // one box ("Parallel MTU tests") and the engine has two scans — the full
        // roster and the logs roster — so the value the user typed must reach
        // both. It used to reach only the resolvers key, and the tuning base's
        // fixed `MTU_TEST_PARALLELISM_LOGS = 32` therefore decided every
        // boot-from-logs scan. That line is gone from the base; this one is the
        // only writer of the key, and mergeTuningBase drops the base's copy of
        // any key written here, so the config still defines each key once.
        lines.add("$MTU_PARALLELISM_LOGS_KEY = $mtuParallelism")
        return lines.joinToString("\n")
    }

    /** Compares a user value with the base default in the field's own terms. */
    private fun sameValue(field: Field, user: String, default: String): Boolean = when (field.kind) {
        Kind.BOOL -> user.equals(default, ignoreCase = true)
        Kind.INT, Kind.FLOAT, Kind.BALANCING, Kind.COMPRESSION ->
            user.toDoubleOrNull() != null && default.toDoubleOrNull() != null &&
                user.toDouble() == default.toDouble()
        Kind.TEXT -> user.trim('"') == default.trim('"')
    }

    /** Engine-ready literal, or null when the user's text is not valid. */
    fun format(kind: Kind, raw: String): String? = when (kind) {
        Kind.BOOL -> when (raw.lowercase()) {
            "true", "1", "on" -> "true"
            "false", "0", "off" -> "false"
            else -> null
        }
        Kind.INT -> raw.toLongOrNull()?.toString()
        Kind.FLOAT -> raw.toDoubleOrNull()?.let { if (raw.contains('.')) it.toString() else "$it" }
        Kind.BALANCING -> raw.toIntOrNull()?.takeIf { n -> BALANCING_OPTIONS.any { it.first == n } }?.toString()
        Kind.COMPRESSION -> raw.toIntOrNull()?.takeIf { n -> COMPRESSION_OPTIONS.any { it.first == n } }?.toString()
        Kind.TEXT -> "\"" + raw.trim('"').replace("\\", "\\\\").replace("\"", "\\\"") + "\""
    }

    /** True when every non-empty value on the page can be written. */
    fun firstInvalid(fields: List<Field>, user: Map<String, String>): Field? =
        fields.firstOrNull { field ->
            val raw = user[field.key]?.trim().orEmpty()
            raw.isNotEmpty() && format(field.kind, raw) == null
        }
}
