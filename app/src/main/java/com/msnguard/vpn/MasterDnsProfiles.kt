package com.msnguard.vpn

/**
 * The two tuning presets offered above the Advance tab, and the way the page
 * decides which one a config is on.
 *
 * FAST is not a list of values: it IS the shipped tuning base. That base is the
 * profile tuned for this app, so deriving it means "every value still equals
 * its default", and applying it means writing the defaults back — no override
 * survives, which is exactly what the engine's merge wants.
 *
 * NORMAL is the same schema with 21 Advance keys moved to calmer numbers, plus
 * the Basic tab's parallelism field. Only the keys listed here may differ; a
 * profile must never touch a key the user did not name.
 *
 * The stored profile is DERIVED, never saved: `advanced` in the config already
 * says everything, so there is no new schema field, no migration, and no risk
 * of a stale label outliving the values it claims to describe.
 *
 * Not in either profile, on purpose:
 *  * LISTEN_IP / LISTEN_PORT — reserved; the app sets them (127.0.0.1:10886 on
 *    the VPN path, the user's own bind in proxy mode, where the engine's
 *    listener is the published proxy). None of this is in the profile.
 *  * SOCKS5_AUTH — reserved; the engine forces it off.
 *  * LOCAL_DNS_ENABLED / HTTP proxy / HTTP port — there is no HTTP proxy here.
 *  * Traffic warmup, warmup probes, keepalive — those belong to another client
 *    and have no key in this engine at all.
 */
object MasterDnsProfiles {

    enum class Kind { FAST, NORMAL, CUSTOM }

    /** Basic tab owns this one, so it is not in [fields] and needs its own value. */
    const val PARALLELISM_KEY = MasterDnsTuning.MTU_PARALLELISM_KEY

    const val FAST_PARALLELISM = "50"
    const val NORMAL_PARALLELISM = "100"

    /**
     * The Advance keys where NORMAL departs from the base, in the base's own
     * raw form. Everything absent here is identical in both profiles.
     */
    val NORMAL_OVERRIDES: Map<String, String> = linkedMapOf(
        "MIN_UPLOAD_MTU" to "40",
        "MIN_DOWNLOAD_MTU" to "300",
        "MAX_UPLOAD_MTU" to "140",
        "MAX_DOWNLOAD_MTU" to "3000",
        "MTU_TEST_TIMEOUT_RESOLVERS" to "2.5",
        "MTU_TEST_RETRIES_LOGS" to "5",
        "MTU_TEST_TIMEOUT_LOGS" to "2.5",
        "TUNNEL_PACKET_TIMEOUT_SECONDS" to "10.0",
        "DISPATCHER_IDLE_POLL_INTERVAL_SECONDS" to "0.020",
        "TX_CHANNEL_SIZE" to "2048",
        "RX_CHANNEL_SIZE" to "2048",
        "RESOLVER_UDP_CONNECTION_POOL_SIZE" to "64",
        "STREAM_QUEUE_INITIAL_CAPACITY" to "128",
        "ORPHAN_QUEUE_INITIAL_CAPACITY" to "32",
        "DNS_RESPONSE_FRAGMENT_STORE_CAPACITY" to "256",
        "UPLOAD_PACKET_DUPLICATION_COUNT" to "3",
        "DOWNLOAD_PACKET_DUPLICATION_COUNT" to "7",
        "UPLOAD_COMPRESSION_TYPE" to "2",
        "DOWNLOAD_COMPRESSION_TYPE" to "2",
        "PING_WATCHDOG_TIMEOUT_SECONDS" to "300",
        MasterDnsTuning.LOG_LEVEL_KEY to "WARN",
    )

    /**
     * The value a field should hold under [kind], in the page's display form:
     * the profile's number where it has one, otherwise the base default.
     */
    fun valueFor(kind: Kind, field: MasterDnsTuning.Field): String {
        val raw = if (kind == Kind.NORMAL) NORMAL_OVERRIDES[field.key] ?: field.defaultRaw
        else field.defaultRaw
        return MasterDnsTuning.display(field.kind, raw)
    }

    /**
     * Which profile the page is currently showing.
     *
     * Reads the effective values (what Save would write), never a stored label,
     * so a hand edit that happens to land on a profile's exact numbers reads as
     * that profile, and any other edit reads as Custom the moment it happens.
     */
    fun derive(fields: List<MasterDnsTuning.Field>, values: Map<String, String>, parallelism: String): Kind {
        val matchesFast = fields.all { matches(it, values[it.key], it.defaultRaw) }
        if (matchesFast && sameNumber(parallelism, FAST_PARALLELISM)) return Kind.FAST
        val matchesNormal = fields.all {
            matches(it, values[it.key], NORMAL_OVERRIDES[it.key] ?: it.defaultRaw)
        }
        if (matchesNormal && sameNumber(parallelism, NORMAL_PARALLELISM)) return Kind.NORMAL
        return Kind.CUSTOM
    }

    /** True when the page holds [kind]'s values exactly. */
    fun isExactly(
        kind: Kind,
        fields: List<MasterDnsTuning.Field>,
        values: Map<String, String>,
        parallelism: String,
    ): Boolean = when (kind) {
        Kind.FAST -> fields.all { matches(it, values[it.key], it.defaultRaw) } &&
            sameNumber(parallelism, FAST_PARALLELISM)
        Kind.NORMAL -> fields.all {
            matches(it, values[it.key], NORMAL_OVERRIDES[it.key] ?: it.defaultRaw)
        } && sameNumber(parallelism, NORMAL_PARALLELISM)
        Kind.CUSTOM -> false
    }

    /**
     * One value against one expected raw value, in the field's own terms.
     *
     * Numbers compare numerically so "10.0" and "10" agree, booleans ignore
     * case, and TEXT ignores the TOML quotes the page strips for display.
     */
    private fun matches(field: MasterDnsTuning.Field, shown: String?, expectedRaw: String): Boolean {
        val value = shown?.trim().orEmpty()
        if (value.isEmpty()) return false
        return when (field.kind) {
            MasterDnsTuning.Kind.BOOL -> value.equals(expectedRaw.trim(), ignoreCase = true)
            MasterDnsTuning.Kind.TEXT -> value.trim('"') == expectedRaw.trim('"')
            else -> {
                val a = value.toDoubleOrNull()
                val b = expectedRaw.trim().toDoubleOrNull()
                a != null && b != null && a == b
            }
        }
    }

    private fun sameNumber(a: String, b: String): Boolean =
        a.trim().toDoubleOrNull()?.let { it == b.toDoubleOrNull() } == true
}
