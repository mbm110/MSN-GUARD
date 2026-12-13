package com.msnguard.vpn

/**
 * The TUN resolvers a chained session publishes.
 *
 * A chained session's upstream is a CONNECT-only SOCKS listener reached through
 * a WARP leg. It carries no UDP, and [ChainSocksFront] answers UDP ASSOCIATE
 * with an explicit refusal (counted, logged) rather than a silence. Any real
 * resolver address published on the chained interface is therefore a dead end:
 * the device sends its app queries there as UDP/53, the engine turns that into
 * one UDP ASSOCIATE per query, and the front refuses every one of them. That is
 * the field shape this exists to remove — a session that is up, whose Telegram
 * works over an already-resolved address, and where no site opens because the
 * query that would resolve it never leaves the device.
 *
 * The engines that own a fake-IP table answer DNS in-process instead. Hev's
 * mapdns answers ONLY queries addressed to its synthetic address, hands back an
 * address out of its own range, and turns the later connection to that address
 * back into a CONNECT that carries the domain name — and a named CONNECT is
 * something the chain already forwards, byte for byte, to the exit. So on those
 * engines the synthetic address is the only resolver published, and names reach
 * the exit as names. Zeptun's fake-IP table is the same shape on the same
 * synthetic address.
 *
 * BadVPN owns no such table: publishing the synthetic address there would
 * publish a resolver nothing answers. It keeps the list the chained path has
 * always published, so nothing about that engine's behaviour changes here.
 *
 * Engine-agnostic by design: this only decides which addresses go on the
 * interface. It does not start, tune or configure an engine, and it is used by
 * the chained builder alone — every other transport keeps its own publication.
 */
object ChainDns {

    /**
     * Resolvers for the chained interface, in the order the device will ask.
     *
     * [engine] is the same key [TunEngineManager] will start, read the same way,
     * so the interface and the engine can never disagree about which resolver
     * answers. [router] is the lwIP router of the chosen address plan — it is
     * the resolver a direct session publishes, and the one BadVPN keeps.
     */
    fun resolvers(engine: String, router: String): List<String> = when (engine) {
        TunEnginePref.HEV, TunEnginePref.ZEPTUN -> listOf(HevEngine.MAP_DNS_ADDRESS)
        // BadVPN: no fake-IP table, so its DNS really does travel as UDP. The
        // order is the one this path has always used.
        else -> listOf(router, "1.1.1.1", "8.8.8.8")
    }

    /** True when [resolvers] is the in-process synthetic resolver alone. */
    fun isMapDnsOnly(engine: String): Boolean =
        engine == TunEnginePref.HEV || engine == TunEnginePref.ZEPTUN
}
