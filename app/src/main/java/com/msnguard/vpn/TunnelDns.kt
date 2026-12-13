package com.msnguard.vpn

/**
 * The TUN resolvers a device-wide session publishes.
 *
 * One decision, two call sites: the chained builder and the standalone Psiphon
 * builder. They used to carry their own copies of a resolver list, which is how
 * both ended up publishing a real resolver on a path that cannot answer it.
 *
 * The shape being removed: the chained upstream is a CONNECT-only SOCKS listener
 * reached through a WARP leg, and the standalone Psiphon upstream is a
 * CONNECT-only listener reached over the carrier — neither carries UDP, and
 * [ChainSocksFront] / Psiphon's listener answer UDP ASSOCIATE with an explicit
 * refusal. Any real resolver address published on such an interface is a dead
 * end: the device sends its app queries there as UDP/53, every query becomes one
 * refused flow, and the name never leaves the device. The field shape is a
 * session that is up, an app that already holds an address works, and no site
 * opens because the query that would resolve it died in the front.
 *
 * The engines that own a fake-IP table answer DNS in-process instead. Hev's
 * mapdns answers ONLY queries addressed to its synthetic address, hands back an
 * address out of its own range, and turns the later connection to that address
 * back into a CONNECT that carries the domain name — and a named CONNECT is
 * exactly what these two paths forward, byte for byte, to their upstream. On
 * those engines the synthetic address is the only resolver published, and names
 * reach the upstream as names. Zeptun's fake-IP table is the same shape on the
 * same synthetic address. Neither needs a tunnel to answer, so the query that
 * used to be dead before the upstream existed now cannot be.
 *
 * BadVPN owns no such table: publishing the synthetic address there would
 * publish a resolver that nothing answers, so it keeps the list these paths have
 * always published.
 *
 * Engine-agnostic by design: this only decides which addresses go on the
 * interface. It does not start, tune or configure an engine, and it is not used
 * by any other transport — Tor, SHARD, FOXY, MasterDNS, Lantern and the
 * WARP/MASQUE builders keep their own publication.
 */
object TunnelDns {

    /**
     * Resolvers for the interface, in the order the device will ask.
     *
     * [engine] is the same key [TunEngineManager] will start, read the same way,
     * so the interface and the engine can never disagree about which resolver
     * answers. [router] is the lwIP router of the chosen address plan — it is
     * the resolver BadVPN keeps.
     *
     * [realFallback] appends the two public resolvers these paths have always
     * published, after the synthetic one. The chained path passes false; the
     * standalone Psiphon path passes true, and the reason is the one thing the
     * synthetic address cannot do:
     *
     * the address exists only inside the TUN. An app's query reaches it because
     * the app's packets enter the TUN; the core's own queries do not, because
     * its sockets are protected out of the TUN, so for the core a list that holds
     * only the synthetic address is a list of nothing. And the core resolves
     * before it connects, while the engine that answers that address is started
     * after it connects — a closed loop. The 3.5 device log shows the loop closed
     * at both engines on this path (Zeptun: `resolve canceled` twice, then
     * `EstablishTunnelTimeout`, 1m0s; Hev: the same cancel then a dead session),
     * and the 3.5.8 log shows it closing again with `resolvers` reduced to the
     * synthetic address alone, while the same build connects on BadVPN, whose
     * list never lost 1.1.1.1 and 8.8.8.8.
     *
     * Order matters both ways: the synthetic address stays FIRST so app names are
     * still answered in-process by the engine and still reach the exit as names,
     * and the real resolvers sit behind it so the core can resolve through them
     * while the engine is not up yet.
     */
    fun resolvers(
        engine: String,
        router: String,
        realFallback: Boolean = false,
    ): List<String> = when (engine) {
        TunEnginePref.HEV, TunEnginePref.ZEPTUN ->
            if (realFallback) listOf(HevEngine.MAP_DNS_ADDRESS) + REAL_FALLBACK
            else listOf(HevEngine.MAP_DNS_ADDRESS)
        // BadVPN: no fake-IP table, so its DNS really does travel as UDP. The
        // order is the one these paths have always used.
        else -> listOf(router) + REAL_FALLBACK
    }

    /** The two public resolvers every Psiphon path has published since 3.5. */
    private val REAL_FALLBACK = listOf("1.1.1.1", "8.8.8.8")

    /** True when [resolvers] is the in-process synthetic resolver alone. */
    fun isMapDnsOnly(engine: String): Boolean =
        engine == TunEnginePref.HEV || engine == TunEnginePref.ZEPTUN
}
