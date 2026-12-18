package com.msnguard.vpn.shard

/** Batch import — mirrors the reference's parseBatchConfig order and counting. */
object ShardImport {

    /** What one subscription body actually contained, line by line. */
    data class Counts(
        val rawLines: Int,
        val headers: Int,
        val exactDuplicates: Int,
        val invalid: Int,
        val parsed: Int,
    )

    data class Batch(val profiles: List<ShardProfile>, val counts: Counts)

    fun parseBatch(body: String?): List<ShardProfile> = parseBatchCounted(body).profiles

    /**
     * Decodes (base64 when the body is encoded), then reads every line once.
     *
     * Only a line that is byte-for-byte identical to an earlier one is dropped;
     * two links that merely look alike (same server, different fragment mask or
     * cipher suites) both stay. Comment lines (`#…`), blank lines and the
     * `name: value` subscription headers are counted as headers, not configs;
     * anything with a scheme that failed to parse is counted as invalid.
     */
    fun parseBatchCounted(body: String?): Batch {
        if (body.isNullOrEmpty()) return Batch(emptyList(), Counts(0, 0, 0, 0, 0))
        val decoded = ShardUtils.decode(body)
        val first = if (decoded.isNotEmpty()) tryParse(decoded) else null
        if (first != null && first.first.isNotEmpty()) return Batch(first.first, first.second)
        val raw = tryParse(body) ?: return Batch(emptyList(), Counts(0, 0, 0, 0, 0))
        return Batch(raw.first, raw.second)
    }

    private fun tryParse(text: String?): Pair<List<ShardProfile>, Counts>? {
        if (text.isNullOrEmpty()) return null
        val profiles = mutableListOf<ShardProfile>()
        val seen = HashSet<String>()
        var headers = 0
        var dups = 0
        var invalid = 0
        val lines = text.lines()
        for (raw in lines) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) { headers++; continue }
            // Subscription metadata lines ("STATUS=…", "remarks:…") carry no
            // scheme; they are headers even when they are not comments.
            if (!line.contains("://")) { headers++; continue }
            if (!seen.add(line)) { dups++; continue }
            // vmess json lines are not part of the SHARD pool
            if (line.startsWith("vmess://", ignoreCase = true)) { invalid++; continue }
            val p = parseOne(line)
            if (p == null) { invalid++; continue }
            TlsSettingsCheck.fixImportedAlpn(p)
            profiles.add(p)
        }
        return profiles to Counts(lines.size, headers, dups, invalid, profiles.size)
    }

    fun parseOne(line: String): ShardProfile? = try {
        when {
            line.startsWith(ShardType.VLESS.scheme, ignoreCase = true) -> VlessFmt.parse(line)
            line.startsWith(ShardType.TROJAN.scheme, ignoreCase = true) -> TrojanFmt.parse(line)
            line.startsWith(ShardType.SHADOWSOCKS.scheme, ignoreCase = true) -> ShadowsocksFmt.parse(line)
            line.startsWith("socks://", ignoreCase = true) || line.startsWith("socks5://", ignoreCase = true) -> SocksFmt.parse(line)
            // the reference reads hysteria2:// and hy2://; hysteria:// (v1) has
            // a different protocol and the core has no v1 client, so it is not
            // turned into a broken v2 node (it counts as invalid).
            line.startsWith(ShardType.HYSTERIA2.scheme, ignoreCase = true) || line.startsWith("hy2://", ignoreCase = true) -> Hysteria2Fmt.parse(line)
            line.startsWith(ShardType.WIREGUARD.scheme, ignoreCase = true) -> WireguardFmt.parse(line)
            else -> null
        }
    } catch (_: Exception) { null }
}
