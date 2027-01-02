package com.msnguard.vpn

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 * MasterDNS config storage (3.4.31, header-toggle step 2).
 *
 * One JSON list under a single profiled preference; each entry mirrors the
 * fields PingNG's ProfileItem carries for a MasterDNS profile (domain, key,
 * method, advanced TOML, resolvers, fast-mode flag) minus the DNSTT/SSH
 * branches we do not ship.
 *
 * The encryption key is stored through [SecureStore] (AndroidKeyStore-backed),
 * NOT in the JSON — the JSON is exportable/shareable and must never carry the
 * secret. The entry references the key by its SecureStore alias.
 *
 * Storage is profiled like every other user setting: Profile B's DNS configs
 * are independent of Profile A's.
 */
object MasterDnsConfigs {

    /** Where the JSON list of configs lives (profiled automatically). */
    private const val PREF_KEY = "masterdns_configs"
    /** Prefix for each config's encryption key inside SecureStore. */
    private const val KEY_PREFIX = "masterdns_key_"
    /** Schema marker written by 3.4.37+. Its absence = a pre-3.4.37 entry. */
    private const val SCHEMA_KEY = "schema"
    /** 3 (3.4.46): entries carry an [Config.engine] and a CottenDNS block.
     *  4 (3.4.51): entries also carry a SlipNet block. */
    private const val SCHEMA_VERSION = 4
    /** 3.4.51 lock state, kept inside the same entry (see [Config.isLocked]). */
    private const val KEY_LOCKED = "locked"
    private const val KEY_LOCK_HASH = "lockHash"
    private const val KEY_EXPIRES = "expires"
    private const val KEY_RESHARE = "reshare"
    private const val KEY_DEVICE = "deviceId"
    private const val KEY_HIDE_RESOLVERS = "hideResolvers"

    /**
     * 3.4.90: how many healthy resolvers the session waits for before it
     * connects — Basic Setting → DNS → "Healthy resolvers before connect".
     *
     * 8 is not a new number: it is what the engine already derived
     * (`max(uploadSetup, downloadSetup)` with the shipped duplication counts)
     * and what `poolActiveFloor` uses, so a config that never touches the row
     * behaves exactly as it did before this build.
     */
    const val HEALTHY_RESOLVERS_DEFAULT = 8

    /**
     * The three values the dropdown offers. 8 is the default; 32 and 40 exist
     * because the session MTU's cohort is this same number — a wider cohort is
     * the only way the download side can move above the weakest resolvers.
     */
    val HEALTHY_RESOLVERS_OPTIONS: List<Int> = listOf(8, 32, 40)

    const val ENGINE_STORM = "storm"

    // 3.4.51: "MasterDNS" is not a separate engine. It is the SAME client as
    // StormDNS — same binary, same config, same connection — offered under the
    // name most profiles are known by. An alias, so nothing downstream can
    // drift: every StormDNS branch treats it identically via [isStorm], and
    // both ids export to the same `masterdns://` link.
    const val ENGINE_MASTERDNS = "masterdns"

    const val ENGINE_COTTEN = "cotten"

    // 3.4.51: the SlipNet engines, one constant per engine MODE (the strings
    // are SlipNet's own TunnelType names). NoizDNS is "sayedns", not
    // "noizdns" — that is the name its profiles and links actually carry.
    const val ENGINE_DNSTT = "dnstt"
    const val ENGINE_DNSTT_SSH = "dnstt_ssh"
    const val ENGINE_SAYEDNS = "sayedns"
    const val ENGINE_SAYEDNS_SSH = "sayedns_ssh"
    const val ENGINE_VAYDNS = "vaydns"
    const val ENGINE_VAYDNS_SSH = "vaydns_ssh"
    const val ENGINE_SOAR = "soar"
    const val ENGINE_SOAR_SSH = "soar_ssh"

    /**
     * Every mode in dropdown order.
     *
     * [ENGINE_MASTERDNS] comes first because it is the name users look for, and
     * it is the same client as [ENGINE_STORM] — see [isStorm]. StormDNS keeps
     * its own row so existing configs keep reading "StormDNS".
     */
    val engines = listOf(
        ENGINE_MASTERDNS,
        ENGINE_STORM,
        ENGINE_COTTEN,
        ENGINE_DNSTT,
        ENGINE_DNSTT_SSH,
        ENGINE_SAYEDNS,
        ENGINE_SAYEDNS_SSH,
        ENGINE_VAYDNS,
        ENGINE_VAYDNS_SSH,
        ENGINE_SOAR,
        ENGINE_SOAR_SSH,
    )

    /** The eight SlipNet modes — the ones [SlipNetEngine] can run. */
    val slipnetEngines = listOf(
        ENGINE_DNSTT,
        ENGINE_DNSTT_SSH,
        ENGINE_SAYEDNS,
        ENGINE_SAYEDNS_SSH,
        ENGINE_VAYDNS,
        ENGINE_VAYDNS_SSH,
        ENGINE_SOAR,
        ENGINE_SOAR_SSH,
    )

    fun isSlipNet(engine: String?): Boolean = engine != null && engine in slipnetEngines

    /**
     * MasterDNS and StormDNS are ONE engine: same libstormdns.so client, same
     * config, same connection. Every branch that means "the StormDNS client"
     * must ask this, never compare against [ENGINE_STORM] alone — otherwise a
     * MasterDNS profile would fall through to a different engine's path.
     */
    fun isStorm(engine: String?): Boolean =
        engine == ENGINE_STORM || engine == ENGINE_MASTERDNS

    /** Soar is the only engine here that speaks SOCKS5 itself. */
    fun isSoar(engine: String?): Boolean = engine == ENGINE_SOAR || engine == ENGINE_SOAR_SSH

    fun isVaydns(engine: String?): Boolean =
        engine == ENGINE_VAYDNS || engine == ENGINE_VAYDNS_SSH

    /** The *_ssh modes take the SSH hop after the engine is up. */
    fun isSshMode(engine: String?): Boolean = engine?.endsWith("_ssh") == true

    private val SLIPNET_LABELS = mapOf(
        ENGINE_DNSTT to "DNSTT",
        ENGINE_DNSTT_SSH to "DNSTT+SSH",
        ENGINE_SAYEDNS to "NoizDNS",
        ENGINE_SAYEDNS_SSH to "NoizDNS+SSH",
        ENGINE_VAYDNS to "VayDNS",
        ENGINE_VAYDNS_SSH to "VayDNS+SSH",
        ENGINE_SOAR to "Soar",
        ENGINE_SOAR_SSH to "Soar+SSH",
    )

    /** Display name of an engine id, without needing a stored config. */
    fun engineLabelFor(engine: String?): String {
        SLIPNET_LABELS[engine]?.let { return Strings.t(it) }
        return when (engine) {
            ENGINE_COTTEN -> Strings.t("CottenDNS")
            ENGINE_MASTERDNS -> Strings.t("MasterDNS")
            else -> Strings.t("StormDNS")
        }
    }

    /** Pinging state is not persisted; only the configs themselves are. */
    data class Config(
        /** Stable random id; also the SecureStore key suffix. */
        val id: String,
        /** User-chosen display name. */
        val remark: String,
        /** The tunnel domain, e.g. v.example.com. */
        val domain: String,
        /** 0..5 — must match the server's DATA_ENCRYPTION_METHOD. */
        val method: Int,
        /** Resolvers, one per line, in the engine's accepted formats. */
        val resolvers: String,
        /**
         * Which list reaches the engine (3.4.45): one of
         * [MasterDnsResolvers.sources]. When it names a built-in, [resolvers]
         * is empty by design — the text comes from assets, so a config never
         * carries a megabyte of copied resolver lines.
         */
        val resolverSource: String = MasterDnsResolvers.DEFAULT_SOURCE,
        /** Advanced TOML overrides (reserved keys filtered on save). */
        val advanced: String,
        /** PingNG's "Fast mode": reuse the last valid resolver cache. */
        val fastMode: Boolean,
        /**
         * 3.4.90: how many healthy resolvers the session waits for before it
         * starts (one of [HEALTHY_RESOLVERS_OPTIONS]). Rendered into the TOML as
         * MTU_EARLY_START_TARGET, which is both the engine's early-start gate
         * and the cohort its download MTU is chosen against.
         */
        val healthyResolvers: Int = HEALTHY_RESOLVERS_DEFAULT,
        /**
         * Which DNS engine serves this profile (3.4.46): [ENGINE_STORM] or
         * [ENGINE_COTTEN]. Only this field decides which engine runs; both
         * settings blocks are always stored, so switching never discards the
         * other engine's choices.
         */
        val engine: String = ENGINE_STORM,
        /** CottenDNS tuning, kept even while the engine is Storm. */
        val cotten: CottenDnsSettings = CottenDnsSettings.DEFAULTS,
        /**
         * 3.4.51: SlipNet tuning (all eight SlipNet modes share this block).
         * Stored for every config, like [cotten], so switching engines never
         * discards another engine's choices.
         */
        val slipnet: SlipNetSettings = SlipNetSettings.DEFAULTS,
        /**
         * 3.4.51 locked profiles. Every field here is "not locked" by default,
         * so a config written by any earlier build — and every plain link —
         * loads exactly as it did before. The data a lock hides is NOT removed
         * from the model: it has to reach the engine for the profile to connect.
         * The lock decides what the UI may render and what may be exported.
         */
        val isLocked: Boolean = false,
        /** `saltHex:hashHex`, SHA-256(salt + admin password) — never the password. */
        val lockPasswordHash: String = "",
        /** Epoch millis; 0 means the profile never expires. */
        val expirationDate: Long = 0L,
        /** Whether the recipient may re-share this locked profile. */
        val allowSharing: Boolean = false,
        /** Target phone id (16 hex chars); empty means any device. */
        val boundDeviceId: String = "",
        /** Resolvers kept for the engine but never shown in the editor. */
        val resolversHidden: Boolean = false,
    )

    private fun storage(context: Context) = context.profiled()

    // ---- serialization ----

    fun list(context: Context): MutableList<Config> {
        val raw = storage(context).getString(PREF_KEY, null) ?: return mutableListOf()
        return try {
            val out = mutableListOf<Config>()
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                out.add(Config(
                    id = o.optString("id"),
                    remark = o.optString("remark"),
                    domain = o.optString("domain"),
                    method = o.optInt("method", 1),
                    resolvers = o.optString("resolvers"),
                    // 3.4.45: entries written before this field existed have
                    // no "source". A filled box is their custom text (kept as
                    // it is); an empty one means they never chose a list, so
                    // they take the default built-in.
                    // 3.4.64: a saved list is a source too, so the lists this
                    // device saved are passed in — otherwise a config that
                    // names one would read back as Custom the next time the
                    // list is loaded.
                    resolverSource = MasterDnsResolvers.normalize(
                        o.optString("source").takeIf { it.isNotBlank() },
                        o.optString("resolvers"),
                        SavedResolverLists.all(context),
                    ),
                    advanced = o.optString("advanced"),
                    // 3.4.37: the Fast switch is now real (the engine reads
                    // STARTUP_MODE from it). Entries written before this build
                    // carry "fast" = false ONLY because the old editor hardcoded
                    // it — the engine ignored the flag and always behaved as
                    // fast=on. Honoring that stale false would silently turn
                    // every upgraded config into a full 7000-resolver scan, so
                    // a schema-less entry migrates to true. From schema 2 on,
                    // the stored value is the user's actual choice.
                    fastMode = if (o.has(SCHEMA_KEY)) o.optBoolean("fast", true) else true,
                    // 3.4.90: absent on every entry written before this build —
                    // those get the default, which is what they already ran. A
                    // stored value outside the three options (a hand-edited
                    // file) falls back to the default rather than reaching the
                    // engine as a number the UI cannot show.
                    healthyResolvers = o.optInt("healthy", HEALTHY_RESOLVERS_DEFAULT)
                        .takeIf { it in HEALTHY_RESOLVERS_OPTIONS } ?: HEALTHY_RESOLVERS_DEFAULT,
                    // 3.4.46: no "engine" means an entry written before the
                    // CottenDNS engine existed — it is a StormDNS profile.
                    engine = o.optString("engine").takeIf { it in engines } ?: ENGINE_STORM,
                    cotten = CottenDnsSettings.fromJson(o.optJSONObject("cotten")),
                    slipnet = SlipNetSettings.fromJson(o.optJSONObject("slipnet")),
                    // 3.4.51: absent on every entry written before this build,
                    // which is why the defaults are "not locked".
                    isLocked = o.optBoolean(KEY_LOCKED, false),
                    lockPasswordHash = o.optString(KEY_LOCK_HASH),
                    expirationDate = o.optLong(KEY_EXPIRES, 0L),
                    allowSharing = o.optBoolean(KEY_RESHARE, false),
                    boundDeviceId = o.optString(KEY_DEVICE),
                    resolversHidden = o.optBoolean(KEY_HIDE_RESOLVERS, false),
                ))
            }
            out
        } catch (_: Exception) {
            mutableListOf()
        }
    }

    private fun save(context: Context, configs: List<Config>) {
        val arr = JSONArray()
        for (c in configs) {
            arr.put(JSONObject().apply {
                put("id", c.id)
                put("remark", c.remark)
                put("domain", c.domain)
                put("method", c.method)
                put("resolvers", c.resolvers)
                put("source", c.resolverSource)
                put("advanced", c.advanced)
                put("fast", c.fastMode)
                // 3.4.90: written only when it is not the default, so every
                // config that never touched the row keeps its old JSON.
                if (c.healthyResolvers != HEALTHY_RESOLVERS_DEFAULT) {
                    put("healthy", c.healthyResolvers)
                }
                put("engine", c.engine)
                put("cotten", c.cotten.toJson())
                put("slipnet", c.slipnet.toJson())
                // 3.4.51 lock state. Written only when set, so an ordinary
                // config's JSON stays byte-for-byte what it was.
                if (c.isLocked) put(KEY_LOCKED, true)
                if (c.lockPasswordHash.isNotEmpty()) put(KEY_LOCK_HASH, c.lockPasswordHash)
                if (c.expirationDate > 0L) put(KEY_EXPIRES, c.expirationDate)
                if (c.allowSharing) put(KEY_RESHARE, true)
                if (c.boundDeviceId.isNotEmpty()) put(KEY_DEVICE, c.boundDeviceId)
                if (c.resolversHidden) put(KEY_HIDE_RESOLVERS, true)
                put(SCHEMA_KEY, SCHEMA_VERSION)
            })
        }
        storage(context).edit().putString(PREF_KEY, arr.toString()).apply()
    }

    fun upsert(context: Context, config: Config) {
        val configs = list(context)
        val idx = configs.indexOfFirst { it.id == config.id }
        if (idx >= 0) configs[idx] = config else configs.add(config)
        save(context, configs)
    }

    fun delete(context: Context, id: String) {
        val configs = list(context)
        configs.removeAll { it.id == id }
        save(context, configs)
        removeKey(context, id)
    }

    fun byId(context: Context, id: String): Config? =
        list(context).firstOrNull { it.id == id }

    // ---- the encryption key, stored separately ----

    fun keyAlias(id: String): String = KEY_PREFIX + id

    fun putKey(context: Context, id: String, key: String) {
        SecureStore.putSecret(context, keyAlias(id), key)
    }

    fun getKey(context: Context, id: String): String =
        SecureStore.getSecret(context, keyAlias(id))

    private fun removeKey(context: Context, id: String) {
        SecureStore.removeSecret(context, keyAlias(id))
    }

    // ---- share-link codec (MasterDNS-only, no DNSTT) ----
    //
    // Two families, both decoded:
    //  1. PingNG's compact links — "PingNG-MasterDNS://<b64>" and "pmd://2/<b64>"
    //     and "pmd://p?<b64>" — DEFLATE(raw-deflate(json, optional preset
    //     dictionary), urlsafe-b64. We do not EMIT these; we only read them, so
    //     a user moving from PingNG can paste their link.
    //  2. Plain "masterdns://" — our own simple scheme: urlsafe-b64 of a JSON
    //     object {remark, domain, method, resolvers, key}. Also what the QR
    //     generator encodes.
    //
    // The decode is best-effort and never throws: an unrecognized or malformed
    // link returns null and the UI asks for manual entry.

    fun decodeShareLink(
        link: String,
        keyHolder: MutableList<String> = mutableListOf(),
    ): Config? {
        val text = link.trim()
        return when {
            // 3.4.51: MSN's own lock, for the engines SlipNet cannot read. It is
            // checked FIRST because the branches below are prefix tests and this
            // text must never reach one of them. The inner link is a PLAIN
            // engine link, so it goes back through this same function — that is
            // what keeps the SecureStore key on the normal import path.
            text.startsWith(MsnLockLink.SCHEME, ignoreCase = true) ->
                MsnLockLink.decode(text)?.let { terms ->
                    decodeShareLink(terms.link, keyHolder)?.copy(
                        isLocked = true,
                        lockPasswordHash = terms.passwordHash,
                        expirationDate = terms.expiration,
                        allowSharing = terms.allowSharing,
                        boundDeviceId = terms.boundDeviceId,
                        resolversHidden = terms.resolversHidden,
                    )
                }
            // 3.4.51: masterdns:// yields the MasterDNS label. StormDNS and
            // MasterDNS are the same client, and this scheme is the name the
            // link itself carries — so the imported profile reads "MasterDNS"
            // while an existing StormDNS config keeps its own label.
            text.startsWith(SCHEME_STORM, ignoreCase = true) ->
                decodePayload(text.substring(SCHEME_STORM.length), ENGINE_MASTERDNS, keyHolder)
            // 3.4.47: WhiteDNS emits "stormdns://" for its Storm profiles. It is
            // INPUT ONLY — our own Storm export stays masterdns:// so links
            // already pasted around keep working.
            text.startsWith(SCHEME_STORM_WHITEDNS, ignoreCase = true) ->
                decodePayload(text.substring(SCHEME_STORM_WHITEDNS.length), ENGINE_STORM, keyHolder)
            text.startsWith(SCHEME_COTTEN, ignoreCase = true) ->
                decodePayload(text.substring(SCHEME_COTTEN.length), ENGINE_COTTEN, keyHolder)
            // 3.4.84 (supplementary 1): Soar's own scheme. WhiteDNS writes the
            // SAME `whitedns.profile` envelope for it, so the payload goes
            // through decodePayload and is recognised by its schema — but the
            // server block carries `public_key` instead of `encryption_key`,
            // and the profile carries a `soarSettings` object. decodeWhiteDns
            // owns that difference; the key never reaches SecureStore because a
            // Soar public key is not a secret (see SlipNetSettings).
            text.startsWith(SCHEME_SOAR, ignoreCase = true) ->
                decodePayload(text.substring(SCHEME_SOAR.length), ENGINE_SOAR, keyHolder)
            // 3.4.51: SlipNet's own scheme. The public key travels INSIDE the
            // profile (it is not a secret), so keyHolder stays empty and the
            // importer must not demand a SecureStore key for it.
            // 3.4.51: an encrypted single profile decrypts first and parses
            // through SlipNetLink.decodeRecord — see SlipNetLink.decode.
            text.startsWith(SlipNetCrypto.SCHEME_ENC, ignoreCase = true) ->
                SlipNetLink.decode(text)
            text.startsWith(SlipNetLink.SCHEME, ignoreCase = true) ->
                SlipNetLink.decode(text)
            text.startsWith("PingNG-MasterDNS://", ignoreCase = true) ->
                decodePingNg(text.substring("PingNG-MasterDNS://".length))
            text.startsWith("pmd://", ignoreCase = true) ->
                decodePingNg(text.substringAfter("pmd://").substringAfter('/').substringAfter('?').trimStart('d', '='))
            else -> null
        }
    }

    /**
     * Scheme a share link carries, per engine (3.4.51): MasterDNS keeps
     * `masterdns://`, StormDNS is `stormdns://`, Cotten is `cottendns://`.
     * Both Storm-family schemes stay importable, so no old link breaks.
     */
    const val SCHEME_STORM = "masterdns://"
    const val SCHEME_COTTEN = "cottendns://"
    /**
     * `stormdns://` — WhiteDNS's Storm scheme, which 3.4.51 also EMITS for our
     * own StormDNS profiles so the label round-trips (MasterDNS keeps
     * `masterdns://`). Import accepts both, so no earlier link breaks.
     */
    const val SCHEME_STORM_WHITEDNS = "stormdns://"

    /**
     * 3.4.84 (supplementary 1): Soar's scheme. WhiteDNS's emergency configs ship
     * three links — soar://, cottendns://, masterdns:// — and this one used to be
     * invisible to [extractShareLinks] (the scheme list simply did not name it),
     * so an import of that file silently landed with two of the three.
     */
    const val SCHEME_SOAR = "soar://"

    /** WhiteDNS profile envelope (3.4.47). */
    private const val WHITEDNS_SCHEMA = "whitedns.profile"
    private const val WHITEDNS_VERSION = 1

    fun encodeShareLink(config: Config, key: String): String {
        // 3.4.51: a SlipNet profile carries its PUBLIC key inside the profile
        // and has no SecureStore secret, so it travels in SlipNet's own
        // slipnet:// layout instead of this JSON envelope.
        if (isSlipNet(config.engine)) return SlipNetLink.encode(config)
        val json = JSONObject().apply {
            put("remark", config.remark)
            put("domain", config.domain)
            put("method", config.method)
            put("resolvers", config.resolvers)
            // 3.4.45: a built-in config carries no text, so the choice itself has
            // to travel or the recipient would silently land on the default.
            put("source", config.resolverSource)
            put("key", key)
            // 3.4.47: Fast and the Advance overrides are part of the profile; a
            // link that dropped them produced a config that behaved differently
            // from the one it was copied from.
            put("fast", config.fastMode)
            // 3.4.90: the early-start target travels with the profile too — a
            // link that dropped it would hand the recipient a profile that waits
            // for a different number of resolvers than the one it was copied
            // from, which is exactly the divergence 3.4.45/3.4.47 fixed for the
            // source and Fast. Omitted at the default, so a link written by an
            // older build and one written now stay the same shape.
            if (config.healthyResolvers != HEALTHY_RESOLVERS_DEFAULT) {
                put("healthy", config.healthyResolvers)
            }
            if (config.advanced.isNotBlank()) put("advanced", config.advanced)
            // 3.4.46: the engine and its settings travel with the profile. A
            // Storm link omits the block, so an older app reads it unchanged.
            if (config.engine == ENGINE_COTTEN) {
                put("engine", ENGINE_COTTEN)
                put("cotten", config.cotten.toJson())
            }
        }
        val b64 = android.util.Base64.encodeToString(
            json.toString().toByteArray(Charsets.UTF_8),
            android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP,
        )
        // 3.4.51: the label survives a round trip. StormDNS exports
        // stormdns:// and the MasterDNS alias exports masterdns://; both are
        // accepted on import, so a link already pasted around still works —
        // it simply reads back as MasterDNS, which is the same client.
        val scheme = when (config.engine) {
            ENGINE_COTTEN -> SCHEME_COTTEN
            ENGINE_STORM -> SCHEME_STORM_WHITEDNS
            else -> SCHEME_STORM
        }
        return scheme + b64
    }

    /**
     * 3.4.51: the Export dialog's locked output for the three MSN engines.
     *
     * The inner payload is exactly the plain link this app already emits, so a
     * recipient that decrypts it needs no second parser. [key] is the
     * SecureStore secret of the profile (`""` for none).
     */
    fun encodeMsnLocked(
        config: Config,
        key: String,
        password: String,
        expirationDays: Int,
        allowResharing: Boolean,
        boundDeviceId: String,
        hideResolvers: Boolean,
    ): String? {
        val inner = encodeShareLink(config, key)
        return MsnLockLink.encode(
            inner = inner,
            password = password,
            expirationDays = expirationDays,
            allowSharing = allowResharing,
            boundDeviceId = boundDeviceId,
            resolversHidden = hideResolvers,
        )
    }

    /**
     * 3.4.51: re-export of a locked MSN profile.
     *
     * Same terms, same password hash — a re-share never re-locks. Returns null
     * when the recipient is not allowed to re-share, so the caller says so
     * instead of handing out a link.
     */
    fun encodeMsnReshare(config: Config, key: String): String? {
        if (!config.allowSharing) return null
        val inner = encodeShareLink(config, key)
        return MsnLockLink.reseal(config, inner)
    }

    /**
     * 3.4.48: the name a config's engine shows to the user.
     *
     * The tag on a card, the MAIN detail line, the protocol chip and the
     * service's "starting" notice all print this, so one mapping keeps them
     * from disagreeing with each other. A config written before the engine
     * field existed has no engine and is Storm — the same fallback load()
     * already applies, so an old config never shows a wrong name.
     */
    fun engineLabel(config: Config?): String = engineLabelFor(config?.engine ?: ENGINE_STORM)

    /**
     * 3.4.47: one payload, two shapes.
     *
     * Our own flat object is {remark, domain, method, resolvers, source, key}
     * (+ engine/cotten, + fast/advanced). WhiteDNS wraps the same facts in a
     * schema'd envelope — {"schema","version","profile":{name,server,…}} — so
     * the presence of "schema"/"profile" picks the reader. Both are
     * base64url; a fragment or query is not part of the payload.
     */
    private fun decodePayload(payload: String, engine: String, keyHolder: MutableList<String>): Config? {
        val clean = payload.trim().substringBefore('#').substringBefore('?').trim()
        if (clean.isEmpty()) return null
        val json = try {
            JSONObject(String(decodeBase64(clean), Charsets.UTF_8))
        } catch (_: Exception) { return null }
        return if (json.has("schema") || json.has("profile")) {
            decodeWhiteDns(json, engine, keyHolder)
        } else {
            decodePlain(json, engine, keyHolder)
        }
    }

    /** URL-safe first (what both apps write), standard alphabet second. */
    private fun decodeBase64(payload: String): ByteArray {
        val padded = payload.padEnd(payload.length + ((4 - payload.length % 4) % 4), '=')
        return try {
            android.util.Base64.decode(padded, android.util.Base64.URL_SAFE)
        } catch (_: Exception) {
            android.util.Base64.decode(padded, android.util.Base64.DEFAULT)
        }
    }

    private fun decodePlain(json: JSONObject, engine: String, keyHolder: MutableList<String>): Config? {
        val domain = json.optString("domain").trim()
        if (domain.isEmpty()) return null
        // 3.4.47: the key used to be dropped here, so a pasted config existed
        // with nothing in SecureStore and could never connect. A link without
        // a key is not a config.
        val key = json.optString("key").trim()
        if (key.isEmpty()) return null
        keyHolder.add(key)
        return Config(
            id = java.util.UUID.randomUUID().toString(),
            remark = json.optString("remark").ifBlank { "MasterDNS" },
            domain = domain,
            method = json.optInt("method", 1).coerceIn(0, 5),
            resolvers = json.optString("resolvers"),
            resolverSource = MasterDnsResolvers.normalize(
                json.optString("source").takeIf { it.isNotBlank() },
                json.optString("resolvers"),
            ),
            // 3.4.47: the same gate the editor's Save runs, so a link can never
            // smuggle a reserved identity key into the engine's TOML.
            advanced = MasterDnsEngine.filterReserved(json.optString("advanced")),
            // 3.4.47: a link written before "fast" existed means fast ON — the
            // migration rule stored entries already follow.
            fastMode = if (json.has("fast")) json.optBoolean("fast", true) else true,
            // 3.4.90: absent means the default, which is what a link written by
            // any earlier build carried; a value outside the three options falls
            // back to it rather than reaching the engine.
            healthyResolvers = json.optInt("healthy", HEALTHY_RESOLVERS_DEFAULT)
                .takeIf { it in HEALTHY_RESOLVERS_OPTIONS } ?: HEALTHY_RESOLVERS_DEFAULT,
            engine = engine,
            cotten = CottenDnsSettings.fromJson(json.optJSONObject("cotten")),
        )
    }

    /**
     * 3.4.47: WhiteDNS's envelope.
     *
     * schema must be exactly "whitedns.profile" and version exactly 1.
     *
     * 3.4.84 (supplementary 2): a profile MAY now carry its own `resolvers`
     * array, and every method accepts it. It used to be a rejection — "a payload
     * that carries its own resolver array belongs to the engine this app does not
     * ship" — and that was true of the two engines of the day. It is not true now:
     * the shipped emergency configs put the same two public resolvers in the
     * Cotten and the Soar profiles, and refusing the array dropped those links
     * while the identical MasterDNS link (which has no array) imported fine. The
     * array is applied as the config's Custom list, which is exactly what
     * [MasterDnsResolvers.normalize] does with any non-empty text, and the engine
     * then dials those resolvers and no others.
     *
     * 3.4.84 (supplementary 1): Soar's envelope is the same schema with a
     * different server block — `public_key`, no `encryption_method` — and a
     * `soarSettings` object. [soarSettings] maps it onto the SlipNet block the
     * Soar engine already reads; the key is not a secret, so it goes into the
     * profile (SlipNetSettings.publicKey) instead of SecureStore.
     */
    private fun decodeWhiteDns(root: JSONObject, engine: String, keyHolder: MutableList<String>): Config? {
        if (root.optString("schema") != WHITEDNS_SCHEMA) return null
        val version = if (!root.has("version") || root.isNull("version")) {
            WHITEDNS_VERSION
        } else {
            intOrNull(root.opt("version")) ?: return null
        }
        if (version != WHITEDNS_VERSION) return null
        val profile = root.optJSONObject("profile") ?: return null
        // 3.4.84 (supplementary 2): the array is data now, not a verdict.
        val resolversText = whiteDnsResolvers(profile)
        val server = profile.optJSONObject("server") ?: return null
        val domain = server.optString("domain").trim().trimEnd('.')
        if (domain.isEmpty()) return null
        if (domain.any { it.isWhitespace() || it == '"' || it == '\\' }) return null
        if (isSoar(engine)) return decodeWhiteDnsSoar(profile, server, domain, engine, resolversText)
        val key = server.optString("encryption_key").trim()
        if (key.isEmpty()) return null
        val method = intOrNull(server.opt("encryption_method")) ?: return null
        if (method !in 0..5) return null
        val cotten = if (engine == ENGINE_COTTEN) {
            whiteDnsCotten(profile) ?: return null
        } else {
            CottenDnsSettings.DEFAULTS
        }
        keyHolder.add(key)
        return Config(
            id = java.util.UUID.randomUUID().toString(),
            remark = profile.optString("name").trim().ifBlank { "MasterDNS" },
            domain = domain,
            method = method,
            resolvers = resolversText,
            resolverSource = MasterDnsResolvers.normalize(null, resolversText),
            advanced = "",
            fastMode = true,
            engine = engine,
            cotten = cotten,
        )
    }

    /**
     * 3.4.84 (supplementary 1): the Soar arm of [decodeWhiteDns].
     *
     * Returns null rather than a half-profile: an unparsable or unusable public
     * key is a malformed link, and the same validator the connect path runs
     * ([SlipNetSettings.isValidPublicKey]) decides here, so an import can never
     * create a profile that cannot start.
     *
     * `method` is 1 because the field is MasterDNS's encryption method and the
     * SlipNet engines never read it; it must still be in range for the model.
     */
    private fun decodeWhiteDnsSoar(
        profile: JSONObject,
        server: JSONObject,
        domain: String,
        engine: String,
        resolversText: String,
    ): Config? {
        val publicKey = server.optString("public_key").trim()
        if (!SlipNetSettings.isValidPublicKey(engine, publicKey)) return null
        return Config(
            id = java.util.UUID.randomUUID().toString(),
            remark = profile.optString("name").trim().ifBlank { "Soar" },
            domain = domain,
            method = 1,
            resolvers = resolversText,
            resolverSource = MasterDnsResolvers.normalize(null, resolversText),
            advanced = "",
            fastMode = true,
            engine = engine,
            cotten = CottenDnsSettings.DEFAULTS,
            slipnet = whiteDnsSoarSettings(profile).copy(publicKey = publicKey).normalized(),
        )
    }

    /**
     * 3.4.84 (supplementary 1): WhiteDNS's `soarSettings` → our Soar block.
     *
     * Only the keys the Soar engine actually reads are carried: its config struct
     * (`core/slipnetsvc`, SoarConfig) has fields for resolvers, discovery,
     * country, candidates, tcpMode and safeQName and for nothing else. The rest of
     * WhiteDNS's block — maxQName, maxAnswer, holdMs, maxInflight, maxPathWindow,
     * maxStreams, streamWindowKiB, sendBufferKiB, sessionIdleSeconds,
     * dialTimeoutSeconds, discoveryWant, discoveryConcurrency, discoveryPaceMs —
     * has no counterpart on this engine and is therefore left at the engine's own
     * defaults, not invented into a field that would be ignored.
     *
     * `transport` is the engine's tcpMode under WhiteDNS's name. Only the four
     * spellings the engine itself accepts are honoured; anything else is NOT
     * translated into a mode by guesswork and lands on the default, auto.
     */
    private fun whiteDnsSoarSettings(profile: JSONObject): SlipNetSettings {
        val s = profile.optJSONObject("soarSettings") ?: return SlipNetSettings.DEFAULTS
        val transport = s.optString("transport").trim().lowercase()
        val tcpMode = when (transport) {
            SlipNetSettings.TCP_ON, SlipNetSettings.TCP_ONLY, SlipNetSettings.TCP_OFF -> transport
            else -> SlipNetSettings.TCP_AUTO
        }
        val querySize = intOrNull(s.opt("safeQName")) ?: SlipNetSettings.DEFAULT_SOAR_QUERY
        return SlipNetSettings.DEFAULTS.copy(
            soarDiscovery = s.optBoolean("discovery", false),
            soarCountry = s.optString("country").trim().uppercase(),
            soarTcpMode = tcpMode,
            soarQuerySize = querySize,
        )
    }

    /**
     * 3.4.84 (supplementary 2): a profile's `resolvers` array as config text.
     *
     * One entry per line, blanks and non-strings dropped; [MasterDnsResolvers]
     * splits and sorts it again on the way to the engine. An absent or empty
     * array returns "", which [MasterDnsResolvers.normalize] turns into the
     * built-in source — the behaviour every earlier link already had.
     */
    private fun whiteDnsResolvers(profile: JSONObject): String {
        val array = profile.optJSONArray("resolvers") ?: return ""
        val out = LinkedHashSet<String>()
        for (i in 0 until array.length()) {
            val entry = array.opt(i)
            if (entry is String && entry.trim().isNotEmpty()) out.add(entry.trim())
        }
        return out.joinToString("\n")
    }

    /**
     * 3.4.47: WhiteDNS's Cotten block, mapped onto ours.
     *
     * Two differences only: (1) the max options travel under
     * "cottenMaxOptions" there and "max" here — both names are accepted; (2)
     * the two resolver ports are STRINGS there, so they are parsed explicitly
     * instead of letting optInt turn "853" into a default. A non-numeric or
     * out-of-range port is a malformed link, not a silent default.
     */
    private fun whiteDnsCotten(profile: JSONObject): CottenDnsSettings? {
        val src = profile.optJSONObject("cottenSettings")
            ?: profile.optJSONObject("cotten")
            ?: return CottenDnsSettings.DEFAULTS
        val out = JSONObject(src.toString())
        val max = src.optJSONObject("cottenMaxOptions") ?: src.optJSONObject("max")
        out.remove("cottenMaxOptions")
        if (max != null) out.put("max", max) else out.remove("max")
        for (name in arrayOf("resolverDoTPort", "resolverDoHPort")) {
            if (!src.has(name) || src.isNull(name)) { out.remove(name); continue }
            val port = intOrNull(src.opt(name)) ?: return null
            if (port !in 1..65535) return null
            out.put(name, port)
        }
        return CottenDnsSettings.fromJson(out)
    }

    private fun intOrNull(value: Any?): Int? = when (value) {
        is Number -> value.toInt()
        is String -> value.trim().toIntOrNull()
        else -> null
    }

    /**
     * The schemes [extractShareLinks] knows.
     *
     * 3.4.84 (supplementary 1): `soar://` was the missing third. WhiteDNS's
     * emergency configs ship all three links (soar/cottendns/masterdns) and an
     * import of that file found two of them, because this scanner only knows
     * what it is told to look for.
     */
    /** 3.5.51 piece-two item 3: the clipboard scanner's schemes, readable by the message. */
    fun clipboardSchemes(): List<String> = importSchemes

    private val importSchemes = listOf(
        SCHEME_STORM,
        SCHEME_STORM_WHITEDNS,
        SCHEME_COTTEN,
        SCHEME_SOAR,
        SlipNetLink.SCHEME,
        // 3.4.51: encrypted single profiles and password bundles. The old
        // scanner missed these because `slipnet-enc://` does not start with
        // `slipnet://` — the character after "slipnet" is '-' and not '/'.
        SlipNetCrypto.SCHEME_ENC,
        SlipNetCrypto.SCHEME_BUNDLE,
        // 3.4.58: the locked-profile scheme. Same gap as above — it was decoded
        // just fine, but the scanner never looked for it, so a locked link was
        // invisible to both the clipboard and the sheet.
        MsnLockLink.SCHEME,
        // 3.5.51 item 3: PingNG's own families were decoded but never searched
        // for, so a clipboard carrying one was "not recognised".
        "pmd://",
        "pingng-masterdns://",
    )

    /** Punctuation that glue itself to a pasted link's tail. */
    private const val LINK_TRAILING = ".,;:!?)]}>\"'،؛؟»”’…"

    /**
     * 3.4.47: pull EVERY share link out of a pasted blob.
     *
     * A link runs to the first whitespace, quote or bracket; '#'/'?' and
     * everything after them is dropped (WhiteDNS appends a fragment), and
     * punctuation stuck to the end ("…://x." or a trailing comma) is trimmed.
     * A link glued to a word is not a link. Identical duplicates collapse, so
     * pasting the same link twice does not make two configs.
     */
    fun extractShareLinks(text: String): List<String> {
        val lower = text.lowercase()
        val out = mutableListOf<String>()
        var cursor = 0
        while (cursor < text.length) {
            var at = -1
            var scheme = ""
            for (candidate in importSchemes) {
                val found = lower.indexOf(candidate, cursor)
                if (found >= 0 && (at < 0 || found < at)) { at = found; scheme = candidate }
            }
            if (at < 0) break
            if (at > 0 && (text[at - 1].isLetterOrDigit() || text[at - 1] == '_' || text[at - 1] == '-')) {
                cursor = at + scheme.length
                continue
            }
            var end = at + scheme.length
            while (end < text.length && !text[end].isWhitespace() && text[end] !in "\"'<>()[]{}") end++
            var link = text.substring(at, end)
            // 3.5.51 item 3: pmd://p?<payload> keeps its payload — the query is
            // the link, not a fragment to drop.
            link = if (scheme == "pmd://") link.substringBefore('#')
            else link.substringBefore('#').substringBefore('?')
            link = link.trimEnd { it in LINK_TRAILING }
            if (link.length > scheme.length + 8) out.add(link)
            cursor = if (end > at + scheme.length) end else at + scheme.length
        }
        return out.distinct()
    }

    /**
     * 3.4.58: true when the first link in [text] names a server this list
     * already holds — same engine, same domain.
     */
    fun holdsSameServer(context: Context, text: String): Boolean {
        val link = extractShareLinks(text).firstOrNull() ?: return false
        val holder = mutableListOf<String>()
        val incoming = decodeShareLink(link, holder) ?: return false
        return list(context).any {
            it.engine == incoming.engine && it.domain.equals(incoming.domain, ignoreCase = true)
        }
    }

    /**
     * 3.5.70: a one-way fingerprint of ONE stored config — what makes it the
     * same profile as another, not merely a profile of the same server.
     *
     * [holdsSameServer] answers "does this list already have this server?" and
     * deliberately says yes for two profiles of the same domain. This answers a
     * narrower question: "is this entry that exact profile, as it was imported
     * and never saved since?" It covers the server, the encryption method, the
     * key kept in the secure store, the display name and every lock term — and
     * also the five things a LOCKED profile's page may still change (resolver
     * text, resolver list, Fast, the early-start count and Advance), so a
     * profile the user saved from that page is never matched either. A config
     * added by hand, imported from another link, or edited in any of those
     * fields gets a different fingerprint.
     *
     * The fingerprint is SHA-256 over the fields joined by U+001F, so it cannot
     * be read back into the profile. Callers pass the key from [getKey]; a
     * profile with no key passes "".
     */
    fun identityDigest(config: Config, key: String): String {
        val canonical = listOf(
            config.engine,
            config.domain,
            config.method.toString(),
            key,
            config.remark,
            config.resolvers,
            config.resolverSource,
            config.fastMode.toString(),
            config.healthyResolvers.toString(),
            config.advanced,
            config.isLocked.toString(),
            config.lockPasswordHash,
            config.expirationDate.toString(),
            config.allowSharing.toString(),
            config.boundDeviceId,
            config.resolversHidden.toString(),
        ).joinToString("\u001F")
        return java.security.MessageDigest.getInstance("SHA-256")
            .digest(canonical.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
    }

    /** Outcome of one paste/deep-link import. */
    data class ImportResult(
        val added: Int,
        val failed: Int,
        /**
         * 3.4.51: the first refused-by-the-lock reason ("expired", "another
         * device"), so the UI can say why a link did not arrive instead of a
         * bare count. Null when nothing was refused for that reason.
         */
        val refusal: String? = null,
    ) {
        /** True when the text held at least one link of ours. */
        val found: Boolean get() = added + failed > 0
    }

    /**
     * 3.4.47: the single entry point both the clipboard and a deep link use.
     *
     * Every link becomes its own NEW config — ids are fresh, nothing is
     * overwritten. A link whose key is missing is refused rather than turned
     * into a config that cannot connect. When the text carries none of the
     * three schemes the old single-link path still runs, so PingNG's pmd:// and
     * PingNG-MasterDNS:// links behave exactly as before.
     */
    /**
     * 3.4.51: the single entry point both the clipboard and a deep link use.
     *
     * Every link becomes its own NEW config — ids are fresh, nothing is
     * overwritten. A link whose key is missing is refused rather than turned
     * into a config that cannot connect. A profile that is expired or bound to
     * another phone is refused HERE as well as at connect: an unusable profile
     * must never even land in the list.
     *
     * Three schemes arrive here now. A `slipnet-bundle-enc://` link holds many
     * records behind one password, so it needs [askPassword]; null means the
     * user cancelled and nothing is stored.
     */
    fun importShareLinks(
        context: Context,
        text: String,
        askPassword: ((attempt: Int) -> String?)? = null,
    ): ImportResult {
        val links = extractShareLinks(text)
        if (links.isEmpty()) {
            val holder = mutableListOf<String>()
            val single = parsePingNgJson(text, holder)
                ?: decodeShareLink(text, holder)
                ?: return ImportResult(0, 0)
            val key = holder.firstOrNull()?.trim().orEmpty()
            // SlipNet profiles carry no SecureStore key (see decodeShareLink).
            if (key.isEmpty() && !isSlipNet(single.engine)) return ImportResult(0, 1)
            SlipNetLock.refusal(context, single)?.let { return ImportResult(0, 1, it) }
            if (key.isNotEmpty()) putKey(context, single.id, key)
            upsert(context, single)
            return ImportResult(1, 0)
        }
        var added = 0
        var failed = 0
        var refusal: String? = null
        for (link in links) {
            if (SlipNetCrypto.isBundle(link)) {
                val bundle = importBundle(context, link, askPassword)
                added += bundle.added
                failed += bundle.failed
                if (refusal == null) refusal = bundle.refusal
                continue
            }
            val holder = mutableListOf<String>()
            val config = decodeShareLink(link, holder)
            val key = holder.firstOrNull()?.trim().orEmpty()
            if (config == null) { failed++; continue }
            // SlipNet profiles carry their public key in the profile itself.
            if (key.isEmpty() && !isSlipNet(config.engine)) { failed++; continue }
            val refused = SlipNetLock.refusal(context, config)
            if (refused != null) {
                failed++
                if (refusal == null) refusal = refused
                continue
            }
            // Key first: a config must never be visible without its secret.
            if (key.isNotEmpty()) putKey(context, config.id, key)
            upsert(context, config)
            added++
        }
        return ImportResult(added, failed, refusal)
    }

    /** How many times a bundle password is asked for before the link fails. */
    private const val BUNDLE_PASSWORD_ATTEMPTS = 3

    /**
     * 3.4.51: one password bundle, decrypted, then each line inside it imported
     * by exactly the rules a pasted link follows.
     *
     * Nothing is stored from a bundle that did not open — the password is held
     * in this frame only, never written anywhere, and a wrong one costs a retry
     * rather than a half-import.
     */
    private fun importBundle(
        context: Context,
        link: String,
        askPassword: ((attempt: Int) -> String?)?,
    ): ImportResult {
        if (!SlipNetCrypto.keyPresent()) {
            ConnectionLog.record(SlipNetCrypto.NO_KEY_MESSAGE)
            return ImportResult(0, 1, Strings.t(SlipNetCrypto.NO_KEY_MESSAGE))
        }
        var plain: String? = null
        for (attempt in 0 until BUNDLE_PASSWORD_ATTEMPTS) {
            val typed = askPassword?.invoke(attempt)
            if (typed.isNullOrEmpty()) return ImportResult(0, 1)
            when (val opened = SlipNetCrypto.openBundle(link, typed)) {
                is SlipNetCrypto.BundleResult.Text -> { plain = opened.value; break }
                SlipNetCrypto.BundleResult.WrongPassword -> continue
                SlipNetCrypto.BundleResult.Malformed -> return ImportResult(0, 1)
            }
        }
        val text = plain ?: return ImportResult(0, 1, Strings.t("Wrong password or corrupted data"))

        var added = 0
        var failed = 0
        var refusal: String? = null
        for (line in text.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }) {
            val holder = mutableListOf<String>()
            val config = decodeShareLink(line, holder)
            val key = holder.firstOrNull()?.trim().orEmpty()
            if (config == null) { failed++; continue }
            if (key.isEmpty() && !isSlipNet(config.engine)) { failed++; continue }
            val refused = SlipNetLock.refusal(context, config)
            if (refused != null) {
                failed++
                if (refusal == null) refusal = refused
                continue
            }
            if (key.isNotEmpty()) putKey(context, config.id, key)
            upsert(context, config)
            added++
        }
        if (added == 0 && failed == 0) failed = 1
        return ImportResult(added, failed, refusal)
    }

    /**
     * 3.4.51: what one config may export.
     *
     * An unlocked profile exports the way it always has. A LOCKED profile is
     * refused unless its record allows re-sharing, and then the output is
     * `slipnet-enc://` only — the lock fields travel sealed, so the recipient
     * cannot strip the lock by editing a plaintext link.
     */
    fun exportLink(context: Context, config: Config): String? {
        if (!isSlipNet(config.engine)) return encodeShareLink(config, getKey(context, config.id))
        if (!config.isLocked) return SlipNetLink.encode(config)
        return SlipNetLink.encodeReshare(config)
    }

    /** Export-all: a locked profile is skipped unless it allows re-sharing. */
    fun exportableLinks(context: Context, configs: List<Config>): List<String> {
        val out = mutableListOf<String>()
        for (config in configs) {
            if (config.isLocked && !config.allowSharing) continue
            exportLink(context, config)?.let { out.add(it) }
        }
        return out
    }

    /**
     * PingNG's payload is a POSITIONAL JSON array; we accept both the positional
     * form and a JSON object, and tolerate the share dictionary being absent
     * (inflate without a preset dictionary first, then with it).
     */
    private fun decodePingNg(encoded: String): Config? {
        val clean = encoded.trim().trimEnd('=')
        if (clean.isEmpty() || !clean.matches(Regex("[A-Za-z0-9_ -]+"))) return null
        val bytes = try {
            android.util.Base64.decode(clean, android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING)
        } catch (_: Exception) { return null }
        val jsonText = inflateRaw(bytes) ?: return null
        return parsePingNgJson(jsonText)
    }

    /** Raw DEFLATE (no zlib header) — PingNG's [MasterDnsShareCodec] format. */
    private fun inflateRaw(data: ByteArray): String? = try {
        val inflater = java.util.zip.Inflater(true)
        inflater.setInput(data)
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(8 * 1024)
        var guard = 0
        while (!inflater.finished() && guard < 10_000) {
            val n = inflater.inflate(buf)
            if (n == 0 && (inflater.needsInput() || inflater.needsDictionary())) return null
            out.write(buf, 0, n)
            guard++
        }
        inflater.end()
        String(out.toByteArray(), Charsets.UTF_8)
    } catch (_: Exception) { null }

    /**
     * The positional array (PingNG MasterDnsShareCodec.decodePositional):
     * [0]=remark [1]=engine [8]=domain [9]=key [10]=method [12]=resolvers
     * [13]=reuseValid. The key is returned through the holder because Config
     * never carries it; the caller stores it via putKey.
     */
    fun parsePingNgJson(text: String, keyHolder: MutableList<String> = mutableListOf()): Config? = try {
        val trimmed = text.trim()
        if (trimmed.startsWith("[")) {
            val arr = JSONArray(trimmed)
            if (arr.length() < 11) return null
            val engine = arr.optString(1)
            if (engine.isNotBlank() && engine != "MasterDNS" && engine != "StormDNS") return null
            val domain = arr.optString(8).trim()
            val key = arr.optString(9)
            if (domain.isEmpty() || key.isBlank()) return null
            keyHolder.add(key)
            Config(
                id = java.util.UUID.randomUUID().toString(),
                remark = arr.optString(0).ifBlank { "MasterDNS" },
                domain = domain,
                method = arr.optInt(10, 1).coerceIn(0, 5),
                resolvers = arr.optString(12),
                advanced = "",
                fastMode = arr.optBoolean(13, false),
            )
        } else {
            val o = JSONObject(trimmed)
            val domain = o.optString("domain").trim()
            val key = o.optString("key")
            if (domain.isEmpty() || key.isBlank()) return null
            keyHolder.add(key)
            Config(
                id = java.util.UUID.randomUUID().toString(),
                remark = o.optString("remark").ifBlank { "MasterDNS" },
                domain = domain,
                method = o.optInt("method", 1).coerceIn(0, 5),
                resolvers = o.optString("resolvers"),
                advanced = o.optString("advanced"),
                fastMode = o.optBoolean("reuseValidResolvers", o.optBoolean("fast", false)),
            )
        }
    } catch (_: Exception) { null }
}
