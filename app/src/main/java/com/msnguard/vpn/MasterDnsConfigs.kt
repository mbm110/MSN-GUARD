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
    /** 3 (3.4.46): entries carry an [Config.engine] and a CottenDNS block. */
    private const val SCHEMA_VERSION = 3

    const val ENGINE_STORM = "storm"
    const val ENGINE_COTTEN = "cotten"
    val engines = listOf(ENGINE_STORM, ENGINE_COTTEN)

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
         * Which DNS engine serves this profile (3.4.46): [ENGINE_STORM] or
         * [ENGINE_COTTEN]. Only this field decides which engine runs; both
         * settings blocks are always stored, so switching never discards the
         * other engine's choices.
         */
        val engine: String = ENGINE_STORM,
        /** CottenDNS tuning, kept even while the engine is Storm. */
        val cotten: CottenDnsSettings = CottenDnsSettings.DEFAULTS,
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
                    resolverSource = MasterDnsResolvers.normalize(
                        o.optString("source").takeIf { it.isNotBlank() },
                        o.optString("resolvers"),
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
                    // 3.4.46: no "engine" means an entry written before the
                    // CottenDNS engine existed — it is a StormDNS profile.
                    engine = o.optString("engine").takeIf { it in engines } ?: ENGINE_STORM,
                    cotten = CottenDnsSettings.fromJson(o.optJSONObject("cotten")),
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
                put("engine", c.engine)
                put("cotten", c.cotten.toJson())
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

    fun decodeShareLink(link: String): Config? {
        val text = link.trim()
        return when {
            text.startsWith(SCHEME_STORM, ignoreCase = true) ->
                decodePlain(text.removePrefix(SCHEME_STORM))
            text.startsWith(SCHEME_COTTEN, ignoreCase = true) ->
                decodePlain(text.removePrefix(SCHEME_COTTEN))
            text.startsWith("PingNG-MasterDNS://", ignoreCase = true) ->
                decodePingNg(text.removePrefix("PingNG-MasterDNS://"))
            text.startsWith("pmd://", ignoreCase = true) ->
                decodePingNg(text.substringAfter("pmd://").substringAfter('/').substringAfter('?').trimStart('d', '='))
            else -> null
        }
    }

    /** Scheme a share link carries: Storm keeps masterdns://, Cotten is cottendns://. */
    const val SCHEME_STORM = "masterdns://"
    const val SCHEME_COTTEN = "cottendns://"

    fun encodeShareLink(config: Config, key: String): String {
        val json = JSONObject().apply {
            put("remark", config.remark)
            put("domain", config.domain)
            put("method", config.method)
            put("resolvers", config.resolvers)
            // 3.4.45: a built-in config carries no text, so the choice itself has
            // to travel or the recipient would silently land on the default.
            put("source", config.resolverSource)
            put("key", key)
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
        return (if (config.engine == ENGINE_COTTEN) SCHEME_COTTEN else SCHEME_STORM) + b64
    }

    private fun decodePlain(payload: String): Config? = try {
        val json = JSONObject(String(
            android.util.Base64.decode(payload, android.util.Base64.URL_SAFE),
            Charsets.UTF_8,
        ))
        val domain = json.optString("domain").trim()
        if (domain.isEmpty()) return null
        Config(
            id = java.util.UUID.randomUUID().toString(),
            remark = json.optString("remark").ifBlank { "MasterDNS" },
            domain = domain,
            method = json.optInt("method", 1).coerceIn(0, 5),
            resolvers = json.optString("resolvers"),
            resolverSource = MasterDnsResolvers.normalize(
                json.optString("source").takeIf { it.isNotBlank() },
                json.optString("resolvers"),
            ),
            advanced = "",
            fastMode = json.optBoolean("fast", false),
            engine = json.optString("engine").takeIf { it in engines } ?: ENGINE_STORM,
            cotten = CottenDnsSettings.fromJson(json.optJSONObject("cotten")),
        )
    } catch (_: Exception) { null }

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
