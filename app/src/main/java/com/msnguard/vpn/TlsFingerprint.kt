package com.msnguard.vpn

/**
 * The TLS fingerprint the Warp Setting row chooses, and the engine variables it
 * writes.
 *
 * ONE source of truth: the preference is [PREF], the key the page already
 * stored the user's fingerprint under before this row existed. A value saved by
 * an older build therefore keeps its own meaning — a mode name this table knows,
 * or a custom group list it never knew, which is passed through as groups only
 * (it was a curve list, never a cipher list).
 *
 * Every variable here is one the engine validates at startup
 * (`core/aether/src/tls.rs`, `check_tls_options`) and applies to the ClientHello
 * of every handshake it makes — the MASQUE carrier over HTTP/2 and HTTP/3, the
 * WARP API calls, the DoH lookups and the chained legs. So a mode changes bytes
 * on the wire, not a label:
 *
 * - `AETHER_TLS_GROUPS` — the groups offered, in order.
 * - `AETHER_TLS_KEY_SHARES` — which of them get a key share.
 * - `AETHER_DISABLE_GREASE` — the RFC 8701 GREASE values the engine otherwise
 *   sends.
 * - `AETHER_DISABLE_EXTENSION_PERMUTATION` — one fixed extension order instead
 *   of a new one per handshake.
 * - `AETHER_DISABLE_SESSION_TICKET` — leaves the extension out.
 * - `AETHER_TLS_ALPS` — the ALPS codepoint ("new" 0x44cd, "old" 0x4469).
 * - `AETHER_TLS_CERT_COMPRESSION` — the certificate compression offered.
 *
 * Nothing here is a display-only switch: the default mode is the engine's own
 * fingerprint untouched, which is what a fresh install already sends.
 */
object TlsFingerprint {
    const val PREF = "tls_curve_preset"

    const val DEFAULT = "default"
    const val CHROME = "chrome"
    const val FIREFOX = "firefox"
    const val SAFARI = "safari"
    const val ANDROID = "android"
    const val RANDOM = "random"

    /** The preset an older build offered: P-256 and X25519 only, as its own
     *  description said. Kept so that stored choice keeps its meaning instead of
     *  reaching BoringSSL as an unknown name and failing the start. */
    const val COMPATIBILITY = "compatibility"

    /**
     * The modes the sheet offers, in its order. The first is a fresh install's.
     * A value an older build stored that is not here (a custom group list, or the
     * legacy compatibility preset) is kept as an extra row by the picker, so no
     * saved choice is lost; [apply] still maps it.
     */
    val MODES = listOf(DEFAULT, CHROME, FIREFOX, SAFARI, ANDROID, RANDOM)

    /**
     * What [RANDOM] draws from: every mode that sends a shape of its own. The
     * default mode is the engine's own fingerprint, so drawing it would only
     * pretend to vary; Chrome is in because it now offers ALPS and a compressed
     * certificate the engine's default does not.
     */
    val RANDOM_CHOICES = listOf(CHROME, FIREFOX, SAFARI, ANDROID)

    const val GROUPS = "AETHER_TLS_GROUPS"
    const val KEY_SHARES = "AETHER_TLS_KEY_SHARES"
    const val DISABLE_GREASE = "AETHER_DISABLE_GREASE"
    const val DISABLE_PERMUTATION = "AETHER_DISABLE_EXTENSION_PERMUTATION"
    const val DISABLE_SESSION_TICKET = "AETHER_DISABLE_SESSION_TICKET"
    const val ALPS = "AETHER_TLS_ALPS"
    const val CERT_COMPRESSION = "AETHER_TLS_CERT_COMPRESSION"

    /** Every variable a mode can write; the rest are cleared between connects. */
    val KEYS = listOf(
        GROUPS, KEY_SHARES, DISABLE_GREASE, DISABLE_PERMUTATION,
        DISABLE_SESSION_TICKET, ALPS, CERT_COMPRESSION,
    )

    /** The choice drawn for the current connect round, so every env build of
     *  that round uses one shape: a name tested under one handshake and then
     *  carried by a tunnel made another way would prove nothing. */
    @Volatile
    private var drawn: String? = null

    /** A new connect round starts here: a random mode is drawn again from it. */
    fun beginRound() {
        drawn = null
    }

    /** The mode `stored` names, or [RANDOM] when it names one; a custom list is
     *  reported as itself. */
    fun modeOf(stored: String): String {
        val value = stored.trim().lowercase()
        return if (value.isEmpty()) DEFAULT else value
    }

    /**
     * The variables `stored` sets, written into `out`. Unknown values are a
     * custom group list: groups only, exactly as a stored curve list always was.
     */
    fun apply(stored: String, out: MutableMap<String, String>) {
        when (val mode = modeOf(stored)) {
            DEFAULT -> Unit
            CHROME -> {
                // Chrome's own handshake, written out. The engine's default
                // leaves ALPS and certificate compression out, so a mode named
                // Chrome that wrote nothing would put the default shape on the
                // wire under Chrome's name — a label, not a fingerprint. These
                // two are what Chrome actually offers and the default does not.
                out[ALPS] = "new"
                out[CERT_COMPRESSION] = "brotli"
            }
            FIREFOX -> {
                out[GROUPS] = "X25519:P-256:P-384"
                out[KEY_SHARES] = "X25519"
                out[DISABLE_GREASE] = "1"
                out[DISABLE_PERMUTATION] = "1"
                out[CERT_COMPRESSION] = "zlib"
            }
            SAFARI -> {
                out[GROUPS] = "X25519:P-256:P-384"
                out[KEY_SHARES] = "X25519"
                out[DISABLE_GREASE] = "1"
                out[DISABLE_PERMUTATION] = "1"
                out[DISABLE_SESSION_TICKET] = "1"
                out[CERT_COMPRESSION] = "brotli"
            }
            ANDROID -> {
                out[GROUPS] = "P-256:X25519:P-384"
                out[KEY_SHARES] = "P-256"
                out[ALPS] = "old"
            }
            COMPATIBILITY -> {
                // Its own description: P-256 and X25519 only.
                out[GROUPS] = "P-256:X25519"
                out[KEY_SHARES] = "P-256"
            }
            RANDOM -> {
                val pick = drawn ?: RANDOM_CHOICES.random().also { drawn = it }
                apply(pick, out)
            }
            else -> out[GROUPS] = mode
        }
    }
}
