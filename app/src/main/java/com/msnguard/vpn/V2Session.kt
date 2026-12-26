package com.msnguard.vpn

/**
 * 3.5.49 items 27 and 28, 3.5.50 item 16: who owns a running V2 session, and
 * which link a reconnect must start.
 *
 * The rules live here as pure functions so the JVM test can exercise them
 * without an Android service:
 *
 *  - a reconnect starts the link the session was pinned to when it began; a
 *    later selection or an edit to that card must not move the target;
 *  - a card owns the session by its id alone, so editing its link while it is
 *    connected keeps the card and the bar showing the same tunnel;
 *  - deleting the connected card is the caller's job to end the session.
 */
object V2Session {

    /**
     * The link a reconnect starts: the link part of the pinned session key
     * when the session has one, otherwise the current selection (a fresh
     * start). A pinned key is `id:link`, so everything up to and including
     * the colon before the scheme is the card id and never part of the target.
     */
    fun reconnectLink(pinned: String?, selected: String?): String? {
        val p = pinned?.trim().orEmpty()
        if (p.isNotEmpty()) {
            val schemeAt = p.indexOf("://")
            if (schemeAt < 0) return p
            val sep = p.lastIndexOf(':', schemeAt - 1)
            return if (sep in 0 until schemeAt) p.substring(sep + 1) else p
        }
        return selected?.trim()?.takeIf { it.isNotEmpty() }
    }

    /**
     * 3.5.51 piece two, fix 2 (item 3): the pin after a refused start.
     *
     * A refusal ends this start with no retry of its own; it is not the end of
     * the session the user started, so the pin of the start link is kept: the
     * notification's Reconnect starts the stored config again, reads this same
     * pin and meets the same refusal until the card is edited or another card is
     * connected (which re-pins). Nothing here clears the pin — a refused start
     * is not a running session, and it is not a user's stop either.
     */
    fun pinAfterRefusal(pinned: String?, why: String): String? = pinned

    /**
     * 3.5.59 item 2: whether an ACTION_CONNECT may move the pin at all.
     *
     * MainActivity always puts the session extra (blank for a transport that is
     * not V2); the quick-settings tile sends the same ACTION_CONNECT with no
     * session extras. Reading a missing extra as "blank" wiped the pin while the
     * session was still connecting, so only a start that carries the extra moves
     * the pin and the saved session.
     */
    fun connectMovesPin(hasSessionExtra: Boolean): Boolean = hasSessionExtra

    /**
     * 3.5.59 item 3: the pin after the notification's Back following a refusal.
     *
     * [pinAfterRefusal] keeps the pin through the refusal itself; Back is the
     * user's answer that ends it. The refused pin is dropped (null), so the next
     * start reads the current selection again instead of replaying the refused
     * link and meeting the same refusal.
     */
    fun pinAfterBack(): String? = null

    /** The session key a fresh start pins. The id first, its link after a colon. */
    fun key(id: String, link: String): String = id + ":" + link

    /**
     * True when the saved session key belongs to this card. Ownership is the
     * id part only: editing the link of the connected card must not drop it.
     */
    fun owns(saved: String?, cardId: String, cardLink: String): Boolean {
        if (saved == null || cardId.isBlank()) return false
        return saved.substringBefore(':') == cardId
    }
}
