package com.msnguard.vpn

/**
 * 3.5.49 items 27 and 28: who owns a running V2 session, and which link a
 * reconnect must start.
 *
 * The rules live here as pure functions so the JVM test can exercise them
 * without an Android service:
 *
 *  - a reconnect starts the link the session was pinned to when it began; a
 *    later selection must not move the target (item 27);
 *  - a card owns the session by its id alone, so editing its link while it is
 *    connected keeps the card and the bar showing the same tunnel (item 28);
 *  - deleting the connected card is the caller's job to end the session.
 */
object V2Session {

    /**
     * The link a reconnect starts: the pinned one when the session has one,
     * otherwise the current selection (a fresh start).
     */
    fun reconnectLink(pinned: String?, selected: String?): String? =
        pinned?.takeIf { it.isNotBlank() } ?: selected?.takeIf { it.isNotBlank() }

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
