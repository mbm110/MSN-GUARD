package com.msnguard.vpn.proton

/**
 * Volatile affinity for one user connection, independent of the directory
 * cache TTL. Retries of the same user connection share the instance; a new
 * user connection gets a fresh instance and nothing here is serialized.
 * A pin saved for another account or another preference is cleared.
 */
class ProtonConnectionSelection {
    private data class Selected(val account: String, val preference: String?, val node: String)

    private var saved: Selected? = null

    @Synchronized
    fun selected(account: String, preference: String?): String? {
        val current = saved
        if (current != null && (current.account != account || current.preference != preference)) {
            saved = null
        }
        return saved?.node
    }

    @Synchronized
    fun remember(account: String, preference: String?, node: String) {
        saved = Selected(account, preference, node)
    }
}
