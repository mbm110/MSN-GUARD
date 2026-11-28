package com.msnguard.vpn

/**
 * The DNS console — the second face of the header's MAIN/DNS pill
 * (3.4.31, header-toggle).
 *
 * v1: the page is a placeholder proving the switch works end-to-end. The
 * MasterDNS config list lands here in the next step; the page already follows
 * the house page contract (pageHost child, inset listener, remember-on-kill)
 * so that step only fills the body.
 *
 * The view tree itself is built by [MainActivity.buildMasterDnsPage] — like
 * every other page in this app it uses the activity's private UI helpers, so
 * it lives inside the activity; this object only owns the persisted-tab keys.
 */
object MasterDnsPageContract {
    /** SharedPreferences key for the last-selected MAIN/DNS tab. */
    const val PREF_KEY = "home_tab"
    const val TAB_MAIN = "main"
    const val TAB_DNS = "dns"
}
