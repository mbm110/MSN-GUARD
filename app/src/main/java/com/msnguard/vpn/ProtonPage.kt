package com.msnguard.vpn

import com.msnguard.vpn.proton.CATALOG_PAGE_SIZE
import com.msnguard.vpn.proton.MAX_CATALOG_NODES

/**
 * 3.5.59 — the Proton settings page's model.
 *
 * The page is the reference Proton option set ported one-for-one: the same
 * rows, the same order, the same defaults, the same failure wording. Every
 * decision the page makes lives here, so a JVM test can pin it without a
 * device. Nothing here opens a connection. Account actions (refresh, server choice, forget, sign-out, node choice)
 * are answered by the in-process engine through MainActivity.protonCommand; the
 * connection chain is a later piece.
 */
internal object ProtonPage {

    // ── the catalog's English keys for the page's wording ───────────────────

    const val TITLE = "Proton VPN"

    const val ROW_TITLE = "Proton Account & Setting"

    const val ACCOUNTS = "Proton accounts"

    // Five keys the catalog already carried; held here so the page names its
    // own keys and the Foxy page's guard on "Password" in the UI file stays intact.
    const val USERNAME = "Username"
    const val PASSWORD = "Password"
    const val CANCEL = "Cancel"
    const val SIGNED_IN = "Signed in"
    const val AUTOMATIC = "Automatic"

    const val PRIVACY = "Your password is used only to sign in. Sessions and keys are protected on this device."

    const val GUEST = "Continue as guest"

    const val LOGIN = "Sign in to Proton"

    const val ADD_ACCOUNT = "Add account"

    const val REFRESH_STATUS = "Refresh status"

    const val GUEST_EXPLANATION = "MSN-GUARD will create a Proton VPN guest account for you. No email address or password is needed."

    const val INDEPENDENT = "Proton AG provides Proton VPN. MSN-GUARD is a third-party client with no affiliation to Proton AG."

    const val TERMS = "Proton Terms of Service"

    const val PRIVACY_POLICY = "Proton Privacy Policy"

    const val VPN_PRIVACY = "Proton VPN Privacy Policy"

    const val CONSENT = "I have read and agree to Proton’s Terms of Service and Privacy Policy. I have also read the Proton VPN Privacy Policy."

    const val AGREE_CONTINUE = "Agree and continue"

    const val SUBMIT = "Continue"

    const val VERIFY = "Complete verification"

    const val VERIFICATION_HINT = "Complete the puzzle in the official verification window."

    const val TOTP = "Authenticator code"

    const val WORKING = "Preparing Proton VPN…"

    const val WAITING_TOTP = "Enter your authenticator code to continue."

    const val WAITING_VERIFICATION = "Verification required"

    const val WAITING_NODE = "Choose a server to finish setup."

    const val COMPLETED = "Account saved. Select it and apply changes to use Proton VPN."

    const val CANCELLED = "Setup cancelled"

    const val FAILED = "Proton setup failed. Retry when you are ready."

    const val REMOVED = "The Proton account was removed from this device."

    const val RESULT_UNCONFIRMED = "The Proton setup result is not confirmed. Refresh status to continue or cancel the existing setup before starting again."

    const val EMPTY = "Sign in or continue as guest to add a Proton account."

    const val EMPTY_LOGIN = "Sign in to add a Proton account."

    const val UNAVAILABLE = "Proton VPN is unavailable in this version of MSN-GUARD."

    const val BAD_CREDENTIALS = "Check your Proton username, password or authenticator code."

    const val RATE_LIMITED = "Proton limited this request. Wait before trying again."

    const val NETWORK = "Could not reach Proton. Check your network or VPN, then retry."

    const val VERIFICATION_FAILED = "Verification could not be completed. Start setup again."

    /** Kept apart from [VERIFICATION_FAILED]: this app has no verification window of its own. */
    const val VERIFICATION_UNAVAILABLE = "Proton requires human verification, which is unavailable in this app. Use another Proton account."

    const val VERIFICATION_INVALID = "Proton rejected the verification result. Start setup again to get a new verification."

    const val GUEST_UNAVAILABLE = "Guest sign-in is unavailable. Sign in with a Proton account."

    const val UNSUPPORTED_SECOND_FACTOR = "This account requires a sign-in method that is not supported here."

    const val REAUTHENTICATION_REQUIRED = "Sign in again to renew this Proton session."

    const val PROFILE_IN_USE = "Disconnect this account before changing or removing it."

    const val SESSION_BUSY = "Another Proton operation is still running. Wait or cancel it first."

    const val API_REJECTED = "Proton rejected this request. The codes below identify the server response."

    const val SESSION_NOT_ALLOWED = "Proton does not allow this client to create a session."

    const val CREDENTIALLESS_DISABLED = "Proton guest access is currently unavailable."

    const val NO_FREE_NODES = "Proton returned no available WireGuard servers for this account."

    const val INVALID_DIRECTORY = "Proton returned an unsupported server list."

    const val INVALID_CLIENT_CONFIGURATION = "Proton returned no usable WireGuard ports."

    const val EXPIRED = "The verification or input request expired. Start setup again."

    const val UNDERLAY_CHANGED = "The network context changed. Start setup again."

    const val REMOTE_UNKNOWN = "Remote session revocation could not be confirmed."

    const val CANCELLED_REMOTE_UNKNOWN = "Cancelled on this device. Remote session revocation could not be confirmed."

    const val FALLBACK_ACCOUNT = "Could not reach Proton. Select an existing WARP account and retry."

    const val FALLBACK_FAILED = "Could not connect through WARP. Check the selected WARP account and network, then retry."

    const val FALLBACK_STARTING = "Connecting through WARP…"

    const val FALLBACK_ACTIVE = "This account task is using WARP, including verification."

    const val ACCOUNT = "Proton account"

    const val ACCOUNT_ACTIONS = "Account actions"

    const val SESSION_REQUIRES_LOGIN = "Session needs sign-in"

    const val NEEDS_LOGIN = "Sign in again"

    const val AVAILABLE_SERVERS = "Available servers"

    const val SAVED_ACCOUNT = "Saved selection"

    const val CLEANUP_PENDING = "An earlier session could not be confirmed revoked. Sign out again or explicitly forget the account locally."

    const val CHOOSE_SERVER = "Choose a server"

    const val REFRESH_SERVERS = "Refresh list"

    const val LOAD_SERVERS = "Load server list"

    const val NEXT_CONNECTION = "Server preference saved for the next connection."

    const val DISCONNECT_TO_CHANGE = "Disconnect this account to change its server or remove it."

    const val SELECTED_SERVER_UNAVAILABLE = "The selected server is unavailable. Choose another server or Automatic."

    const val SEARCH_SERVERS = "Search by name, country or city"

    const val AUTOMATIC_HINT = "Choose the lowest latency server when connecting."

    const val GATE_EMPTY = "No compatible servers in this view"

    const val REMOVE_ACCOUNT = "Remove account"

    const val REMOVE_ACCOUNT_CONFIRM = "Remove this account and its saved server preference? Sign out also revokes this app’s saved sessions. Forget locally leaves remote sessions unchanged. A saved chain selection will be cleared."

    const val FORGET_LOCAL = "Forget locally"

    const val SIGN_OUT_REMOVE = "Sign out and remove"

    const val VERIFICATION_ERROR = "Verification error"

    const val CHOOSE_NODE = "Choose a free server"

    const val STAGE = "Failed step"

    const val STAGE_ANONYMOUS_SESSION = "Create an anonymous session"

    const val STAGE_CREDENTIALLESS = "Create a guest account"

    const val STAGE_SESSION_SCOPES = "Check guest authorization"

    const val STAGE_PROTECTED_USER = "Check the account"

    const val STAGE_VPN_PERMISSIONS = "Check VPN access"

    const val STAGE_SESSION_REFRESH = "Renew the session"

    const val STAGE_SRP_INFO = "Start sign-in"

    const val STAGE_SRP_PROOF = "Verify sign-in"

    const val STAGE_TOTP = "Verify the authenticator code"

    const val STAGE_DIRECTORY = "Load servers"

    const val STAGE_CERTIFICATE = "Request VPN authorization"

    const val STAGE_SECURE_STORAGE = "Save the configuration"

    const val STAGE_SESSION_REVOKE = "Revoke the session"

    const val STAGE_RATE_LIMITED = "Waiting for rate limit"

    // Consent-dialog links, in the reference order.
    const val TERMS_URL = "https://proton.me/legal/terms"
    const val PRIVACY_URL = "https://proton.me/legal/privacy"
    const val VPN_PRIVACY_URL = "https://protonvpn.com/privacy-policy"

    /** Said on the page AND written to the connection log — never only in the log. */
    const val VERIFICATION_LOG = "Proton: server asked for human verification"
    const val STOP_LOG_PREFIX = "Proton: setup stopped - "

    /** Job states that mean a Proton setup is still in flight. */
    val RUNNING_STATES: Set<String> = setOf("running", "waiting_totp", "waiting_verification", "waiting_node")

    /** Human verification needs a verification window; this app has none. */
    const val HUMAN_VERIFICATION_SUPPORTED = false

    /** Failures whose remote session state is unknown. */
    val REMOTE_UNKNOWN_FAILURES: Set<String> = setOf(
        "cleanup_failed_remote_state_unknown",
        "worker_failed_remote_state_unknown",
        "revocation_failed_remote_state_unknown",
    )

    /** The steps a failed job can stop at, in the engine's phase order. */
    val STEP_TEXTS: Map<String, String> = linkedMapOf(
        "anonymous_session" to STAGE_ANONYMOUS_SESSION,
        "credentialless" to STAGE_CREDENTIALLESS,
        "session_scopes" to STAGE_SESSION_SCOPES,
        "protected_user" to STAGE_PROTECTED_USER,
        "vpn_permissions" to STAGE_VPN_PERMISSIONS,
        "session_refresh" to STAGE_SESSION_REFRESH,
        "srp_info" to STAGE_SRP_INFO,
        "srp_proof" to STAGE_SRP_PROOF,
        "totp" to STAGE_TOTP,
        "directory" to STAGE_DIRECTORY,
        "certificate" to STAGE_CERTIFICATE,
        "secure_storage" to STAGE_SECURE_STORAGE,
        "session_revoke" to STAGE_SESSION_REVOKE,
        "rate_limited" to STAGE_RATE_LIMITED,
    )

    val STEP_KEYS: List<String> = STEP_TEXTS.keys.toList()

    /** The page's whole option set, in the order it is drawn. */
    val OPTION_IDS: List<String> = listOf(
        "privacy", "guest", "login", "add_account", "refresh_status", "cancel_job",
        "progress", "result_unconfirmed", "status", "totp", "verification_hint",
        "verify", "choose_node", "node_row", "empty", "account_row", "server_section",
        "error_banner", "remote_unknown_banner", "verification_error_code",
        "warp_fallback_hint", "failed_step", "api_status",
    )

    // ── shapes ─────────────────────────────────────────────────────────────

    data class Account(
        val id: String,
        val name: String = "",
        val needsLogin: Boolean = false,
        val serverCount: Int = 0,
        val serverId: String? = null,
        val cleanupPending: Boolean = false,
        val relatedIds: List<String> = emptyList(),
    ) {
        /** The account id plus every id it owns. */
        val related: List<String> = if (relatedIds.contains(id)) relatedIds else relatedIds + id
    }

    data class Node(
        val id: String,
        val name: String = "",
        val country: String = "",
        val city: String = "",
    ) {
        /** "country · city", each part only when it is there. */
        val place: String
            get() = listOf(country, city).filter { it.isNotEmpty() }.joinToString(" · ")
    }

    data class Job(
        val id: String? = null,
        val state: String = "",
        val failure: String? = null,
        val phase: String? = null,
        val challengeId: String? = null,
        val profileId: String? = null,
        val nodes: List<Node> = emptyList(),
        val accountNetwork: String? = null,
        val networkPhase: String? = null,
        val apiCode: Int? = null,
        val httpStatus: Int? = null,
    )

    data class Server(
        val id: String,
        val name: String = "",
        val country: String = "",
        val city: String = "",
    )

    data class City(val country: String, val city: String, val servers: List<Server>)

    data class State(
        val accounts: List<Account> = emptyList(),
        val job: Job = Job(),
        val busy: Boolean = false,
        val launchUnconfirmed: Boolean = false,
        val verifying: Boolean = false,
        val error: String? = null,
        val verificationFailure: String? = null,
        val verificationCode: String? = null,
        val verificationSupported: Boolean = HUMAN_VERIFICATION_SUPPORTED,
        val servers: Map<String, List<Server>> = emptyMap(),
        val unreadable: Set<String> = emptySet(),
        val serverChanged: String? = null,
        val selectedId: String? = null,
        val currentId: String? = null,
        val savedId: String? = null,
        val currentStatus: String? = null,
        val currentStatusLive: Boolean = false,
        val guestLoginSupported: Boolean = true,
        val totp: String = "",
        val query: String = "",
    ) {
        val state: String get() = job.state
        val running: Boolean get() = state in RUNNING_STATES

        /** The verification error wording, resolved for this platform. */
        val verificationError: String?
            get() = verificationFailure?.let { ProtonPage.failureText(it, verificationSupported) }

        /** Nothing on the page may be tapped while this is true. */
        val blocked: Boolean get() = busy || launchUnconfirmed || running || verifying

        val remoteUnknown: Boolean get() = job.failure in REMOTE_UNKNOWN_FAILURES

        fun isCurrent(account: Account): Boolean = account.related.contains(currentId)
        fun isSelected(account: Account): Boolean = account.related.contains(selectedId)
        fun selectedAccount(): Account? = accounts.firstOrNull { it.related.contains(selectedId) }
        fun serverList(account: Account): List<Server>? = servers[account.id]

        /** The server the account is set to; empty for Automatic. */
        fun selectedServer(account: Account): String = account.serverId.orEmpty()

        /** The live status first, then a saved-but-not-live choice. */
        fun tags(account: Account): List<Pair<String, Boolean>> {
            val out = ArrayList<Pair<String, Boolean>>()
            val status = currentStatus
            val live = isCurrent(account) && status != null && currentStatusLive
            if (isCurrent(account) && status != null) out.add(status to currentStatusLive)
            if (account.related.contains(savedId) && !live) out.add(SAVED_ACCOUNT to true)
            return out
        }
    }

    // ── the page's decisions ───────────────────────────────────────────────

    /** The page's status line, or null when the reference shows none. */
    fun statusText(s: State): String? {
        if (s.launchUnconfirmed) return null
        return when (s.state) {
            "running" -> WORKING
            "waiting_totp" -> WAITING_TOTP
            "waiting_verification" -> WAITING_VERIFICATION
            "waiting_node" -> WAITING_NODE
            "completed" -> if (s.job.profileId == null) REMOVED else COMPLETED
            "cancelled" -> if (s.verificationError != null && s.verificationFailure != "verification_unavailable") FAILED else CANCELLED
            "failed" -> if (s.job.failure == "verification_unavailable" && !s.verificationSupported) null else FAILED
            else -> null
        }
    }

    /** The failed job's step text, or null when it cannot be named. */
    fun stageText(s: State): String? {
        if (s.state != "failed") return null
        return STEP_TEXTS[s.job.phase]
    }

    /** The failed job's "API n · HTTP n" line, or null when neither is known. */
    fun apiText(s: State): String? {
        if (s.state != "failed") return null
        val api = s.job.apiCode
        val http = s.job.httpStatus
        if (api == null && http == null) return null
        val parts = ArrayList<String>()
        if (api != null && api in 0..999999) parts.add("API $api")
        if (http != null && http in 100..599) parts.add("HTTP $http")
        return parts.joinToString(" · ")
    }

    /** The page's ordered option set for [s] — the order is the contract. */
    fun options(s: State): List<String> {
        val out = ArrayList<String>()
        out.add("privacy")
        if (s.accounts.isEmpty()) {
            if (s.guestLoginSupported) out.add("guest")
            out.add("login")
        } else {
            out.add("add_account")
        }
        if (s.launchUnconfirmed) out.add("refresh_status")
        if (s.running && !s.launchUnconfirmed) out.add("cancel_job")
        if (s.busy || s.running || s.verifying) out.add("progress")
        if (s.launchUnconfirmed) out.add("result_unconfirmed")
        if (statusText(s) != null) out.add("status")
        if (s.state == "waiting_totp" && !s.launchUnconfirmed) out.add("totp")
        if (s.state == "waiting_verification" && !s.launchUnconfirmed) {
            out.add("verification_hint")
            if (s.verificationSupported) out.add("verify")
        }
        if (s.state == "waiting_node" && !s.launchUnconfirmed) {
            out.add("choose_node")
            if (s.job.nodes.isNotEmpty()) out.add("node_row")
        }
        if (s.accounts.isEmpty() && !s.running && !s.launchUnconfirmed) out.add("empty")
        if (s.accounts.isNotEmpty()) {
            out.add("account_row")
            if (s.selectedAccount() != null) out.add("server_section")
        }
        if (s.error != null || s.verificationError != null || s.state == "failed") out.add("error_banner")
        if (s.state == "cancelled" && s.remoteUnknown) out.add("remote_unknown_banner")
        if (s.verificationCode != null && s.verificationError != null) out.add("verification_error_code")
        if (s.running && s.job.accountNetwork == "warp") out.add("warp_fallback_hint")
        if (stageText(s) != null) out.add("failed_step")
        if (apiText(s) != null) out.add("api_status")
        return out
    }

    /** Reference failure map: the wording the page shows for an engine code. */
    fun failureText(code: String?, supported: Boolean = true): String = when (code) {
        "wrong_password", "invalid_totp", "authentication_failed", "invalid_credentials" -> BAD_CREDENTIALS
        "unsupported_second_factor" -> UNSUPPORTED_SECOND_FACTOR
        "reauthentication_required" -> REAUTHENTICATION_REQUIRED
        "profile_in_use" -> PROFILE_IN_USE
        "session_busy" -> SESSION_BUSY
        "api_rejected" -> API_REJECTED
        "session_not_allowed" -> SESSION_NOT_ALLOWED
        "credentialless_disabled" -> CREDENTIALLESS_DISABLED
        "guest_unavailable" -> GUEST_UNAVAILABLE
        "human_verification_invalid" -> VERIFICATION_INVALID
        "selected_server_unavailable", "node_unavailable" -> SELECTED_SERVER_UNAVAILABLE
        "no_free_wireguard_nodes" -> NO_FREE_NODES
        "invalid_server_directory" -> INVALID_DIRECTORY
        "invalid_client_configuration" -> INVALID_CLIENT_CONFIGURATION
        "verification_expired", "interaction_expired" -> EXPIRED
        "underlay_changed" -> UNDERLAY_CHANGED
        "cleanup_failed_remote_state_unknown", "worker_failed_remote_state_unknown",
        "revocation_failed_remote_state_unknown" -> REMOTE_UNKNOWN
        "rate_limited" -> RATE_LIMITED
        "api_timeout", "api_transport_failed", "api_tls_failed" -> NETWORK
        "human_verification_expired", "human_verification_failed" -> VERIFICATION_FAILED
        "verification_unavailable" -> if (supported) VERIFICATION_FAILED else VERIFICATION_UNAVAILABLE
        "verification_network_failed", "verification_proxy_unavailable" -> VERIFICATION_FAILED
        "warp_identity_required", "identity_required" -> FALLBACK_ACCOUNT
        "underlay_unavailable", "underlay_start_failed", "warp_fallback_timeout",
        "warp_fallback_unavailable", "account_network_unavailable",
        "account_network_budget_exhausted", "carrier_unavailable", "carrier_unhealthy" -> FALLBACK_FAILED
        "cancelled" -> CANCELLED
        "unavailable" -> UNAVAILABLE
        else -> FAILED
    }

    /** The dialog's submit turns on with the consent box alone (reference). */
    fun consentAccepted(accepted: Boolean): Boolean = accepted

    /** A sign-in needs both fields; a guest needs neither. */
    fun credentialsReady(guest: Boolean, username: String, password: String): Boolean =
        guest || (username.isNotEmpty() && password.isNotEmpty())

    /** Reference: exactly six digits; nothing else is sent. */
    fun totpValid(text: String): Boolean = Regex("[0-9]{6}").matches(text)

    /** The account row's menu, in reference order. */
    fun accountMenu(account: Account): List<String> = buildList {
        add("refresh")
        if (account.needsLogin) add("login")
        add("remove")
    }

    val ACCOUNT_MENU_LABELS: Map<String, String> = mapOf(
        "refresh" to REFRESH_SERVERS,
        "login" to NEEDS_LOGIN,
        "remove" to REMOVE_ACCOUNT,
    )

    /** The server-section refresh button reads "Refresh list" once a list is known. */
    fun refreshLabel(account: Account): String = if (account.serverCount > 0) REFRESH_SERVERS else LOAD_SERVERS

    /** A current account's server cannot be changed or refreshed (reference). */
    fun serverActionsEnabled(s: State, account: Account): Boolean = !s.blocked && !s.isCurrent(account)

    /** Cities grouped by country then city, servers in natural name order. */
    fun cities(servers: List<Server>): List<City> {
        val groups = LinkedHashMap<Pair<String, String>, MutableList<Server>>()
        for (server in servers) {
            val key = server.country to server.city
            groups.getOrPut(key) { ArrayList() }.add(server)
        }
        val keys = groups.keys.sortedWith { a, b ->
            val byCountry = a.first.compareTo(b.first)
            if (byCountry != 0) byCountry else a.second.compareTo(b.second)
        }
        return keys.map { key ->
            City(key.first, key.second, groups.getValue(key).sortedWith { a, b -> compareNames(a.name, b.name) })
        }
    }

    /** CA#2 comes before CA#10. */
    fun compareNames(a: String, b: String): Int {
        val rx = Regex("^(.*?)(\\d*)$")
        val left = rx.find(a)
        val right = rx.find(b)
        val leftName = left?.groupValues?.get(1) ?: a
        val rightName = right?.groupValues?.get(1) ?: b
        val byName = leftName.compareTo(rightName)
        if (byName != 0) return byName
        val leftNo = left?.groupValues?.get(2)?.toIntOrNull() ?: 0
        val rightNo = right?.groupValues?.get(2)?.toIntOrNull() ?: 0
        return leftNo.compareTo(rightNo)
    }

    /** A place keeps every server; otherwise a name narrows to the servers it names. */
    fun matches(all: List<City>, query: String, countryName: (String) -> String): List<City> {
        val q = query.trim().lowercase()
        if (q.isEmpty()) return all
        fun has(value: String): Boolean = value.lowercase().contains(q)
        val out = ArrayList<City>()
        for (place in all) {
            if (has(place.city) || place.country.lowercase() == q || has(countryName(place.country))) {
                out.add(place)
            } else {
                val named = place.servers.filter { has(it.name) }
                if (named.isNotEmpty()) out.add(City(place.country, place.city, named))
            }
        }
        return out
    }

    /** "IR · Tehran" — the city, or the country's name when the place has none. */
    fun placeName(place: City, countryName: (String) -> String): String =
        "${place.country} · ${if (place.city.isEmpty()) countryName(place.country) else place.city}"

    /** The search box appears only for lists longer than eight cities. */
    fun searchVisible(cityCount: Int): Boolean = cityCount > 8

    /** Automatic is only offered while the search box is empty. */
    fun automaticVisible(query: String): Boolean = query.trim().isEmpty()

    /** The chosen id is no longer in the list the engine returned. */
    fun serverMissing(servers: List<Server>, chosen: String): Boolean =
        chosen.isNotEmpty() && servers.none { it.id == chosen }

    /** A server page is taken only when it matches the list it belongs to. */
    fun acceptServerPage(
        expectedOffset: Int,
        servers: List<Server>,
        offset: Int,
        total: Int,
        revision: String?,
        known: Pair<Int, String>?,
    ): Boolean {
        if (revision.isNullOrEmpty()) return false
        if (offset != expectedOffset || offset < 0 || offset > total) return false
        if (total !in 0..MAX_CATALOG_NODES) return false
        if (servers.size > CATALOG_PAGE_SIZE) return false
        if (servers.isEmpty() && offset < total) return false
        if (offset + servers.size > total) return false
        if (servers.map { it.id }.toSet().size != servers.size) return false
        if (offset == 0) return true
        return known != null && known.first == total && known.second == revision
    }

    /** The account id still on the page after a fresh account list, or null once it is gone. */
    fun keepSelection(offered: String?, accounts: List<Account>): String? {
        val id = offered ?: return null
        return if (accounts.any { it.related.contains(id) }) id else null
    }

    /** The selected account's saved list is read once per page visit, and only from local storage. */
    fun shouldLoadServers(account: Account?, blocked: Boolean, loaded: Boolean, pending: Boolean): Boolean =
        account != null && !blocked && account.serverCount > 0 && !loaded && !pending
}
