package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.59 — the Proton settings page's decisions, proved without a device.
 *
 * Each case is the reference option set: the same order, the same gates, the
 * same failure wording. The page reads [ProtonPage] directly, so these values
 * are the page's behaviour; the contract test pins the wiring to it.
 */
class ProtonPageTest {

    @Test
    fun anEmptyPageOffersGuestThenSignInInTheReferenceOrder() {
        assertEquals(
            listOf("privacy", "guest", "login", "empty"),
            ProtonPage.options(ProtonPage.State()),
        )
    }

    @Test
    fun anEmptyPageOffersSignInOnlyWhenGuestIsUnsupported() {
        val state = ProtonPage.State(guestLoginSupported = false)
        assertEquals(listOf("privacy", "login", "empty"), ProtonPage.options(state))
    }

    @Test
    fun anAccountRowReplacesAddAccountAndTheServersNeedASelectedAccount() {
        val account = ProtonPage.Account(id = "a1")
        val unselected = ProtonPage.State(accounts = listOf(account))
        assertEquals(listOf("privacy", "add_account", "account_row"), ProtonPage.options(unselected))
        val selected = unselected.copy(selectedId = "a1")
        assertEquals(
            listOf("privacy", "add_account", "account_row", "server_section"),
            ProtonPage.options(selected),
        )
    }

    @Test
    fun aRunningJobAddsCancelProgressAndTheStatusLine() {
        val state = ProtonPage.State(job = ProtonPage.Job(id = "j1", state = "running"))
        assertEquals(
            listOf("privacy", "guest", "login", "cancel_job", "progress", "status"),
            ProtonPage.options(state),
        )
    }

    @Test
    fun verificationStatesShowTheHintAndTheVerifyButtonWhenSupported() {
        val state = ProtonPage.State(
            job = ProtonPage.Job(id = "j1", state = "waiting_verification", challengeId = "c1"),
            verificationSupported = true,
        )
        val visible = ProtonPage.options(state)
        assertTrue(visible.containsAll(listOf("cancel_job", "progress", "status", "verification_hint", "verify")))
        assertTrue(visible.indexOf("verification_hint") < visible.indexOf("verify"))
    }

    @Test
    fun anUnsupportedVerificationKeepsItsOwnWordingAndHidesTheVerifyButton() {
        assertEquals(ProtonPage.VERIFICATION_UNAVAILABLE, ProtonPage.failureText("verification_unavailable", false))
        assertEquals(ProtonPage.VERIFICATION_FAILED, ProtonPage.failureText("verification_unavailable", true))
        assertEquals(ProtonPage.VERIFICATION_FAILED, ProtonPage.failureText("human_verification_failed", false))
        val waiting = ProtonPage.State(job = ProtonPage.Job(id = "j1", state = "waiting_verification", challengeId = "c1"))
        assertTrue(ProtonPage.options(waiting).contains("verification_hint"))
        assertFalse(ProtonPage.options(waiting).contains("verify"))
        val failed = ProtonPage.State(
            job = ProtonPage.Job(id = "j1", state = "failed", failure = "verification_unavailable"),
        )
        assertNull(ProtonPage.statusText(failed))
        assertTrue(ProtonPage.options(failed).contains("error_banner"))
        assertFalse(ProtonPage.options(failed).contains("status"))
        assertEquals(ProtonPage.FAILED, ProtonPage.statusText(failed.copy(verificationSupported = true)))
    }

    @Test
    fun waitingNodeListsRowsOnlyWhenThereAreNodes() {
        val bare = ProtonPage.State(job = ProtonPage.Job(id = "j1", state = "waiting_node"))
        assertTrue(ProtonPage.options(bare).contains("choose_node"))
        assertFalse(ProtonPage.options(bare).contains("node_row"))
        val withNodes = bare.copy(job = bare.job.copy(nodes = listOf(ProtonPage.Node(id = "n1", name = "NL-FREE#1"))))
        assertTrue(ProtonPage.options(withNodes).contains("node_row"))
    }

    @Test
    fun anUnconfirmedLaunchShowsRefreshAndHidesTheRestOfTheFlow() {
        val state = ProtonPage.State(launchUnconfirmed = true)
        val visible = ProtonPage.options(state)
        assertEquals(listOf("privacy", "guest", "login", "refresh_status", "result_unconfirmed"), visible)
    }

    @Test
    fun aFailureShowsTheBannerTheStepAndTheApiLine() {
        val state = ProtonPage.State(
            job = ProtonPage.Job(
                id = "j1", state = "failed", failure = "api_rejected", phase = "srp_proof",
                apiCode = 1200, httpStatus = 400,
            ),
        )
        val visible = ProtonPage.options(state)
        assertTrue(visible.containsAll(listOf("status", "error_banner", "failed_step", "api_status")))
        assertEquals(ProtonPage.STAGE_SRP_PROOF, ProtonPage.stageText(state))
        assertEquals("API 1200 · HTTP 400", ProtonPage.apiText(state))
    }

    @Test
    fun aCancelledCancellationWhoseRemoteStateIsUnknownSaysSo() {
        val state = ProtonPage.State(
            job = ProtonPage.Job(id = "j1", state = "cancelled", failure = "revocation_failed_remote_state_unknown"),
        )
        assertTrue(ProtonPage.options(state).contains("remote_unknown_banner"))
        assertEquals(ProtonPage.REMOTE_UNKNOWN,
            ProtonPage.failureText("revocation_failed_remote_state_unknown"))
    }

    @Test
    fun aVerificationErrorShowsItsCodeNextToTheBanner() {
        val state = ProtonPage.State(
            job = ProtonPage.Job(id = "j1", state = "cancelled"),
            verificationFailure = "verification_unavailable",
            verificationCode = "PROTON_VERIFICATION_TLS",
            verificationSupported = true,
        )
        val visible = ProtonPage.options(state)
        assertTrue(visible.contains("error_banner"))
        assertTrue(visible.contains("verification_error_code"))
    }

    @Test
    fun theStatusLineFollowsTheReferenceStateTable() {
        fun state(s: String, profileId: String? = null, failure: String? = null, verificationFailure: String? = null) =
            ProtonPage.State(
                job = ProtonPage.Job(id = "j1", state = s, profileId = profileId, failure = failure),
                verificationFailure = verificationFailure,
                verificationSupported = true,
            )
        assertEquals(ProtonPage.WORKING, ProtonPage.statusText(state("running")))
        assertEquals(ProtonPage.WAITING_TOTP, ProtonPage.statusText(state("waiting_totp")))
        assertEquals(ProtonPage.WAITING_VERIFICATION, ProtonPage.statusText(state("waiting_verification")))
        assertEquals(ProtonPage.WAITING_NODE, ProtonPage.statusText(state("waiting_node")))
        assertEquals(ProtonPage.COMPLETED, ProtonPage.statusText(state("completed", profileId = "a1")))
        assertEquals(ProtonPage.REMOVED, ProtonPage.statusText(state("completed")))
        assertEquals(ProtonPage.CANCELLED, ProtonPage.statusText(state("cancelled")))
        assertEquals(ProtonPage.FAILED, ProtonPage.statusText(state("failed")))
        assertEquals(ProtonPage.FAILED, ProtonPage.statusText(state("cancelled", verificationFailure = "human_verification_failed")))
        assertEquals(ProtonPage.CANCELLED, ProtonPage.statusText(state("cancelled", verificationFailure = "verification_unavailable")))
        assertNull(ProtonPage.statusText(state("failed", failure = "verification_unavailable").copy(verificationSupported = false)))
        assertNull(ProtonPage.statusText(ProtonPage.State()))
        assertNull(ProtonPage.statusText(ProtonPage.State(launchUnconfirmed = true,
            job = ProtonPage.Job(state = "failed"))))
    }

    @Test
    fun aFailedStepIsNamedOnlyForTheFourteenEnginePhases() {
        assertEquals(14, ProtonPage.STEP_KEYS.size)
        assertEquals("anonymous_session", ProtonPage.STEP_KEYS.first())
        assertEquals("rate_limited", ProtonPage.STEP_KEYS.last())
        val failed = ProtonPage.State(job = ProtonPage.Job(state = "failed", phase = "totp"))
        assertEquals(ProtonPage.STAGE_TOTP, ProtonPage.stageText(failed))
        assertEquals(ProtonPage.STAGE_RATE_LIMITED, ProtonPage.stageText(failed.copy(job = failed.job.copy(phase = "rate_limited"))))
        assertNull(ProtonPage.stageText(failed.copy(job = failed.job.copy(phase = "unknown"))))
        assertNull(ProtonPage.stageText(failed.copy(job = failed.job.copy(state = "running"))))
    }

    @Test
    fun theApiLineKeepsOnlyTheReferenceRanges() {
        val failed = ProtonPage.Job(state = "failed")
        assertEquals("API 1200", ProtonPage.apiText(ProtonPage.State(job = failed.copy(apiCode = 1200))))
        assertEquals("HTTP 403", ProtonPage.apiText(ProtonPage.State(job = failed.copy(httpStatus = 403))))
        assertEquals("", ProtonPage.apiText(ProtonPage.State(job = failed.copy(apiCode = -1, httpStatus = 999))))
        assertNull(ProtonPage.apiText(ProtonPage.State(job = failed)))
        assertNull(ProtonPage.apiText(ProtonPage.State(job = failed.copy(state = "running", apiCode = 1200))))
    }

    @Test
    fun theConsentBoxAloneTurnsTheSubmitOn() {
        assertFalse(ProtonPage.consentAccepted(false))
        assertTrue(ProtonPage.consentAccepted(true))
        assertTrue(ProtonPage.credentialsReady(true, "", ""))
        assertFalse(ProtonPage.credentialsReady(false, "", ""))
        assertFalse(ProtonPage.credentialsReady(false, "user", ""))
        assertFalse(ProtonPage.credentialsReady(false, "", "secret"))
        assertTrue(ProtonPage.credentialsReady(false, "user", "secret"))
    }

    @Test
    fun theAuthenticatorCodeIsExactlySixDigits() {
        assertTrue(ProtonPage.totpValid("123456"))
        assertFalse(ProtonPage.totpValid("12345"))
        assertFalse(ProtonPage.totpValid("1234567"))
        assertFalse(ProtonPage.totpValid("12a456"))
        assertFalse(ProtonPage.totpValid(""))
    }

    @Test
    fun everyFailureCodeKeepsItsReferenceWording() {
        assertEquals(ProtonPage.BAD_CREDENTIALS, ProtonPage.failureText("wrong_password"))
        assertEquals(ProtonPage.BAD_CREDENTIALS, ProtonPage.failureText("invalid_totp"))
        assertEquals(ProtonPage.BAD_CREDENTIALS, ProtonPage.failureText("invalid_credentials"))
        assertEquals(ProtonPage.UNSUPPORTED_SECOND_FACTOR, ProtonPage.failureText("unsupported_second_factor"))
        assertEquals(ProtonPage.GUEST_UNAVAILABLE, ProtonPage.failureText("guest_unavailable"))
        assertEquals(ProtonPage.VERIFICATION_INVALID, ProtonPage.failureText("human_verification_invalid"))
        assertEquals(ProtonPage.NO_FREE_NODES, ProtonPage.failureText("no_free_wireguard_nodes"))
        assertEquals(ProtonPage.INVALID_DIRECTORY, ProtonPage.failureText("invalid_server_directory"))
        assertEquals(ProtonPage.EXPIRED, ProtonPage.failureText("verification_expired"))
        assertEquals(ProtonPage.EXPIRED, ProtonPage.failureText("interaction_expired"))
        assertEquals(ProtonPage.REMOTE_UNKNOWN, ProtonPage.failureText("worker_failed_remote_state_unknown"))
        assertEquals(ProtonPage.NETWORK, ProtonPage.failureText("api_tls_failed"))
        assertEquals(ProtonPage.VERIFICATION_FAILED, ProtonPage.failureText("verification_unavailable"))
        assertEquals(ProtonPage.VERIFICATION_FAILED, ProtonPage.failureText("human_verification_failed"))
        assertEquals(ProtonPage.FALLBACK_ACCOUNT, ProtonPage.failureText("identity_required"))
        assertEquals(ProtonPage.FALLBACK_FAILED, ProtonPage.failureText("account_network_budget_exhausted"))
        assertEquals(ProtonPage.UNAVAILABLE, ProtonPage.failureText("unavailable"))
        assertEquals(ProtonPage.FAILED, ProtonPage.failureText("something_new"))
        assertEquals(ProtonPage.FAILED, ProtonPage.failureText(null))
    }

    @Test
    fun theAccountMenuListsRefreshThenOptionalSignInThenRemove() {
        assertEquals(listOf("refresh", "remove"), ProtonPage.accountMenu(ProtonPage.Account(id = "a1")))
        assertEquals(
            listOf("refresh", "login", "remove"),
            ProtonPage.accountMenu(ProtonPage.Account(id = "a1", needsLogin = true)),
        )
    }

    @Test
    fun theRefreshLabelDependsOnWhetherAListIsKnown() {
        assertEquals(ProtonPage.LOAD_SERVERS, ProtonPage.refreshLabel(ProtonPage.Account(id = "a1")))
        assertEquals(ProtonPage.REFRESH_SERVERS, ProtonPage.refreshLabel(ProtonPage.Account(id = "a1", serverCount = 3)))
    }

    @Test
    fun aCurrentAccountAndABlockedPageCannotChangeTheServer() {
        val account = ProtonPage.Account(id = "a1")
        assertTrue(ProtonPage.serverActionsEnabled(ProtonPage.State(), account))
        assertFalse(ProtonPage.serverActionsEnabled(ProtonPage.State(currentId = "a1"), account))
        assertFalse(ProtonPage.serverActionsEnabled(ProtonPage.State(busy = true), account))
        assertFalse(ProtonPage.serverActionsEnabled(ProtonPage.State(launchUnconfirmed = true), account))
        assertFalse(ProtonPage.serverActionsEnabled(
            ProtonPage.State(job = ProtonPage.Job(state = "waiting_node")), account,
        ))
    }

    @Test
    fun theBlockedFlagCoversEveryRunningStateAndTheBusyFlags() {
        for (s in listOf("running", "waiting_totp", "waiting_verification", "waiting_node")) {
            assertTrue(s, ProtonPage.State(job = ProtonPage.Job(state = s)).blocked)
        }
        assertFalse(ProtonPage.State(job = ProtonPage.Job(state = "failed")).blocked)
        assertFalse(ProtonPage.State(job = ProtonPage.Job(state = "completed")).blocked)
        assertTrue(ProtonPage.State(busy = true).blocked)
        assertTrue(ProtonPage.State(verifying = true).blocked)
        assertTrue(ProtonPage.State(launchUnconfirmed = true).blocked)
    }

    @Test
    fun theAccountTagsShowTheLiveStatusAndASavedButNotLiveChoice() {
        val account = ProtonPage.Account(id = "a1")
        val live = ProtonPage.State(
            accounts = listOf(account), currentId = "a1", savedId = "a1",
            currentStatus = "Connected", currentStatusLive = true,
        )
        assertEquals(listOf("Connected" to true), live.tags(account))
        val failed = live.copy(currentStatusLive = false)
        assertEquals(
            listOf("Connected" to false, ProtonPage.SAVED_ACCOUNT to true),
            failed.tags(account),
        )
        assertEquals(emptyList<Pair<String, Boolean>>(), ProtonPage.State().tags(account))
    }

    @Test
    fun citiesGroupByCountryThenCityWithNaturalServerNames() {
        val servers = listOf(
            ProtonPage.Server(id = "1", name = "CA#10", country = "CA", city = "Toronto"),
            ProtonPage.Server(id = "2", name = "CA#2", country = "CA", city = "Toronto"),
            ProtonPage.Server(id = "3", name = "CA#1", country = "CA", city = "Montreal"),
            ProtonPage.Server(id = "4", name = "US#1", country = "US", city = ""),
        )
        val places = ProtonPage.cities(servers)
        assertEquals(listOf("CA" to "Montreal", "CA" to "Toronto", "US" to ""), places.map { it.country to it.city })
        assertEquals(listOf("CA#2", "CA#10"), places[1].servers.map { it.name })
        assertTrue(ProtonPage.compareNames("CA#2", "CA#10") < 0)
        assertTrue(ProtonPage.compareNames("CA#10", "US#1") < 0)
    }

    @Test
    fun aSearchKeepsAWholePlaceOrNarrowsToTheNamedServers() {
        val servers = listOf(
            ProtonPage.Server(id = "1", name = "NL-FREE#1", country = "NL", city = "Amsterdam"),
            ProtonPage.Server(id = "2", name = "NL-FREE#2", country = "NL", city = "Amsterdam"),
            ProtonPage.Server(id = "3", name = "IR-FREE#1", country = "IR", city = "Tehran"),
        )
        val places = ProtonPage.cities(servers)
        val name: (String) -> String = { code -> when (code) { "IR" -> "Iran"; "CA" -> "Canada"; else -> "Netherlands" } }
        assertEquals(places, ProtonPage.matches(places, "", name))
        assertEquals(listOf("IR" to "Tehran"), ProtonPage.matches(places, "teh", name).map { it.country to it.city })
        assertEquals(listOf("IR" to "Tehran"), ProtonPage.matches(places, "ir", name).map { it.country to it.city })
        assertEquals(listOf("IR" to "Tehran"), ProtonPage.matches(places, "iran", name).map { it.country to it.city })
        val narrowed = ProtonPage.matches(places, "free#2", name)
        assertEquals(1, narrowed.size)
        assertEquals(listOf("NL-FREE#2"), narrowed[0].servers.map { it.name })
        assertEquals("IR · Tehran", ProtonPage.placeName(places.first { it.country == "IR" }, name))
        assertEquals("CA · Canada", ProtonPage.placeName(ProtonPage.City("CA", "", emptyList()), name))
        assertEquals("NL · Amsterdam", ProtonPage.placeName(places.first { it.country == "NL" }, name))
    }

    @Test
    fun theSearchBoxAppearsOnlyPastEightCitiesAndAutomaticOnlyWhenItIsEmpty() {
        assertFalse(ProtonPage.searchVisible(8))
        assertTrue(ProtonPage.searchVisible(9))
        assertTrue(ProtonPage.automaticVisible(""))
        assertTrue(ProtonPage.automaticVisible("   "))
        assertFalse(ProtonPage.automaticVisible("teh"))
    }

    @Test
    fun aChosenServerMissingFromTheListIsNamed() {
        val servers = listOf(ProtonPage.Server(id = "1", name = "NL-FREE#1"))
        assertFalse(ProtonPage.serverMissing(servers, ""))
        assertFalse(ProtonPage.serverMissing(servers, "1"))
        assertTrue(ProtonPage.serverMissing(servers, "gone"))
    }

    @Test
    fun theNodePlaceJoinsOnlyThePartsItHas() {
        assertEquals("NL · Amsterdam", ProtonPage.Node(id = "n", country = "NL", city = "Amsterdam").place)
        assertEquals("NL", ProtonPage.Node(id = "n", country = "NL").place)
        assertEquals("", ProtonPage.Node(id = "n").place)
    }

    @Test
    fun serverPagesMustMatchTheListTheyBelongTo() {
        val one = listOf(ProtonPage.Server(id = "a"), ProtonPage.Server(id = "b"))
        assertTrue(ProtonPage.acceptServerPage(0, one, 0, 2, "rev-1", null))
        assertTrue(ProtonPage.acceptServerPage(0, one, 0, 5, "rev-1", null))
        assertFalse(ProtonPage.acceptServerPage(0, one, 0, 2, null, null))
        assertFalse(ProtonPage.acceptServerPage(0, one, 0, 2, "", null))
        assertFalse(ProtonPage.acceptServerPage(0, one, 1, 3, "rev-1", null))
        assertFalse(ProtonPage.acceptServerPage(0, one, 0, 1, "rev-1", null))
        assertFalse(ProtonPage.acceptServerPage(0, emptyList(), 0, 2, "rev-1", null))
        assertTrue(ProtonPage.acceptServerPage(0, emptyList(), 0, 0, "rev-1", null))
        assertFalse(ProtonPage.acceptServerPage(0, one, -1, 2, "rev-1", null))
        assertFalse(ProtonPage.acceptServerPage(0, one, 0, 20001, "rev-1", null))
        val many = (0 until 129).map { ProtonPage.Server(id = "s$it") }
        assertFalse(ProtonPage.acceptServerPage(0, many, 0, 129, "rev-1", null))
        val repeated = listOf(ProtonPage.Server(id = "a"), ProtonPage.Server(id = "a"))
        assertFalse(ProtonPage.acceptServerPage(0, repeated, 0, 2, "rev-1", null))
        val tail = listOf(ProtonPage.Server(id = "y"), ProtonPage.Server(id = "z"))
        assertTrue(ProtonPage.acceptServerPage(128, tail, 128, 130, "rev-1", 130 to "rev-1"))
        assertFalse(ProtonPage.acceptServerPage(128, tail, 128, 130, "rev-1", null))
        assertFalse(ProtonPage.acceptServerPage(128, tail, 128, 130, "rev-1", 131 to "rev-1"))
        assertFalse(ProtonPage.acceptServerPage(128, tail, 128, 130, "rev-1", 130 to "rev-2"))
        assertTrue(ProtonPage.acceptServerPage(130, emptyList(), 130, 130, "rev-1", 130 to "rev-1"))
    }

    @Test
    fun selectionSurvivesOnlyWhileTheAccountIsOffered() {
        val accounts = listOf(
            ProtonPage.Account(id = "a1", relatedIds = listOf("a1", "legacy")),
            ProtonPage.Account(id = "a2"),
        )
        assertNull(ProtonPage.keepSelection(null, accounts))
        assertEquals("a1", ProtonPage.keepSelection("a1", accounts))
        assertEquals("legacy", ProtonPage.keepSelection("legacy", accounts))
        assertNull(ProtonPage.keepSelection("gone", accounts))
        assertNull(ProtonPage.keepSelection("a1", emptyList()))
    }

    @Test
    fun serversLoadOnceForTheSelectedAccount() {
        val account = ProtonPage.Account(id = "a1", serverCount = 12)
        assertTrue(ProtonPage.shouldLoadServers(account, blocked = false, loaded = false, pending = false))
        assertFalse(ProtonPage.shouldLoadServers(null, blocked = false, loaded = false, pending = false))
        assertFalse(ProtonPage.shouldLoadServers(account, blocked = true, loaded = false, pending = false))
        assertFalse(ProtonPage.shouldLoadServers(account.copy(serverCount = 0), blocked = false, loaded = false, pending = false))
        assertFalse(ProtonPage.shouldLoadServers(account, blocked = false, loaded = true, pending = false))
        assertFalse(ProtonPage.shouldLoadServers(account, blocked = false, loaded = false, pending = true))
    }
}
