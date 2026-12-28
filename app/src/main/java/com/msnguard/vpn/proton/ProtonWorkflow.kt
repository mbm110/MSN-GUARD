package com.msnguard.vpn.proton

import org.json.JSONObject
import java.util.Base64
import java.util.UUID

class ProtonRequest(
    val action: String,
    val jobId: String,
    val profileId: String?,
    val name: String,
    val input: String,
)

/**
 * Proton session setup: the guest session and the account sign-in with SRP v4
 * and TOTP, the VPN permissions, the eligible server list, the local key and
 * the encrypted account record. No certificate and no connection yet.
 */
object ProtonWorkflow {

    const val GUEST_LABEL = "Proton guest"
    const val TOTP_SECONDS = 300L

    private fun credentialsInput(input: String): Pair<String, String> {
        val obj = try {
            JSONObject(input)
        } catch (_: Exception) {
            throw ProtonFailure("invalid_credentials_input")
        }
        if (obj.length() != 2 || !obj.has("username") || !obj.has("password")) {
            throw ProtonFailure("invalid_credentials_input")
        }
        val username = obj.opt("username") as? String ?: throw ProtonFailure("invalid_credentials_input")
        val password = obj.opt("password") as? String ?: throw ProtonFailure("invalid_credentials_input")
        return username to password
    }

    // ── sign-in ────────────────────────────────────────────────────────────

    fun login(client: ProtonClient, input: String, interaction: ProtonInteraction, cancel: ProtonCancel) {
        val (username, password) = credentialsInput(input)
        val passwordBytes = password.toByteArray(Charsets.UTF_8)
        if (username.isEmpty() || username.length > 320 || username.any { it.isISOControl() } ||
            password.isEmpty() || passwordBytes.size > 72
        ) {
            throw ProtonFailure("unsupported_credentials")
        }
        interaction.phase("srp_info")
        val info = loginRequest(
            client,
            "/auth/v4/info",
            JSONObject().put("Username", username).put("Intent", "Proton"),
            "srp_info",
            interaction,
            cancel,
        )
        val version = info.intField("Version") ?: throw ProtonFailure("unsupported_srp_version")
        val salt = client.tokenField(info, "Salt")
        val modulus = info.opt("Modulus") as? String ?: throw ProtonFailure("invalid_srp_response")
        val serverEphemeral = client.tokenField(info, "ServerEphemeral")
        val proofs = try {
            ProtonCrypto.srpProofs(version, password, salt, modulus, serverEphemeral)
        } catch (_: ProtonCryptoException) {
            throw ProtonFailure(ProtonCrypto.FAILURE_REASON)
        }
        val srpSession = client.tokenField(info, "SRPSession")
        val payload = JSONObject(client.device.payload(true))
        payload.put("Username", username)
        payload.put("ClientEphemeral", proofs.clientEphemeral)
        payload.put("ClientProof", proofs.clientProof)
        payload.put("SRPSession", srpSession)
        val response = loginRequest(client, "/auth/v4", payload, "srp_proof", interaction, cancel)
        client.acceptSession(response)
        try {
            proofs.verifyServerProof(client.tokenField(response, "ServerProof"))
        } catch (_: ProtonCryptoException) {
            throw ProtonFailure(ProtonCrypto.FAILURE_REASON)
        }
        if (response.has("2FA")) {
            val second = response.optJSONObject("2FA")
            when (second?.intField("Enabled")) {
                0 -> Unit
                1 -> {
                    interaction.phase("totp")
                    val code = interaction.totp(cancel)
                    client.request(
                        "POST",
                        "/auth/v4/2fa",
                        JSONObject().put("TwoFactorCode", code),
                        interaction,
                        cancel,
                    )
                }
                else -> throw ProtonFailure("unsupported_second_factor")
            }
        }
    }

    private fun loginRequest(
        client: ProtonClient,
        path: String,
        body: JSONObject,
        phase: String,
        interaction: ProtonInteraction,
        cancel: ProtonCancel,
    ): JSONObject {
        if (client.session.userId.isNotEmpty()) throw ProtonFailure("unexpected_authenticated_session")
        if (client.uncertain) throw ProtonFailure("session_state_unknown")
        cancel.throwIfCancelled()
        interaction.phase(phase)
        return try {
            client.request("POST", path, body, interaction, cancel)
        } catch (error: ProtonFailure) {
            if (error.httpStatus == 401 && error.code != 8002 && !client.uncertain) {
                cancel.throwIfCancelled()
                if (client.session.uid.isEmpty()) {
                    anonymousSession(client, interaction, cancel)
                } else {
                    refreshSession(client, interaction, cancel)
                }
                cancel.throwIfCancelled()
                interaction.phase(phase)
                client.request("POST", path, body, interaction, cancel)
            } else {
                throw error
            }
        }
    }

    fun refreshSession(client: ProtonClient, interaction: ProtonInteraction, cancel: ProtonCancel) {
        interaction.phase("session_refresh")
        val payload = JSONObject()
            .put("UID", client.session.uid)
            .put("RefreshToken", client.session.refreshToken)
            .put("ResponseType", "token")
            .put("GrantType", "refresh_token")
            .put("RedirectURI", "http://protonmail.ch")
        val response = client.request("POST", "/auth/v4/refresh", payload, interaction, cancel)
        val expectedUser = client.session.userId
        client.acceptSession(response)
        if (client.session.userId.isNotEmpty() && client.session.userId != expectedUser) {
            throw ProtonFailure("protected_user_mismatch")
        }
        client.session = client.session.copy(userId = expectedUser)
    }

    // ── guest session ──────────────────────────────────────────────────────

    fun anonymousSession(client: ProtonClient, interaction: ProtonInteraction, cancel: ProtonCancel) {
        if (client.session.userId.isNotEmpty()) throw ProtonFailure("unexpected_authenticated_session")
        if (client.uncertain) throw ProtonFailure("session_state_unknown")
        if (client.session.uid.isEmpty()) {
            interaction.phase("anonymous_session")
            val response = client.request(
                "POST",
                "/auth/v4/sessions",
                JSONObject(client.device.payload(false)),
                interaction,
                cancel,
            )
            client.acceptSession(response)
            if (client.session.userId.isNotEmpty()) throw ProtonFailure("unexpected_authenticated_session")
        }
    }

    fun guest(client: ProtonClient, interaction: ProtonInteraction, cancel: ProtonCancel) {
        anonymousSession(client, interaction, cancel)
        interaction.phase("credentialless")
        val response = client.request(
            "POST",
            "/auth/v4/credentialless",
            JSONObject(client.device.payload(true)),
            interaction,
            cancel,
        )
        client.acceptSession(response)
        client.session.validate()
    }

    // ── permissions ────────────────────────────────────────────────────────

    fun permissions(
        client: ProtonClient,
        interaction: ProtonInteraction,
        cancel: ProtonCancel,
        expectedUser: String?,
        guest: Boolean,
    ): Int {
        val id: String
        if (guest) {
            interaction.phase("session_scopes")
            val response = client.request("GET", "/auth/v4/scopes", null, interaction, cancel)
            val scopes = response.optJSONArray("Scopes") ?: throw ProtonFailure("invalid_scopes_response")
            if (scopes.length() > 128) throw ProtonFailure("invalid_scopes_response")
            for (index in 0 until scopes.length()) client.token(scopes.opt(index))
            id = client.session.userId
        } else {
            interaction.phase("protected_user")
            val response = client.request("GET", "/core/v4/users", null, interaction, cancel)
            val user = response.optJSONObject("User") ?: throw ProtonFailure("invalid_api_response")
            id = client.token(user.opt("ID"))
        }
        if ((expectedUser != null && expectedUser != id) ||
            (client.session.userId.isNotEmpty() && client.session.userId != id)
        ) {
            throw ProtonFailure("protected_user_mismatch")
        }
        client.session = client.session.copy(userId = id)
        client.session.validate()
        interaction.phase("vpn_permissions")
        val response = client.request("GET", "/vpn/v2", null, interaction, cancel)
        val vpn = response.optJSONObject("VPN")
        if (vpn == null || vpn.intField("Status") != 1 ||
            (vpn.intField("MaxConnect") ?: 0) < 1 ||
            response.intField("Delinquent") != 0
        ) {
            throw ProtonFailure("vpn_permission_denied")
        }
        return vpn.intField("MaxTier") ?: throw ProtonFailure("vpn_permission_denied")
    }

    // ── setup job ──────────────────────────────────────────────────────────

    fun provision(
        client: ProtonClient,
        request: ProtonRequest,
        input: String,
        store: ProtonStore,
        interaction: ProtonInteraction,
        cancel: ProtonCancel,
        selected: String? = null,
    ): String {
        cancel.throwIfCancelled()
        client.identity.validate()
        client.device.validate()
        val label: String
        if (request.action == "login") {
            label = credentialsInput(input).first.take(64)
            login(client, input, interaction, cancel)
        } else {
            guest(client, interaction, cancel)
            label = GUEST_LABEL
        }
        val maxTier = permissions(client, interaction, cancel, null, request.action == "guest")
        val permissionsAt = System.currentTimeMillis() / 1000
        val related = store.records().filter { it.session.userId == client.session.userId }
        if (request.profileId != null && related.none { it.id == request.profileId }) {
            throw ProtonFailure("protected_user_mismatch")
        }
        val existing = related.sortedWith(
            compareBy<ProtonRecord>(
                { request.profileId != it.id },
                { selected != it.id },
                { it.rotationPending },
                { it.version == 1 },
                { it.id },
            ),
        ).firstOrNull()
        interaction.phase("directory")
        val config = client.request("GET", "/vpn/v2/clientconfig", null, interaction, cancel)
        val directory = client.directory(null, interaction, cancel).first
            ?: throw ProtonFailure("invalid_server_directory")
        val nodes = ProtonDirectory.collectForTier(directory, config, maxTier)
        val keys = if (existing != null) {
            val seed = try {
                Base64.getDecoder().decode(existing.ed25519Seed)
            } catch (_: Exception) {
                throw ProtonFailure("invalid_saved_key")
            }
            ProtonCrypto.KeyMaterial.fromSeed(seed) ?: throw ProtonFailure("invalid_saved_key")
        } else {
            ProtonCrypto.KeyMaterial.generate()
        }
        // A fresh directory resolves the real peer only at connect time.
        val node = existing?.node ?: nodes[0]
        if (!client.revokeRetired(ProtonCancel())) {
            throw ProtonFailure("cleanup_failed_remote_state_unknown")
        }
        cancel.throwIfCancelled()
        interaction.phase("secure_storage")
        val name = when {
            request.name.isNotEmpty() -> request.name
            existing != null -> existing.name
            else -> label
        }
        val retired = ArrayList<ProtonRetired>()
        if (existing != null) {
            retired.addAll(existing.retiredSessions)
            val previous = existing.session
            if (previous.uid != client.session.uid &&
                retired.none { it.session.uid == previous.uid }
            ) {
                retiredHandle(previous, existing.apiIdentity)?.let { retired.add(it) }
            }
        }
        retired.removeAll { it.session.uid == client.session.uid }
        val record = ProtonRecord(
            version = 5,
            id = existing?.id ?: UUID.randomUUID().toString(),
            revision = (existing?.revision ?: 0L) + 1,
            name = name,
            identity = request.action,
            apiIdentity = client.identity,
            session = client.session,
            ed25519Seed = Base64.getEncoder().encodeToString(keys.seed),
            maxTier = maxTier,
            node = node,
            serverId = existing?.selectedServer(),
            serverCatalog = nodes.map { it.meta },
            retiredSessions = retired,
            catalogRevision = UUID.randomUUID().toString(),
            tunnelSeed = existing?.tunnelSeed,
            keyRecoveryAt = existing?.keyRecoveryAt ?: 0L,
            permissionsAt = permissionsAt,
        )
        store.save(record)
        // The durable account now owns the new session.
        client.session = ProtonSession()
        cleanupRetired(client, record, store, cancel)
        return record.id
    }

    private fun cleanupRetired(
        client: ProtonClient,
        record: ProtonRecord,
        store: ProtonStore,
        cancel: ProtonCancel,
    ) {
        var current = record
        while (true) {
            cancel.throwIfCancelled()
            val handle = current.retiredSessions.firstOrNull() ?: break
            val handleClient = client.forHandle(handle.apiIdentity, handle.session)
            if (!handleClient.revokeAll(cancel)) {
                throw ProtonFailure("cleanup_failed_remote_state_unknown")
            }
            current = current.copy(retiredSessions = current.retiredSessions.drop(1))
            store.save(current)
        }
    }
}
