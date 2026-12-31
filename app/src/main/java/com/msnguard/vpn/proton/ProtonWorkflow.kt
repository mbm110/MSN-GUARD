package com.msnguard.vpn.proton

import com.msnguard.vpn.ConnectionLog
import org.json.JSONArray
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
 * the encrypted account record, and the session certificate action. No connection yet.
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
        try {
            proofs.verifyServerProof(client.tokenField(response, "ServerProof"))
        } catch (_: ProtonCryptoException) {
            throw ProtonFailure(ProtonCrypto.FAILURE_REASON)
        }
        client.acceptSession(response)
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
            ConnectionLog.record("Proton: login session created")
        } else {
            guest(client, interaction, cancel)
            ConnectionLog.record("Proton: guest session created")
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
        ConnectionLog.record("Proton: locations received - ${nodes.size}")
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

    // ── saved-account actions ──────────────────────────────────────────────

    private fun removalRecords(store: ProtonStore, id: String): List<ProtonRecord> {
        val target = try {
            store.load(id)
        } catch (failure: ProtonFailure) {
            if (failure.reason == "session_not_found") return emptyList()
            throw failure
        }
        return store.records()
            .filter { it.session.userId == target.session.userId }
            .sortedWith(compareBy<ProtonRecord>({ it.id == id }, { it.id }))
    }

    private fun removeLocal(store: ProtonStore, id: String) {
        try {
            store.delete(id)
        } catch (failure: ProtonFailure) {
            if (failure.reason != "session_not_found") throw failure
        }
    }

    /** Local-only removal: the account record and every record sharing its user id. */
    fun forget(store: ProtonStore, id: String) {
        val records = removalRecords(store, id)
        val ids = if (records.isEmpty()) listOf(id) else records.map { it.id }
        for (item in ids) removeLocal(store, item)
    }

    /** Sign-out: mark every owned record pending, revoke every handle, then remove the records. */
    fun logout(
        client: ProtonClient,
        id: String,
        store: ProtonStore,
        interaction: ProtonInteraction,
        cancel: ProtonCancel,
    ) {
        cancel.throwIfCancelled()
        val records = removalRecords(store, id)
        for (record in records) store.save(record.copy(rotationPending = true))
        interaction.phase("session_revoke")
        val revoked = HashSet<String>()
        for (record in records.reversed()) {
            val handles = ArrayList<ProtonRetired>()
            handles.addAll(record.retiredSessions)
            retiredHandle(record.session, record.apiIdentity)?.let { handles.add(it) }
            for (handle in handles) {
                if (!revoked.add(handle.session.uid)) continue
                cancel.throwIfCancelled()
                client.identity = handle.apiIdentity
                client.session = handle.session
                if (!client.revokeAll(cancel)) {
                    throw ProtonFailure("revocation_failed_remote_state_unknown")
                }
            }
        }
        if (records.isEmpty()) {
            removeLocal(store, id)
        } else {
            for (record in records) removeLocal(store, record.id)
        }
    }

    /** Explicit account refresh: recover a saved session if needed, then reload permissions and the directory. */
    fun refresh(
        client: ProtonClient,
        id: String,
        store: ProtonStore,
        interaction: ProtonInteraction,
        cancel: ProtonCancel,
    ): String {
        cancel.throwIfCancelled()
        val record = store.load(id)
        if (record.rotationPending) throw ProtonFailure("reauthentication_required")
        client.session = record.session
        client.identity = record.apiIdentity
        val access = ProtonAccess(client, store, record)
        access.cleanup(cancel)
        access.permissions(interaction, cancel)
        access.directory(interaction, cancel)
        access.record = access.record.copy(
            version = 5,
            serverId = access.record.selectedServer(),
        )
        access.save(cancel)
        client.session = ProtonSession()
        return access.record.id
    }

    /** Reference rule: keep the old certificate on a non-refusal failure while it is still usable. */
    private fun keepsOldCertificate(usableOld: Boolean, error: ProtonFailure): Boolean =
        usableOld && error.httpStatus != 401 && error.reason != "reauthentication_required"

    /**
     * Session certificate for the saved key. A cached chain with more than
     * [ProtonCertificate.REFRESH_LEAD] seconds left is reused with no request.
     * An expired or expiring chain is refreshed before the connect continues;
     * a transient refresh failure keeps a still-usable certificate, and a
     * refused session never keeps it. Logs hold state and seconds only.
     */
    fun certificate(
        client: ProtonClient,
        id: String,
        store: ProtonStore,
        interaction: ProtonInteraction,
        cancel: ProtonCancel,
        now: Long,
    ): String {
        cancel.throwIfCancelled()
        val record = store.load(id)
        if (record.rotationPending) throw ProtonFailure("reauthentication_required")
        if (record.certificateChain.isNotEmpty() && record.expiresAt - now > ProtonCertificate.REFRESH_LEAD) {
            ConnectionLog.record("Proton: certificate cached - expires in ${record.expiresAt - now}s")
            return record.id
        }
        val usableOld = record.certificateChain.isNotEmpty() && record.expiresAt > now
        client.session = record.session
        client.identity = record.apiIdentity
        val keys = ProtonCrypto.KeyMaterial.fromSeed(Base64.getDecoder().decode(record.ed25519Seed))
            ?: throw ProtonFailure("invalid_record")
        val body = JSONObject()
            .put("ClientPublicKey", keys.spkiPem())
            .put("ClientPublicKeyMode", "EC")
            .put("DeviceName", "MSN-GUARD")
            .put("Mode", "session")
            .put("Features", JSONArray())
        val access = ProtonAccess(client, store, record)
        ConnectionLog.record("Proton: certificate request - refreshing")
        val answer = try {
            access.certificate("/vpn/v1/certificate", body, interaction, cancel)
        } catch (error: ProtonFailure) {
            if (keepsOldCertificate(usableOld, error)) {
                ConnectionLog.record("Proton: certificate refresh failed - ${error.reason}; keeping existing certificate")
                client.session = ProtonSession()
                return record.id
            }
            throw error
        }
        val chain = answer.opt("Certificate") as? String ?: throw ProtonFailure("invalid_certificate_response")
        val expiresAt = answer.longField("ExpirationTime") ?: throw ProtonFailure("invalid_certificate_response")
        val refreshAt = answer.longField("RefreshTime") ?: throw ProtonFailure("invalid_certificate_response")
        val effective = ProtonCertificate.validate(chain, keys.ed25519Public, expiresAt, refreshAt, now)
        access.record = access.record.copy(
            certificateChain = chain,
            expiresAt = effective.first,
            refreshAt = effective.second,
        )
        cancel.throwIfCancelled()
        store.save(access.record)
        client.session = ProtonSession()
        ConnectionLog.record("Proton: certificate refreshed - expires in ${effective.first - now}s")
        return access.record.id
    }

    /**
     * Protected requests on a saved account. The rotation journal is written
     * before the one refresh request; a known replacement is saved before any
     * further protected operation, and a failed refresh keeps whatever handle
     * it created for explicit cleanup only.
     */
    private class ProtonAccess(
        private val client: ProtonClient,
        private val store: ProtonStore,
        var record: ProtonRecord,
    ) {
        private var recovered = false

        private fun check(cancel: ProtonCancel) {
            cancel.throwIfCancelled()
        }

        fun cleanup(cancel: ProtonCancel) {
            while (true) {
                check(cancel)
                val handle = record.retiredSessions.firstOrNull() ?: break
                val cleanupClient = client.forHandle(handle.apiIdentity, handle.session)
                if (!cleanupClient.revokeAll(cancel)) {
                    throw ProtonFailure("cleanup_failed_remote_state_unknown")
                }
                record = record.copy(retiredSessions = record.retiredSessions.drop(1))
                store.save(record)
                check(cancel)
            }
        }

        private fun recover(interaction: ProtonInteraction, cancel: ProtonCancel) {
            check(cancel)
            if (recovered || record.rotationPending || client.uncertain) throw ProtonFailure("reauthentication_required")
            recovered = true
            record = record.copy(rotationPending = true)
            store.save(record)
            try {
                ProtonWorkflow.refreshSession(client, interaction, cancel)
            } catch (error: ProtonFailure) {
                if (client.session.uid != record.session.uid ||
                    client.session.accessToken != record.session.accessToken
                ) {
                    retiredHandle(client.session, client.identity)?.let { handle ->
                        val kept = record.retiredSessions.filter { it.session.uid != handle.session.uid }
                        record = record.copy(retiredSessions = kept + handle)
                        store.save(record)
                    }
                }
                client.retired.clear()
                throw error
            }
            client.session.validate()
            if (client.session.userId != record.session.userId) {
                throw ProtonFailure("protected_user_mismatch")
            }
            var updated = record.copy(session = client.session)
            if (record.session.uid != client.session.uid) {
                updated = updated.copy(
                    version = 5,
                    serverId = updated.selectedServer(),
                    certificateChain = "",
                    expiresAt = 0,
                    refreshAt = 0,
                )
            }
            var handles = updated.retiredSessions
            for (retired in client.retired) {
                if (handles.any { it.session.uid == retired.uid }) continue
                retiredHandle(retired, client.identity)?.let { handles = handles + it }
            }
            updated = updated.copy(retiredSessions = handles, rotationPending = false)
            record = updated
            store.save(record)
            client.retired.clear()
            check(cancel)
            cleanup(cancel)
        }

        private fun get(
            path: String,
            interaction: ProtonInteraction,
            cancel: ProtonCancel,
        ): JSONObject {
            check(cancel)
            return try {
                client.request("GET", path, null, interaction, cancel)
            } catch (error: ProtonFailure) {
                if (error.httpStatus == 401 && !client.uncertain && !recovered) {
                    recover(interaction, cancel)
                    client.request("GET", path, null, interaction, cancel)
                } else {
                    throw error
                }
            }
        }

        fun certificate(
            path: String,
            body: JSONObject,
            interaction: ProtonInteraction,
            cancel: ProtonCancel,
        ): JSONObject {
            check(cancel)
            return try {
                client.request("POST", path, body, interaction, cancel)
            } catch (error: ProtonFailure) {
                if (error.httpStatus == 401 && !client.uncertain && !recovered) {
                    recover(interaction, cancel)
                    client.request("POST", path, body, interaction, cancel)
                } else {
                    throw error
                }
            }
        }

        fun permissions(
            interaction: ProtonInteraction,
            cancel: ProtonCancel,
        ) {
            check(cancel)
            val guest = record.identity == "guest"
            val result = try {
                ProtonWorkflow.permissions(client, interaction, cancel, record.session.userId, guest)
            } catch (error: ProtonFailure) {
                if (error.httpStatus == 401 && !client.uncertain && !recovered) {
                    recover(interaction, cancel)
                    ProtonWorkflow.permissions(client, interaction, cancel, record.session.userId, guest)
                } else {
                    throw error
                }
            }
            val oldTier = record.maxTier
            record = record.copy(maxTier = result)
            if (oldTier != record.maxTier) {
                record = record.copy(
                    version = 5,
                    serverId = record.selectedServer(),
                    certificateChain = "",
                    expiresAt = 0,
                    refreshAt = 0,
                )
            }
            record = record.copy(
                version = 5,
                serverId = record.selectedServer(),
                permissionsAt = System.currentTimeMillis() / 1000,
            )
            if (oldTier != record.maxTier) save(cancel)
        }

        fun directory(
            interaction: ProtonInteraction,
            cancel: ProtonCancel,
        ) {
            interaction.phase("directory")
            check(cancel)
            val config = get("/vpn/v2/clientconfig", interaction, cancel)
            val ports = config.optJSONObject("DefaultPorts")
                ?.optJSONObject("WireGuard")
                ?.optJSONArray("UDP")
            if (ports == null) throw ProtonFailure("invalid_client_configuration")
            val directory = try {
                client.directory(null, interaction, cancel)
            } catch (error: ProtonFailure) {
                if (error.httpStatus == 401 && !client.uncertain && !recovered) {
                    recover(interaction, cancel)
                    client.directory(null, interaction, cancel)
                } else {
                    throw error
                }
            }
            check(cancel)
            val data = directory.first ?: throw ProtonFailure("invalid_server_directory")
            val configBody = JSONObject().put("DefaultPorts", config.opt("DefaultPorts"))
            val nodes = ProtonDirectory.collectForTier(data, configBody, record.maxTier)
            record = record.copy(
                version = 5,
                serverId = record.selectedServer(),
                serverCatalog = nodes.map { it.meta },
                catalogRevision = UUID.randomUUID().toString(),
            )
        }

        fun save(cancel: ProtonCancel) {
            check(cancel)
            store.save(record)
            check(cancel)
        }
    }
}
