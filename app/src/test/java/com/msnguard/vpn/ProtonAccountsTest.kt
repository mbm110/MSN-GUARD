package com.msnguard.vpn

import com.msnguard.vpn.proton.PROTON_API_ORIGIN
import com.msnguard.vpn.proton.PROTON_DIRECTORY_PATH
import com.msnguard.vpn.proton.ProtonCancel
import com.msnguard.vpn.proton.ProtonCipher
import com.msnguard.vpn.proton.ProtonClient
import com.msnguard.vpn.proton.ProtonConnectionCache
import com.msnguard.vpn.proton.ProtonConnectionSelection
import com.msnguard.vpn.proton.ProtonDevice
import com.msnguard.vpn.proton.ProtonEngine
import com.msnguard.vpn.proton.ProtonFailure
import com.msnguard.vpn.proton.ProtonHttpRequest
import com.msnguard.vpn.proton.ProtonHttpResponse
import com.msnguard.vpn.proton.ProtonIdentity
import com.msnguard.vpn.proton.ProtonInteraction
import com.msnguard.vpn.proton.ProtonJobView
import com.msnguard.vpn.proton.ProtonNode
import com.msnguard.vpn.proton.ProtonNodeMeta
import com.msnguard.vpn.proton.ProtonRecord
import com.msnguard.vpn.proton.ProtonRetired
import com.msnguard.vpn.proton.ProtonSession
import com.msnguard.vpn.proton.ProtonStore
import com.msnguard.vpn.proton.ProtonTransport
import com.msnguard.vpn.proton.ProtonWorkflow
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files
import java.util.Base64
import java.util.Collections
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 3.5.60 — the Proton account actions against the real engine, store and
 * workflow, with only the HTTPS exchange faked. Every case drives
 * [ProtonEngine.command] exactly as the page does.
 */
class ProtonAccountsTest {

    private val publicKey: String =
        Base64.getEncoder().encodeToString(ByteArray(32) { (it + 1).toByte() })

    private val seed: String =
        Base64.getEncoder().encodeToString(ByteArray(32) { (it + 40).toByte() })

    private val device = ProtonDevice(
        osRelease = "14",
        brand = "Google",
        model = "Pixel",
        locale = "de-DE",
        isTv = false,
        appLanguage = "en",
        timezone = "UTC",
        deviceName = 123456789L,
        regionCode = "DE",
        timezoneOffset = 0,
        rooted = false,
        fontSize = "1.0",
        storage = 64.0,
        darkMode = false,
        keyboards = listOf("com.example.ime"),
    )

    private val identity: ProtonIdentity = device.identity()

    private fun meta(id: String, name: String = "CH-$id", load: Int = 5): ProtonNodeMeta =
        ProtonNodeMeta(id = id, name = name, country = "CH", city = "Zurich", load = load)

    private fun node(m: ProtonNodeMeta = meta("n1")): ProtonNode =
        ProtonNode(
            meta = m,
            state = "",
            domain = "ch.example.com",
            host = "185.159.157.10",
            port = 51820,
            publicKey = publicKey,
            label = null,
        )

    private fun record(
        id: String = UUID.randomUUID().toString(),
        userId: String = "u-1",
        uid: String = "uid-1",
        access: String = "access-1",
        refresh: String = "refresh-1",
        identityLabel: String = "login",
        serverId: String? = null,
        catalog: List<ProtonNodeMeta> = listOf(meta("n1"), meta("n2")),
        retired: List<ProtonRetired> = emptyList(),
        rotationPending: Boolean = false,
        catalogRevision: String = UUID.randomUUID().toString(),
        certificateChain: String = "",
        expiresAt: Long = 0,
        refreshAt: Long = 0,
        connectionCache: ProtonConnectionCache? = null,
    ): ProtonRecord = ProtonRecord(
        version = 5,
        id = id,
        revision = 1,
        name = "Proton guest",
        identity = identityLabel,
        apiIdentity = identity,
        session = ProtonSession(uid, access, refresh, userId),
        ed25519Seed = seed,
        certificateChain = certificateChain,
        expiresAt = expiresAt,
        refreshAt = refreshAt,
        maxTier = 2,
        node = node(),
        rotationPending = rotationPending,
        serverId = serverId,
        serverCatalog = catalog,
        retiredSessions = retired,
        catalogRevision = catalogRevision,
        permissionsAt = 11,
        connectionCache = connectionCache,
    )

    private fun newStore(): ProtonStore {
        val dir = Files.createTempDirectory("proton-accounts").toFile()
        dir.deleteOnExit()
        return ProtonStore(dir, object : ProtonCipher {
            override fun seal(id: String, plain: ByteArray): ByteArray = plain
            override fun open(id: String, sealed: ByteArray): ByteArray = sealed
        })
    }

    private fun engine(
        store: ProtonStore,
        transport: ProtonTransport,
        selected: String? = null,
    ): ProtonEngine = ProtonEngine(store, transport, device, { 1_700_000_000L }, { selected })

    private fun reply(status: Int, body: JSONObject): ProtonHttpResponse = ProtonHttpResponse(
        status = status,
        body = body.toString().toByteArray(Charsets.UTF_8),
    )

    private fun ok(vararg pairs: Pair<String, Any?>): ProtonHttpResponse {
        val body = JSONObject().put("Code", 1000)
        for ((key, value) in pairs) body.put(key, value)
        return reply(200, body)
    }

    private fun logical(id: String, name: String, ip: String): JSONObject = JSONObject()
        .put("ID", id)
        .put("Name", name)
        .put("ExitCountry", "CH")
        .put("City", "Zurich")
        .put("Load", 5)
        .put("Tier", 2)
        .put("Status", 1)
        .put("Features", 0)
        .put(
            "Servers",
            JSONArray(
                listOf(
                    JSONObject()
                        .put("Status", 1)
                        .put("EntryIP", ip)
                        .put("Domain", "ch.example.com")
                        .put("X25519PublicKey", publicKey)
                        .put("Label", JSONObject.NULL),
                ),
            ),
        )

    private fun directory(): ProtonHttpResponse = ok(
        "LogicalServers" to JSONArray(
            listOf(
                logical("n1", "CH-1", "185.159.157.10"),
                logical("n2", "CH-2", "185.159.157.11"),
            ),
        ),
    )

    private fun config(): ProtonHttpResponse = ok(
        "DefaultPorts" to JSONObject().put(
            "WireGuard",
            JSONObject().put("UDP", JSONArray(listOf(51820))),
        ),
    )

    private fun permissions(): ProtonHttpResponse = ok(
        "VPN" to JSONObject().put("Status", 1).put("MaxConnect", 10).put("MaxTier", 2),
        "Delinquent" to 0,
    )

    private fun path(request: ProtonHttpRequest): String = request.url.removePrefix(PROTON_API_ORIGIN)

    private fun awaitFinished(engine: ProtonEngine, timeoutMs: Long = 5000L): ProtonJobView {
        val deadline = System.currentTimeMillis() + timeoutMs
        var last: ProtonJobView? = null
        while (System.currentTimeMillis() < deadline) {
            val view = engine.snapshot().job
            last = view
            if (view != null && view.state !in setOf("running", "waiting_totp", "waiting_verification", "waiting_node")) {
                Thread.sleep(60)
                return view
            }
            Thread.sleep(10)
        }
        throw AssertionError("job did not finish: $last")
    }

    @Test
    fun refreshRotatesTheSessionAndSavesTheDirectory() {
        val store = newStore()
        val value = record(identityLabel = "login")
        store.save(value)
        val transport = FakeTransport { request ->
            val p = path(request)
            when {
                request.method == "GET" && p == "/core/v4/users" ->
                    ok("User" to JSONObject().put("ID", "u-1"))
                request.method == "GET" && p == "/vpn/v2" -> permissions()
                request.method == "GET" && p == "/vpn/v2/clientconfig" -> config()
                request.method == "GET" && p == PROTON_DIRECTORY_PATH -> directory()
                else -> reply(404, JSONObject().put("Code", 404))
            }
        }
        val engine = engine(store, transport)
        val started = System.currentTimeMillis() / 1000
        val start = engine.command("refresh", profileId = value.id)
        assertNull(start.error)
        assertNotNull(start.job?.id)
        val done = awaitFinished(engine)
        assertEquals("completed", done.state)
        assertEquals(value.id, done.profileId)

        val saved = store.load(value.id)
        assertEquals("uid-1", saved.session.uid)
        assertEquals("access-1", saved.session.accessToken)
        assertEquals("u-1", saved.session.userId)
        assertEquals(5, saved.version)
        assertEquals(listOf("n1", "n2"), saved.serverCatalog.map { it.id })
        assertNotEquals(value.catalogRevision, saved.catalogRevision)
        assertTrue(saved.permissionsAt >= started)
        assertTrue(saved.permissionsAt <= System.currentTimeMillis() / 1000 + 1)

        val paths = transport.seen.map { path(it) }
        assertEquals(
            listOf("/core/v4/users", "/vpn/v2", "/vpn/v2/clientconfig", PROTON_DIRECTORY_PATH),
            paths,
        )
        val first = transport.seen.first()
        assertEquals("uid-1", first.headers["x-pm-uid"])
        assertEquals("Bearer access-1", first.headers["authorization"])
        assertEquals(identity.appVersion, first.headers["x-pm-appversion"])
        assertEquals(identity.userAgent, first.headers["user-agent"])
        assertEquals("de-DE", first.headers["x-pm-locale"])
        assertFalse(transport.seen.any { it.method == "DELETE" })
    }

    @Test
    fun refreshDemandsSignInAfterAnEarlierRotation() {
        val store = newStore()
        val value = record(rotationPending = true)
        store.save(value)
        val transport = FakeTransport { reply(500, JSONObject().put("Code", 500)) }
        val engine = engine(store, transport)
        val refused = engine.command("refresh", profileId = value.id)
        assertNull(refused.error)
        val done = awaitFinished(engine)
        assertEquals("failed", done.state)
        assertEquals("reauthentication_required", done.failure)
        assertTrue(transport.seen.isEmpty())
        assertEquals(value, store.load(value.id))
    }

    @Test
    fun refreshRecoversOnceAfterA401AndRetiresTheOldSession() {
        val store = newStore()
        val value = record(
            uid = "uid-old",
            access = "access-old",
            refresh = "refresh-old",
            certificateChain = "CERT",
            expiresAt = 200,
            refreshAt = 100,
        )
        store.save(value)
        val unauthorizedOnce = AtomicBoolean(false)
        val transport = FakeTransport { request ->
            val p = path(request)
            when {
                request.method == "GET" && p == "/core/v4/users" -> {
                    val token = request.headers["authorization"]
                    if (token == "Bearer access-old" && unauthorizedOnce.compareAndSet(false, true)) {
                        reply(401, JSONObject().put("Code", 401))
                    } else if (token == "Bearer access-new" && request.headers["x-pm-uid"] == "uid-new") {
                        ok("User" to JSONObject().put("ID", "u-1"))
                    } else {
                        reply(401, JSONObject().put("Code", 401))
                    }
                }
                request.method == "POST" && p == "/auth/v4/refresh" -> {
                    val body = JSONObject(String(request.body ?: ByteArray(0), Charsets.UTF_8))
                    assertEquals("uid-old", body.opt("UID"))
                    assertEquals("refresh-old", body.opt("RefreshToken"))
                    ok(
                        "UID" to "uid-new",
                        "AccessToken" to "access-new",
                        "RefreshToken" to "refresh-new",
                        "UserID" to "u-1",
                    )
                }
                request.method == "DELETE" && p == "/auth/v4" -> {
                    assertEquals("uid-old", request.headers["x-pm-uid"])
                    assertEquals("Bearer access-old", request.headers["authorization"])
                    ok()
                }
                request.method == "GET" && p == "/vpn/v2" -> permissions()
                request.method == "GET" && p == "/vpn/v2/clientconfig" -> config()
                request.method == "GET" && p == PROTON_DIRECTORY_PATH -> directory()
                else -> reply(404, JSONObject().put("Code", 404))
            }
        }
        val engine = engine(store, transport)
        engine.command("refresh", profileId = value.id)
        val done = awaitFinished(engine)
        assertEquals("completed", done.state)
        assertEquals(value.id, done.profileId)

        val saved = store.load(value.id)
        assertEquals("uid-new", saved.session.uid)
        assertEquals("access-new", saved.session.accessToken)
        assertEquals("refresh-new", saved.session.refreshToken)
        assertEquals("u-1", saved.session.userId)
        assertFalse(saved.rotationPending)
        assertTrue(saved.retiredSessions.isEmpty())
        assertEquals("", saved.certificateChain)
        assertEquals(0L, saved.expiresAt)
        assertEquals(0L, saved.refreshAt)
        assertNotEquals(value.catalogRevision, saved.catalogRevision)

        val paths = transport.seen.map { path(it) }
        assertEquals(7, paths.size)
        assertEquals(1, paths.count { it == "/auth/v4/refresh" })
        assertEquals(1, paths.count { it == PROTON_DIRECTORY_PATH })
        assertEquals(
            listOf("/core/v4/users", "/auth/v4/refresh", "/auth/v4", "/core/v4/users", "/vpn/v2", "/vpn/v2/clientconfig", PROTON_DIRECTORY_PATH),
            paths,
        )
    }

    @Test
    fun chooseServerSavesTheNodeAndRefusesAnUnknownOne() {
        val store = newStore()
        val value = record()
        store.save(value)
        val transport = FakeTransport { reply(500, JSONObject().put("Code", 500)) }
        val engine = engine(store, transport)
        val picked = engine.command("choose_server", profileId = value.id, nodeId = "n2")
        assertNull(picked.error)
        assertEquals("completed", picked.job?.state)
        assertEquals(value.id, picked.job?.profileId)
        assertEquals("n2", store.load(value.id).serverId)
        assertEquals(5, store.load(value.id).version)
        assertEquals(1L, store.load(value.id).revision)

        val automatic = engine.command("choose_server", profileId = value.id, nodeId = null)
        assertNull(automatic.error)
        assertEquals("completed", automatic.job?.state)
        assertNull(store.load(value.id).serverId)

        val refused = engine.command("choose_server", profileId = value.id, nodeId = "missing")
        assertEquals("invalid_node", refused.error)
        assertNull(store.load(value.id).serverId)
        val missing = engine.command("choose_server", profileId = UUID.randomUUID().toString(), nodeId = "n1")
        assertEquals("session_not_found", missing.error)
        assertTrue(transport.seen.isEmpty())
    }

    @Test
    fun forgetRemovesEveryRecordOfTheAccount() {
        val store = newStore()
        val a1 = record(id = "11111111-1111-4111-8111-111111111111", userId = "u-1", uid = "uid-a1")
        val a2 = record(id = "22222222-2222-4222-8222-222222222222", userId = "u-1", uid = "uid-a2")
        val b1 = record(id = "33333333-3333-4333-8333-333333333333", userId = "u-2", uid = "uid-b1")
        store.save(a1)
        store.save(a2)
        store.save(b1)
        val transport = FakeTransport { reply(500, JSONObject().put("Code", 500)) }
        val engine = engine(store, transport)
        val done = engine.command("forget", profileId = a1.id)
        assertNull(done.error)
        assertEquals("completed", done.job?.state)
        assertNull(done.job?.profileId)
        assertEquals(listOf(b1.id), store.records().map { it.id })
        assertTrue(transport.seen.isEmpty())

        val absent = engine.command("forget", profileId = UUID.randomUUID().toString())
        assertNull(absent.error)
        assertEquals("completed", absent.job?.state)
        assertEquals(listOf(b1.id), store.records().map { it.id })
    }

    @Test
    fun logoutRevokesEveryHandleBeforeRemoving() {
        val store = newStore()
        val retired = ProtonRetired(
            session = ProtonSession("uid-0", "access-0", "", ""),
            apiIdentity = identity,
        )
        val a1 = record(
            id = "11111111-1111-4111-8111-111111111111",
            userId = "u-1",
            uid = "uid-1",
            access = "access-1",
            retired = listOf(retired),
        )
        val a2 = record(
            id = "22222222-2222-4222-8222-222222222222",
            userId = "u-1",
            uid = "uid-2",
            access = "access-2",
        )
        store.save(a1)
        store.save(a2)
        assertEquals("uid-0", store.load(a1.id).retiredSessions.first().session.uid)
        assertEquals("access-0", store.load(a1.id).retiredSessions.first().session.accessToken)
        val deleted = Collections.synchronizedList(ArrayList<String>())
        val tokens = Collections.synchronizedList(ArrayList<String>())
        val pendingSeen = AtomicBoolean(false)
        val transport = FakeTransport { request ->
            val p = path(request)
            if (request.method == "DELETE" && p == "/auth/v4") {
                val uid = request.headers["x-pm-uid"].orEmpty()
                deleted.add(uid)
                tokens.add(request.headers["authorization"].orEmpty())
                if (uid == "uid-0") {
                    val loaded = store.load(a1.id)
                    if (loaded.rotationPending) pendingSeen.set(true)
                }
                ok()
            } else {
                reply(404, JSONObject().put("Code", 404))
            }
        }
        val engine = engine(store, transport)
        val done = engine.command("logout", profileId = a1.id)
        assertNull(done.error)
        val finished = awaitFinished(engine)
        assertEquals("completed", finished.state)
        assertNull(finished.profileId)
        assertTrue(store.records().isEmpty())
        assertEquals(listOf("uid-0", "uid-1", "uid-2"), deleted)
        assertEquals(listOf("Bearer access-0", "Bearer access-1", "Bearer access-2"), tokens)
        assertTrue(pendingSeen.get())
    }

    @Test
    fun logoutKeepsTheRecordWhenRevocationIsUnconfirmed() {
        val store = newStore()
        val value = record()
        store.save(value)
        val transport = FakeTransport { request ->
            if (request.method == "DELETE" && path(request) == "/auth/v4") {
                reply(500, JSONObject().put("Code", 500))
            } else {
                reply(404, JSONObject().put("Code", 404))
            }
        }
        val engine = engine(store, transport)
        engine.command("logout", profileId = value.id)
        val done = awaitFinished(engine)
        assertEquals("failed", done.state)
        assertEquals("revocation_failed_remote_state_unknown", done.failure)
        val kept = store.load(value.id)
        assertTrue(kept.rotationPending)
        assertEquals(1, transport.seen.count { it.method == "DELETE" })
    }

    @Test
    fun serversPagesComeFromTheSavedCatalogWithoutNetwork() {
        val store = newStore()
        val catalog = (0 until 130).map { meta("node-%03d".format(it), name = "CH-%03d".format(it), load = it % 100) }
        val value = record(catalog = catalog)
        store.save(value)
        val transport = FakeTransport { reply(500, JSONObject().put("Code", 500)) }
        val engine = engine(store, transport)

        val first = engine.command("servers", profileId = value.id)
        assertNull(first.error)
        assertNull(first.job)
        assertEquals(128, first.servers.size)
        assertEquals(0, first.serverOffset)
        assertEquals(130, first.serverTotal)
        assertEquals(value.catalogRevision, first.serverRevision)
        assertEquals("node-000", first.servers.first().id)

        val second = engine.command("servers", profileId = value.id, offset = 128)
        assertNull(second.error)
        assertEquals(2, second.servers.size)
        assertEquals(128, second.serverOffset)
        assertEquals(130, second.serverTotal)
        assertEquals("node-128", second.servers.first().id)

        val last = engine.command("servers", profileId = value.id, offset = 130)
        assertNull(last.error)
        assertTrue(last.servers.isEmpty())
        assertEquals(130, last.serverOffset)
        assertEquals(130, last.serverTotal)

        val unknown = engine.command("servers", profileId = UUID.randomUUID().toString())
        assertEquals("session_not_found", unknown.error)
        assertTrue(transport.seen.isEmpty())
    }

    @Test
    fun serversFilterByNodeAndRefuseOffsetPastTheEnd() {
        val store = newStore()
        val value = record(catalog = (0 until 300).map { meta("logical-$it", name = "CH-$it", load = 1) })
        store.save(value)
        val transport = FakeTransport { reply(500, JSONObject().put("Code", 500)) }
        val engine = engine(store, transport)

        val filtered = engine.command("servers", profileId = value.id, nodeId = "logical-299")
        assertNull(filtered.error)
        assertEquals(1, filtered.servers.size)
        assertEquals("logical-299", filtered.servers.first().id)
        assertEquals(1, filtered.serverTotal)
        assertEquals(value.catalogRevision, filtered.serverRevision)

        val unlisted = engine.command("servers", profileId = value.id, nodeId = "unlisted")
        assertNull(unlisted.error)
        assertTrue(unlisted.servers.isEmpty())
        assertEquals(0, unlisted.serverTotal)

        val past = engine.command("servers", profileId = value.id, offset = 301)
        assertEquals("invalid_request", past.error)
        assertNull(past.job)
        val beyond = engine.command("servers", profileId = value.id, offset = 300)
        assertNull(beyond.error)
        assertTrue(beyond.servers.isEmpty())
        assertTrue(transport.seen.isEmpty())
    }

    @Test
    fun selectNodeIsRefusedWhileNoNodeWaitIsActive() {
        val store = newStore()
        val value = record()
        store.save(value)
        val transport = FakeTransport { reply(500, JSONObject().put("Code", 500)) }
        val engine = engine(store, transport)
        val jobId = UUID.randomUUID().toString()
        assertEquals("job_not_found", engine.command("select_node", jobId = jobId, nodeId = "n1").error)
        assertEquals("invalid_request", engine.command("select_node", jobId = jobId).error)

        val chosen = engine.command("choose_server", profileId = value.id, nodeId = "n1")
        val finished = chosen.job?.id ?: throw AssertionError("no job")
        val delivered = engine.command("select_node", jobId = finished, nodeId = "n2")
        assertEquals("unexpected_interaction", delivered.error)
        assertEquals("completed", engine.snapshot().job?.state)
        assertEquals("n1", store.load(value.id).serverId)
        assertTrue(transport.seen.isEmpty())
    }

    @Test
    fun badInputIsRefusedBeforeAnyRequest() {
        val store = newStore()
        val value = record()
        store.save(value)
        val transport = FakeTransport { reply(500, JSONObject().put("Code", 500)) }
        val engine = engine(store, transport)

        val huge = "x".repeat(40 * 1024 + 1)
        assertEquals("invalid_sensitive_input", engine.command("login", input = huge).error)
        assertEquals("invalid_sensitive_input", engine.command("guest", input = "x").error)
        assertEquals("invalid_sensitive_input", engine.command("refresh", profileId = value.id, input = "x").error)
        assertEquals("invalid_request", engine.command("refresh", profileId = "not-a-uuid").error)
        assertEquals("invalid_request", engine.command("choose_server", profileId = value.id, nodeId = "").error)
        assertEquals("invalid_request", engine.command("servers", profileId = value.id, offset = -1).error)
        assertEquals("invalid_request", engine.command("refresh", profileId = value.id, offset = 5).error)
        assertEquals("invalid_request", engine.command("get", jobId = "nope").error)
        assertEquals("invalid_request", engine.command("totp").error)
        assertEquals("invalid_request", engine.command("verify", jobId = UUID.randomUUID().toString()).error)
        assertEquals("invalid_request", engine.command("handoff").error)
        val missing = UUID.randomUUID().toString()
        val missingStart = engine.command("refresh", profileId = missing)
        assertEquals("session_not_found", missingStart.error)
        assertNull(missingStart.job?.id)
        assertTrue(transport.seen.isEmpty())
        assertEquals(listOf(value.id), store.records().map { it.id })

        val empty = ProtonEngine(store, transport, device, { 1_700_000_000L }, { null })
        val tooLong = "a".repeat(257)
        assertEquals(
            "invalid_request",
            empty.command("choose_server", profileId = value.id, nodeId = tooLong).error,
        )
    }

    @Test
    fun prepareConnectionInvalidatesAStateLessDirectoryCacheForAutomaticSelection() {
        val store = newStore()
        val now = 1_700_000_000L
        val legacy = node(meta("n1")).copy(stateKnown = false)
        val cache = ProtonConnectionCache(
            permissionsAt = now - 60,
            directoryAt = now - 60,
            peers = listOf(legacy),
            configAt = now - 60,
            udpPorts = listOf(51820),
            directoryComplete = true,
            directoryLastModified = null,
        )
        val value = record(connectionCache = cache)
        store.save(value)
        val transport = FakeTransport { request ->
            if (request.method == "GET" && path(request) == PROTON_DIRECTORY_PATH) directory()
            else reply(404, JSONObject().put("Code", 404))
        }
        val engine = engine(store, transport)

        val updated = engine.prepareConnection(value.id, NoInteraction(), ProtonCancel(), transport, now)

        assertEquals(listOf(PROTON_DIRECTORY_PATH), transport.seen.map { path(it) })
        val saved = updated.connectionCache ?: throw AssertionError("no cache")
        assertEquals(listOf("n1", "n2"), saved.peers.map { it.meta.id })
        assertTrue(saved.peers.all { it.stateKnown })
        assertEquals(now, saved.directoryAt)
    }

    @Test
    fun prepareConnectionKeepsAFreshKnownStateDirectoryCache() {
        val store = newStore()
        val now = 1_700_000_000L
        val cache = ProtonConnectionCache(
            permissionsAt = now - 60,
            directoryAt = now - 60,
            peers = listOf(node(meta("n1"))),
            configAt = now - 60,
            udpPorts = listOf(51820),
            directoryComplete = true,
            directoryLastModified = null,
        )
        val value = record(connectionCache = cache)
        store.save(value)
        val transport = FakeTransport { reply(500, JSONObject().put("Code", 500)) }
        val engine = engine(store, transport)

        val updated = engine.prepareConnection(value.id, NoInteraction(), ProtonCancel(), transport, now)

        assertTrue(transport.seen.isEmpty())
        assertEquals(listOf("n1"), updated.connectionCache?.peers?.map { it.meta.id })
        assertEquals(now - 60, updated.connectionCache?.directoryAt)
    }

    @Test
    fun refreshConnectionClearsTheCacheOnANonTransientFailure() {
        val store = newStore()
        val now = 1_700_000_000L
        val cache = ProtonConnectionCache(
            permissionsAt = now - 13 * 3600,
            directoryAt = now - 60,
            peers = listOf(node(meta("n1"))),
            configAt = now - 60,
            udpPorts = listOf(51820),
            directoryComplete = true,
            directoryLastModified = null,
        )
        val value = record(connectionCache = cache)
        store.save(value)
        val transport = FakeTransport { reply(403, JSONObject().put("Code", 403)) }
        val engine = engine(store, transport)

        val reason = try {
            engine.refreshConnection(value.id, value, NoInteraction(), ProtonCancel(), transport, now)
            "no failure"
        } catch (failure: ProtonFailure) {
            failure.reason
        }

        assertEquals("api_rejected", reason)
        assertNull(store.load(value.id).connectionCache)
        assertEquals(listOf("/core/v4/users"), transport.seen.map { path(it) })
    }

    @Test
    fun refreshConnectionKeepsTheCacheOnATransientFailure() {
        val store = newStore()
        val now = 1_700_000_000L
        val cache = ProtonConnectionCache(
            permissionsAt = now - 13 * 3600,
            directoryAt = now - 60,
            peers = listOf(node(meta("n1"))),
            configAt = now - 60,
            udpPorts = listOf(51820),
            directoryComplete = true,
            directoryLastModified = null,
        )
        val value = record(connectionCache = cache)
        store.save(value)
        val transport = FakeTransport { reply(503, JSONObject().put("Code", 503)) }
        val engine = engine(store, transport)

        val reason = try {
            engine.refreshConnection(value.id, value, NoInteraction(), ProtonCancel(), transport, now)
            "no failure"
        } catch (failure: ProtonFailure) {
            failure.reason
        }

        assertEquals("api_rejected", reason)
        assertEquals(cache, store.load(value.id).connectionCache)
        assertEquals(listOf("/core/v4/users"), transport.seen.map { path(it) })
    }

    @Test
    fun prepareConnectionResolvesAPinnedNodeFromTheFreshCacheWithoutADirectoryFetch() {
        val store = newStore()
        val now = 1_700_000_000L
        val cache = ProtonConnectionCache(
            permissionsAt = now - 60,
            directoryAt = now - 60,
            peers = listOf(node(meta("n1")), node(meta("n2"))),
            configAt = now - 60,
            udpPorts = listOf(51820),
            directoryComplete = false,
            directoryLastModified = null,
        )
        val value = record(connectionCache = cache)
        store.save(value)
        val transport = FakeTransport { reply(404, JSONObject().put("Code", 404)) }
        val engine = engine(store, transport)
        val selection = ProtonConnectionSelection()
        selection.remember(value.id, null, "n2")

        val updated = engine.prepareConnection(value.id, NoInteraction(), ProtonCancel(), transport, now, selection)

        // The pinned node resolves from the fresh cache: the incomplete
        // directory is not invalidated and no directory request is made.
        assertTrue(transport.seen.isEmpty())
        assertEquals(listOf("n1", "n2"), updated.connectionCache?.peers?.map { it.meta.id })
        assertFalse(updated.connectionCache?.directoryComplete ?: true)
        assertEquals(cache.directoryAt, updated.connectionCache?.directoryAt)
        assertEquals("n2", selection.selected(value.id, null))
    }

    @Test
    fun prepareConnectionPrefersAManualNodeOverAPinForAnotherPreference() {
        val store = newStore()
        val now = 1_700_000_000L
        val cache = ProtonConnectionCache(
            permissionsAt = now - 60,
            directoryAt = now - 60,
            peers = listOf(node(meta("n1")), node(meta("n2"))),
            configAt = now - 60,
            udpPorts = listOf(51820),
            directoryComplete = false,
            directoryLastModified = null,
        )
        val value = record(serverId = "n1", connectionCache = cache)
        store.save(value)
        val transport = FakeTransport { reply(404, JSONObject().put("Code", 404)) }
        val engine = engine(store, transport)
        val selection = ProtonConnectionSelection()
        selection.remember(value.id, null, "n2")

        val updated = engine.prepareConnection(value.id, NoInteraction(), ProtonCancel(), transport, now, selection)

        assertTrue(transport.seen.isEmpty())
        assertEquals("n1", updated.selectedServer())
        assertEquals(listOf("n1", "n2"), updated.connectionCache?.peers?.map { it.meta.id })
        assertFalse(updated.connectionCache?.directoryComplete ?: true)
        // The pin for the other preference was cleared.
        assertNull(selection.selected(value.id, null))
    }

    @Test
    fun prepareConnectionPinnedNodeMissingFromTheDirectoryIsSelectedServerUnavailable() {
        val store = newStore()
        val now = 1_700_000_000L
        val cache = ProtonConnectionCache(
            permissionsAt = now - 60,
            directoryAt = now - 60,
            peers = listOf(node(meta("n1"))),
            configAt = now - 60,
            udpPorts = listOf(51820),
            directoryComplete = true,
            directoryLastModified = null,
        )
        val value = record(connectionCache = cache)
        store.save(value)
        val transport = FakeTransport { request ->
            when {
                request.method == "GET" && path(request) == PROTON_DIRECTORY_PATH -> ok(
                    "LogicalServers" to JSONArray(listOf(logical("n1", "CH-1", "185.159.157.10"))),
                )
                else -> reply(404, JSONObject().put("Code", 404))
            }
        }
        val engine = engine(store, transport)
        val selection = ProtonConnectionSelection()
        selection.remember(value.id, null, "n2")

        val reason = try {
            engine.prepareConnection(value.id, NoInteraction(), ProtonCancel(), transport, now, selection)
            "no failure"
        } catch (failure: ProtonFailure) {
            failure.reason
        }

        assertEquals("selected_server_unavailable", reason)
        assertEquals(listOf(PROTON_DIRECTORY_PATH), transport.seen.map { path(it) })
        assertEquals("n2", selection.selected(value.id, null))
    }

    @Test
    fun invalidatePeerClearsTheDirectoryAndConfigButKeepsSelectionTokensAndCertificate() {
        val store = newStore()
        val now = 1_700_000_000L
        val cache = ProtonConnectionCache(
            permissionsAt = now - 60,
            directoryAt = now - 60,
            peers = listOf(node(meta("n1")), node(meta("n2"))),
            configAt = now - 60,
            udpPorts = listOf(51820),
            directoryComplete = true,
            directoryLastModified = null,
        )
        val value = record(
            serverId = "n2",
            connectionCache = cache,
            certificateChain = "certificate-chain",
            expiresAt = now + 3600,
            refreshAt = now + 1800,
        )
        store.save(value)
        val engine = engine(store, FakeTransport { reply(500, JSONObject().put("Code", 500)) })

        engine.invalidatePeer(value.id)

        val saved = store.load(value.id)
        val cleared = saved.connectionCache ?: throw AssertionError("cache removed")
        assertEquals(0L, cleared.configAt)
        assertEquals(0L, cleared.directoryAt)
        assertTrue(cleared.peers.isEmpty())
        assertFalse(cleared.directoryComplete)
        assertNull(cleared.directoryLastModified)
        assertEquals(51820, cleared.udpPorts.single())
        assertEquals(cache.permissionsAt, cleared.permissionsAt)
        assertEquals("n2", saved.selectedServer())
        assertEquals(value.session, saved.session)
        assertEquals("certificate-chain", saved.certificateChain)
        assertEquals(value.ed25519Seed, saved.ed25519Seed)
        assertEquals(now + 3600, saved.expiresAt)

        // No cache is a no-op.
        val bare = record()
        store.save(bare)
        engine.invalidatePeer(bare.id)
        assertNull(store.load(bare.id).connectionCache)
    }

    private class NoInteraction : ProtonInteraction {
        override fun phase(name: String) = Unit
        override fun totp(cancel: ProtonCancel): String = throw ProtonFailure("reauthentication_required")
        override fun verify(challenge: String, methods: List<String>, cancel: ProtonCancel): Pair<String, String> =
            throw ProtonFailure("reauthentication_required")
    }

    private class FakeTransport(
        private val handle: (ProtonHttpRequest) -> ProtonHttpResponse,
    ) : ProtonTransport {
        val seen: MutableList<ProtonHttpRequest> = Collections.synchronizedList(ArrayList())
        override fun exchange(request: ProtonHttpRequest, cancel: ProtonCancel?): ProtonHttpResponse {
            seen.add(request)
            return handle(request)
        }
    }
}
