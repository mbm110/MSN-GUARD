package com.msnguard.vpn.proton

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.channels.OverlappingFileLockException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermission
import java.util.Base64
import java.util.UUID

/** A sealed account file is one small document; anything bigger is refused unread. */
const val MAX_RECORD_PLAINTEXT_BYTES = 8 * 1024 * 1024
const val MAX_RECORD_CIPHERTEXT_BYTES = 12 * 1024 * 1024
const val MAX_RECORDS = 128
const val MAX_CERTIFICATE_BYTES = 48 * 1024
const val MAX_CATALOG_NODES = 20000
const val CATALOG_PAGE_SIZE = 128
const val MAX_RETIRED_SESSIONS = 128
const val MAX_PROFILE_NAME_CHARS = 64
const val MAX_SERVER_ID_BYTES = 256
const val SESSION_LOCK_WAIT_MS = 200L

internal fun validUuid(text: String): Boolean = try {
    UUID.fromString(text).toString() == text
} catch (_: Exception) {
    false
}

/** A printable API token: ASCII without spaces or control characters. */
internal fun validToken(text: String): Boolean =
    text.isNotEmpty() && text.length <= 8192 && text.all { it.code in 33..126 }

internal fun validServerId(text: String): Boolean =
    text.isNotEmpty() && text.length <= MAX_SERVER_ID_BYTES && text.all { it.code in 32..126 }

internal fun base64Bytes(text: String): ByteArray? = try {
    Base64.getDecoder().decode(text)
} catch (_: Exception) {
    null
}

/** A session this account still has to retire, with the client identity it was created under. */
data class ProtonRetired(val session: ProtonSession, val apiIdentity: ProtonIdentity)

/** The handle a retired session keeps: the uid and the access token, nothing else. */
fun retiredHandle(session: ProtonSession, apiIdentity: ProtonIdentity): ProtonRetired? {
    if (!validToken(session.uid) || !validToken(session.accessToken)) return null
    return ProtonRetired(
        ProtonSession(uid = session.uid, accessToken = session.accessToken, refreshToken = "", userId = ""),
        apiIdentity,
    )
}

data class ProtonRecord(
    val version: Int = 2,
    val id: String,
    val revision: Long,
    val name: String,
    val identity: String,
    val apiIdentity: ProtonIdentity,
    val session: ProtonSession,
    val ed25519Seed: String,
    val certificateChain: String = "",
    val expiresAt: Long = 0,
    val refreshAt: Long = 0,
    val maxTier: Int,
    val node: ProtonNode,
    val rotationPending: Boolean = false,
    val serverId: String? = null,
    val serverCatalog: List<ProtonNodeMeta>,
    val retiredSessions: List<ProtonRetired>,
    val catalogRevision: String,
    val tunnelSeed: String? = null,
    val keyRecoveryAt: Long = 0,
    val permissionsAt: Long,
) {
    private fun invalid(): Nothing {
        throw ProtonFailure("invalid_record")
    }

    fun validate() {
        apiIdentity.validate()
        session.validate()
        node.validate()
        if (version !in 1..5) invalid()
        if (!validUuid(id)) invalid()
        if (!validUuid(catalogRevision)) invalid()
        val seed = base64Bytes(ed25519Seed) ?: invalid()
        if (seed.size != 32) invalid()
        tunnelSeed?.let {
            val tunnel = base64Bytes(it) ?: invalid()
            if (version < 3 || tunnel.size != 32) invalid()
        }
        if (keyRecoveryAt < 0) invalid()
        if (identity != "guest" && identity != "login") invalid()
        if (name.isEmpty() || name.codePointCount(0, name.length) > MAX_PROFILE_NAME_CHARS) invalid()
        if (name.any { it.isISOControl() }) invalid()
        if (certificateChain.length > MAX_CERTIFICATE_BYTES) invalid()
        val deferred = version in 2..5 && certificateChain.isEmpty() && expiresAt == 0L && refreshAt == 0L
        if (!deferred && certificateChain.isEmpty()) invalid()
        if (!deferred && (refreshAt <= 0 || expiresAt <= refreshAt)) invalid()
        if (serverCatalog.size > MAX_CATALOG_NODES) invalid()
        if (retiredSessions.size > MAX_RETIRED_SESSIONS) invalid()
        serverId?.let { if (!validServerId(it)) invalid() }
        val ids = HashSet<String>()
        for (item in serverCatalog) {
            item.validate()
            if (!ids.add(item.id)) invalid()
        }
        for (item in retiredSessions) {
            item.apiIdentity.validate()
            if (!validToken(item.session.uid) || !validToken(item.session.accessToken)) invalid()
            if (!rotationPending && item.session.uid == session.uid) invalid()
        }
    }

    /** The server this record is set to; empty or null means Automatic. */
    fun selectedServer(): String? =
        serverId ?: if (version == 1) node.meta.id.split(":").first() else null

    fun summary(): AccountSummary {
        val server = selectedServer()
        val nodeName = serverCatalog.firstOrNull { it.id == server }?.name ?: ""
        return AccountSummary(
            id = id,
            name = name,
            identity = identity,
            country = node.meta.country,
            nodeName = nodeName,
            expiresAt = expiresAt,
            serverCount = serverCatalog.size,
            serverId = server,
            needsLogin = rotationPending,
            cleanupPending = retiredSessions.isNotEmpty(),
            relatedIds = listOf(id),
        )
    }

    fun toJson(): JSONObject {
        val catalog = JSONArray()
        for (item in serverCatalog) catalog.put(item.toJson())
        val retired = JSONArray()
        for (item in retiredSessions) {
            retired.put(
                JSONObject()
                    .put("uid", item.session.uid)
                    .put("accessToken", item.session.accessToken)
                    .put("apiIdentity", item.apiIdentity.toJson()),
            )
        }
        return JSONObject()
            .put("version", version)
            .put("id", id)
            .put("revision", revision)
            .put("name", name)
            .put("identity", identity)
            .put("apiIdentity", apiIdentity.toJson())
            .put("session", session.toJson())
            .put("ed25519Seed", ed25519Seed)
            .put("certificateChain", certificateChain)
            .put("expiresAt", expiresAt)
            .put("refreshAt", refreshAt)
            .put("maxTier", maxTier)
            .put("node", node.toJson())
            .put("rotationPending", rotationPending)
            .put("serverId", serverId ?: JSONObject.NULL)
            .put("serverCatalog", catalog)
            .put("retiredSessions", retired)
            .put("catalogRevision", catalogRevision)
            .put("tunnelSeed", tunnelSeed ?: JSONObject.NULL)
            .put("keyRecoveryAt", keyRecoveryAt)
            .put("permissionsAt", permissionsAt)
    }

    companion object {
        /** Strict read: a field with the wrong type reads as null, never as a default. */
        fun fromJson(value: JSONObject): ProtonRecord? {
            val version = value.intField("version") ?: return null
            val id = value.stringOrNull("id") ?: return null
            val revision = value.longField("revision") ?: return null
            val name = value.stringOrNull("name") ?: return null
            val identity = value.stringOrNull("identity") ?: return null
            val api = value.optJSONObject("apiIdentity") ?: return null
            val apiIdentity = ProtonIdentity(
                appVersion = api.stringOrNull("appVersion") ?: return null,
                userAgent = api.stringOrNull("userAgent") ?: return null,
                locale = api.stringOrNull("locale") ?: return null,
            )
            val session = value.optJSONObject("session")?.toSession() ?: return null
            val ed25519Seed = value.stringOrNull("ed25519Seed") ?: return null
            val certificateChain = value.stringOrNull("certificateChain") ?: ""
            val expiresAt = value.longField("expiresAt") ?: 0L
            val refreshAt = value.longField("refreshAt") ?: 0L
            val maxTier = value.intField("maxTier") ?: return null
            val node = value.optJSONObject("node")?.let { ProtonNode.fromJson(it) } ?: return null
            val rotationPending = value.boolOrNull("rotationPending") ?: false
            val serverId = if (value.has("serverId") && !value.isNull("serverId")) {
                value.stringOrNull("serverId") ?: return null
            } else {
                null
            }
            val catalogArray = value.optJSONArray("serverCatalog") ?: return null
            val catalog = ArrayList<ProtonNodeMeta>(catalogArray.length())
            for (index in 0 until catalogArray.length()) {
                val item = catalogArray.optJSONObject(index) ?: return null
                catalog.add(
                    ProtonNodeMeta(
                        id = item.stringOrNull("id") ?: return null,
                        name = item.stringOrNull("name") ?: return null,
                        country = item.stringOrNull("country") ?: return null,
                        city = item.stringOrNull("city") ?: return null,
                        load = item.intField("load") ?: return null,
                    ),
                )
            }
            val retiredArray = value.optJSONArray("retiredSessions") ?: return null
            val retired = ArrayList<ProtonRetired>(retiredArray.length())
            for (index in 0 until retiredArray.length()) {
                val item = retiredArray.optJSONObject(index) ?: return null
                val nested = if (item.has("session")) item.optJSONObject("session") else null
                val oldUid = item.stringOrNull("uid") ?: nested?.stringOrNull("uid") ?: return null
                val oldAccess = item.stringOrNull("accessToken") ?: nested?.stringOrNull("accessToken") ?: return null
                val oldIdentity = item.optJSONObject("apiIdentity") ?: return null
                retired.add(
                    ProtonRetired(
                        ProtonSession(uid = oldUid, accessToken = oldAccess, refreshToken = "", userId = ""),
                        ProtonIdentity(
                            appVersion = oldIdentity.stringOrNull("appVersion") ?: return null,
                            userAgent = oldIdentity.stringOrNull("userAgent") ?: return null,
                            locale = oldIdentity.stringOrNull("locale") ?: return null,
                        ),
                    ),
                )
            }
            val catalogRevision = value.stringOrNull("catalogRevision") ?: return null
            val tunnelSeed = if (value.has("tunnelSeed") && !value.isNull("tunnelSeed")) {
                value.stringOrNull("tunnelSeed") ?: return null
            } else {
                null
            }
            val keyRecoveryAt = value.longField("keyRecoveryAt") ?: 0L
            val permissionsAt = value.longField("permissionsAt") ?: return null
            return ProtonRecord(
                version = version,
                id = id,
                revision = revision,
                name = name,
                identity = identity,
                apiIdentity = apiIdentity,
                session = session,
                ed25519Seed = ed25519Seed,
                certificateChain = certificateChain,
                expiresAt = expiresAt,
                refreshAt = refreshAt,
                maxTier = maxTier,
                node = node,
                rotationPending = rotationPending,
                serverId = serverId,
                serverCatalog = catalog,
                retiredSessions = retired,
                catalogRevision = catalogRevision,
                tunnelSeed = tunnelSeed,
                keyRecoveryAt = keyRecoveryAt,
                permissionsAt = permissionsAt,
            )
        }
    }
}

data class AccountSummary(
    val id: String,
    val name: String,
    val identity: String,
    val country: String,
    val nodeName: String,
    val expiresAt: Long,
    val serverCount: Int,
    val serverId: String?,
    val needsLogin: Boolean,
    val cleanupPending: Boolean,
    val relatedIds: List<String>,
)

internal fun JSONObject.stringOrNull(key: String): String? = if (has(key) && !isNull(key)) opt(key) as? String else null

internal fun JSONObject.boolOrNull(key: String): Boolean? = if (has(key) && !isNull(key)) opt(key) as? Boolean else null

internal fun ProtonIdentity.toJson(): JSONObject = JSONObject()
    .put("appVersion", appVersion)
    .put("userAgent", userAgent)
    .put("locale", locale)

internal fun ProtonSession.toJson(): JSONObject = JSONObject()
    .put("uid", uid)
    .put("accessToken", accessToken)
    .put("refreshToken", refreshToken)
    .put("userId", userId)

internal fun JSONObject.toSession(): ProtonSession? {
    val uid = stringOrNull("uid") ?: return null
    val access = stringOrNull("accessToken") ?: return null
    val refresh = stringOrNull("refreshToken") ?: return null
    val user = stringOrNull("userId") ?: ""
    val session = ProtonSession(uid, access, refresh, user)
    return try {
        session.validate(); session
    } catch (_: ProtonFailure) {
        null
    }
}

/** Seals bytes with a device key, bound to [id] so one account's file cannot be swapped for another's. */
interface ProtonCipher {
    fun seal(id: String, plain: ByteArray): ByteArray
    fun open(id: String, sealed: ByteArray): ByteArray
}

/**
 * Encrypted account files. Every refusal is a code the page can show: nothing is
 * read from a file larger than the limit or written in clear text, and a refused
 * seal leaves no file behind.
 */
class ProtonStore(private val dir: File, private val cipher: ProtonCipher) {

    private fun pathOf(id: String) = File(dir, "$id.sealed")

    private fun prepare() {
        if (!dir.exists() && !dir.mkdirs() && !dir.exists()) throw ProtonFailure("secure_storage_failed")
        if (isSymlink(dir) || !dir.isDirectory) throw ProtonFailure("secure_storage_failed")
        if (dir.exists()) {
            // One chmod call, so no concurrent reader or writer sees the directory half-permissioned.
            try {
                Files.setPosixFilePermissions(
                    dir.toPath(),
                    setOf(
                        PosixFilePermission.OWNER_READ,
                        PosixFilePermission.OWNER_WRITE,
                        PosixFilePermission.OWNER_EXECUTE,
                    ),
                )
            } catch (_: Exception) {
                // A filesystem without POSIX permissions is left to the app sandbox.
            }
        }
        try {
            for (permission in Files.getPosixFilePermissions(dir.toPath())) {
                val name = permission.name
                if (name.startsWith("GROUP_") || name.startsWith("OTHERS_")) {
                    throw ProtonFailure("secure_storage_failed")
                }
            }
        } catch (failure: ProtonFailure) {
            throw failure
        } catch (_: Exception) {
            // A filesystem without POSIX permissions is left to the app sandbox.
        }
    }

    private fun isSymlink(file: File): Boolean = try {
        Files.isSymbolicLink(file.toPath())
    } catch (_: Exception) {
        false
    }

    /**
     * Lock-free reads for the poll path. Sealed files are replaced by atomic rename,
     * so a reader never sees a torn record, and it never opens the lock file.
     */
    private fun <T> unlocked(block: () -> T): T {
        prepare()
        return block()
    }

    /** Serializes writers across processes; the lock file lives in the sealed directory. */
    private fun <T> locked(block: () -> T): T {
        prepare()
        val lockFile = File(dir, "catalog.json")
        val deadline = System.currentTimeMillis() + SESSION_LOCK_WAIT_MS
        while (true) {
            val channel = try {
                RandomAccessFile(lockFile, "rw").channel
            } catch (_: Exception) {
                throw ProtonFailure("secure_storage_failed")
            }
            val lock = try {
                channel.tryLock()
            } catch (_: OverlappingFileLockException) {
                null
            } catch (_: Exception) {
                channel.close()
                throw ProtonFailure("secure_storage_failed")
            }
            if (lock != null) {
                try {
                    return block()
                } finally {
                    try {
                        lock.release()
                    } catch (_: Exception) {
                    }
                    try {
                        channel.close()
                    } catch (_: Exception) {
                    }
                }
            }
            channel.close()
            if (System.currentTimeMillis() >= deadline) throw ProtonFailure("session_busy")
            Thread.sleep(5)
        }
    }

    private fun idsLocked(): List<String> {
        val names = dir.list() ?: throw ProtonFailure("secure_storage_failed")
        val ids = ArrayList<String>()
        for (name in names) {
            if (!name.endsWith(".sealed")) continue
            val id = name.removeSuffix(".sealed")
            if (!validUuid(id)) continue
            if (ids.size >= MAX_RECORDS) throw ProtonFailure("profile_limit")
            ids.add(id)
        }
        ids.sort()
        return ids
    }

    private fun readLocked(id: String): ProtonRecord {
        val path = pathOf(id)
        if (!path.exists() && !isSymlink(path)) throw ProtonFailure("session_not_found")
        if (isSymlink(path) || !path.isFile || path.length() > MAX_RECORD_CIPHERTEXT_BYTES) {
            throw ProtonFailure("secure_storage_failed")
        }
        val sealed = try {
            path.readBytes()
        } catch (_: Exception) {
            throw ProtonFailure("secure_storage_failed")
        }
        if (sealed.isEmpty() || sealed.size > MAX_RECORD_CIPHERTEXT_BYTES) {
            throw ProtonFailure("secure_storage_failed")
        }
        val plain = try {
            cipher.open(id, sealed)
        } catch (_: Exception) {
            throw ProtonFailure("secure_storage_failed")
        }
        if (plain.size > MAX_RECORD_PLAINTEXT_BYTES) throw ProtonFailure("secure_storage_failed")
        val record = try {
            ProtonRecord.fromJson(JSONObject(String(plain, Charsets.UTF_8)))
        } catch (_: Exception) {
            null
        } ?: throw ProtonFailure("secure_storage_failed")
        record.validate()
        if (record.id != id) throw ProtonFailure("secure_storage_failed")
        return record
    }

    private fun allLocked(): List<ProtonRecord> = idsLocked().map { readLocked(it) }

    fun load(id: String): ProtonRecord = locked { readLocked(id) }

    fun records(): List<ProtonRecord> = locked { allLocked() }

    fun summaries(): List<AccountSummary> = unlocked {
        val records = ArrayList<ProtonRecord>()
        for (id in idsLocked()) {
            try {
                records.add(readLocked(id))
            } catch (_: ProtonFailure) {
            }
        }
        val byUser = records.groupBy { it.session.userId }
        records.map { record ->
            val related = byUser[record.session.userId].orEmpty().map { it.id }
            record.summary().copy(relatedIds = related)
        }
    }

    /** Ids sharing this record's Proton user id, the record itself included. */
    fun relatedIds(id: String): List<String> = locked {
        val records = allLocked()
        val target = records.firstOrNull { it.id == id } ?: throw ProtonFailure("session_not_found")
        records.filter { it.session.userId == target.session.userId }.map { it.id }
    }

    fun save(record: ProtonRecord) {
        record.validate()
        locked {
            val ids = idsLocked()
            if (record.id !in ids && ids.size >= MAX_RECORDS) throw ProtonFailure("profile_limit")
            val path = pathOf(record.id)
            if (isSymlink(path) || (path.exists() && !path.isFile)) {
                throw ProtonFailure("secure_storage_failed")
            }
            val plain = record.toJson().toString().toByteArray(Charsets.UTF_8)
            if (plain.size > MAX_RECORD_PLAINTEXT_BYTES) throw ProtonFailure("secure_storage_failed")
            val sealed = try {
                cipher.seal(record.id, plain)
            } catch (_: Exception) {
                throw ProtonFailure("secure_storage_failed")
            }
            if (sealed.isEmpty() || sealed.size > MAX_RECORD_CIPHERTEXT_BYTES) {
                throw ProtonFailure("secure_storage_failed")
            }
            val temp = try {
                File.createTempFile(".proton-", ".tmp", dir)
            } catch (_: Exception) {
                throw ProtonFailure("secure_storage_failed")
            }
            try {
                FileOutputStream(temp).use { out ->
                    out.write(sealed)
                    out.flush()
                    out.fd.sync()
                }
                Files.move(
                    temp.toPath(),
                    path.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (_: Exception) {
                temp.delete()
                throw ProtonFailure("secure_storage_failed")
            }
        }
    }

    fun delete(id: String) {
        locked {
            val path = pathOf(id)
            if (!path.exists() && !isSymlink(path)) throw ProtonFailure("session_not_found")
            if (isSymlink(path) || !path.isFile) throw ProtonFailure("secure_storage_failed")
            if (!path.delete()) throw ProtonFailure("secure_storage_failed")
        }
    }

    /** Account files that are present but cannot be read or refuse their own validation. */
    fun unreadable(): Set<String> = unlocked {
        val out = HashSet<String>()
        for (id in idsLocked()) {
            val readable = try {
                readLocked(id); true
            } catch (_: ProtonFailure) {
                false
            }
            if (!readable) out.add(id)
        }
        out
    }
}
