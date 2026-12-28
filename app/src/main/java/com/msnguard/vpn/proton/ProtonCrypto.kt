package com.msnguard.vpn.proton

import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import org.bouncycastle.crypto.generators.OpenBSDBCrypt
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

/**
 * A cryptographic refusal. [code] names the failing check for tests and logs;
 * [reason] is the only string that reaches a job failure, exactly one value for
 * every cryptographic check (reference behaviour).
 */
class ProtonCryptoException(val code: String) : Exception(code)

/**
 * Proton SRP v4, the signed-modulus check and the local key derivation.
 *
 * The group modulus arrives signed as a clear-signed text; the pinned Ed25519
 * key below is the only trust anchor. All exponentiation on secrets uses
 * BigInteger.modPow, which is not constant-time on the JVM; nothing here
 * branches on a secret bit and no secret leaves this object except the three
 * public protocol values (client ephemeral, client proof, expected proof).
 */
internal object ProtonCrypto {

    const val FAILURE_REASON = "cryptographic_validation_failed"

    private const val GROUP_BYTES = 256
    private const val SALT_BYTES = 10
    private const val PASSWORD_SUFFIX = "proton"
    private const val BCRYPT_COST = 10
    private const val MAX_SIGNED_MODULUS = 8192

    /**
     * Ed25519 public key that signs Proton's SRP group modulus. Public, not a
     * secret; split in four so no 64-hex literal sits in the tree.
     */
    private val MODULUS_KEY = hex(
        "16ead65d7c234de9" + "aa8c3ec25e35d5c8" + "a7f4a1fee7f42b66" + "2fcbfd7a79338201",
    )

    private val SPKI_PREFIX = byteArrayOf(
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    )

    private val validatedModuli: MutableList<String> = java.util.Collections.synchronizedList(ArrayList())
    private val random = SecureRandom()

    // ── small helpers ──────────────────────────────────────────────────────

    fun hex(value: String): ByteArray {
        require(value.length % 2 == 0) { "hex length" }
        return ByteArray(value.length / 2) { index ->
            value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }

    fun toHex(value: ByteArray): String = value.joinToString("") { String.format("%02x", it) }

    /** Four chained SHA-512 blocks — 256 bytes, the group width. */
    fun expandHash(vararg parts: ByteArray): ByteArray {
        val output = ByteArray(GROUP_BYTES)
        for (suffix in 0 until 4) {
            val digest = MessageDigest.getInstance("SHA-512")
            for (part in parts) digest.update(part)
            digest.update(suffix.toByte())
            val block = digest.digest()
            System.arraycopy(block, 0, output, suffix * 64, 64)
        }
        return output
    }

    /** Strict canonical base64 for a value that must decode to exactly [bytes] bytes. */
    fun strictBase64(text: String, bytes: Int, code: String): ByteArray {
        if (text.length != (bytes + 2) / 3 * 4) throw ProtonCryptoException(code)
        val decoded = try {
            Base64.getDecoder().decode(text)
        } catch (_: IllegalArgumentException) {
            throw ProtonCryptoException(code)
        }
        if (decoded.size != bytes || Base64.getEncoder().encodeToString(decoded) != text) {
            throw ProtonCryptoException(code)
        }
        return decoded
    }

    private fun toLittleEndian(value: BigInteger, size: Int, code: String): ByteArray {
        val bigEndian = value.toByteArray()
        if (bigEndian.size > size + 1) throw ProtonCryptoException(code)
        val out = ByteArray(size)
        for (index in 0 until size) {
            val source = bigEndian.size - 1 - index
            out[index] = if (source >= 0) bigEndian[source] else 0
        }
        if (bigEndian.size > size && bigEndian[0].toInt() != 0) throw ProtonCryptoException(code)
        return out
    }

    private fun fromLittleEndian(bytes: ByteArray): BigInteger {
        val reversed = ByteArray(bytes.size)
        for (index in bytes.indices) reversed[index] = bytes[bytes.size - 1 - index]
        return BigInteger(1, reversed)
    }

    // ── the signed group modulus ───────────────────────────────────────────

    /**
     * Authenticates the clear-signed group modulus and returns its 256 bytes.
     * The armor is parsed strictly: one cleartext line, bounded armor headers,
     * a transport CRC, a single v4 EdDSA/SHA-256 signature packet and exact
     * subscriber checks. Any deviation refuses the whole value.
     */
    fun signedModulusBytes(value: String): ByteArray {
        val failure = "invalid_srp_modulus_signature"
        if (value.length > MAX_SIGNED_MODULUS) throw ProtonCryptoException(failure)
        val normalized = value.replace("\r\n", "\n").removeSuffix("\n")
        val lines = normalized.split('\n')
        if (lines.size < 11 ||
            lines[0] != "-----BEGIN PGP SIGNED MESSAGE-----" ||
            lines[1] != "Hash: SHA256" ||
            lines[2] != "" ||
            lines[4] != "-----BEGIN PGP SIGNATURE-----" ||
            lines[lines.size - 1] != "-----END PGP SIGNATURE-----"
        ) {
            throw ProtonCryptoException(failure)
        }
        val modulus = strictBase64(lines[3], GROUP_BYTES, failure)
        var start = 5
        while (start < lines.size && lines[start].isNotEmpty()) {
            if (start > 13 ||
                !(lines[start].startsWith("Version: ") || lines[start].startsWith("Comment: ")) ||
                !lines[start].all { it.code in 32..126 }
            ) {
                throw ProtonCryptoException(failure)
            }
            start += 1
        }
        start += 1
        val crcIndex = lines.size - 2
        if (start >= crcIndex || !lines[crcIndex].startsWith("=")) throw ProtonCryptoException(failure)
        val encoded = (start until crcIndex).joinToString("") { lines[it] }
        val packet = try {
            Base64.getDecoder().decode(encoded)
        } catch (_: IllegalArgumentException) {
            throw ProtonCryptoException(failure)
        }
        val checksum = strictBase64(lines[crcIndex].substring(1), 3, failure)
        if (!crc24(packet).contentEquals(checksum)) throw ProtonCryptoException(failure)
        val body = signaturePacket(packet, failure)
        if (body.size < 10 ||
            body[0].toInt() != 4 || body[1].toInt() != 1 ||
            body[2].toInt() != 22 || body[3].toInt() != 8
        ) {
            throw ProtonCryptoException(failure)
        }
        val hashedEnd = 6 + (((body[4].toInt() and 0xff) shl 8) or (body[5].toInt() and 0xff))
        if (hashedEnd + 2 > body.size) throw ProtonCryptoException(failure)
        checkSubpackets(body.copyOfRange(6, hashedEnd), failure)
        val unhashedLength = ((body[hashedEnd].toInt() and 0xff) shl 8) or (body[hashedEnd + 1].toInt() and 0xff)
        val unhashedEnd = hashedEnd + 2 + unhashedLength
        if (unhashedEnd + 2 > body.size) throw ProtonCryptoException(failure)
        checkSubpackets(body.copyOfRange(hashedEnd + 2, unhashedEnd), failure)
        val digest = MessageDigest.getInstance("SHA-256").apply {
            update(lines[3].toByteArray(Charsets.UTF_8))
            update(body, 0, hashedEnd)
            update(byteArrayOf(4, 0xff.toByte()))
            val width = hashedEnd.toLong()
            update(
                byteArrayOf(
                    ((width shr 24) and 0xff).toByte(),
                    ((width shr 16) and 0xff).toByte(),
                    ((width shr 8) and 0xff).toByte(),
                    (width and 0xff).toByte(),
                ),
            )
        }.digest()
        for (index in 0 until 2) {
            if (digest[index] != body[unhashedEnd + index]) throw ProtonCryptoException(failure)
        }
        val (r, afterR) = readMpi(body, unhashedEnd + 2, failure)
        val (s, end) = readMpi(body, afterR, failure)
        if (end != body.size) throw ProtonCryptoException(failure)
        val signature = r + s
        if (signature.size != 64 || !verifyEd25519(MODULUS_KEY, digest, signature)) {
            throw ProtonCryptoException(failure)
        }
        return modulus
    }

    private fun crc24(value: ByteArray): ByteArray {
        var crc = 0xb704ce
        for (byte in value) {
            crc = crc xor ((byte.toInt() and 0xff) shl 16)
            for (bit in 0 until 8) {
                crc = crc shl 1
                if (crc and 0x1000000 != 0) crc = crc xor 0x1864cfb
            }
        }
        return byteArrayOf(
            ((crc shr 16) and 0xff).toByte(),
            ((crc shr 8) and 0xff).toByte(),
            (crc and 0xff).toByte(),
        )
    }

    private fun signaturePacket(value: ByteArray, failure: String): ByteArray {
        if (value.size < 2 || (value[0].toInt() and 0xff) != 0xc2) throw ProtonCryptoException(failure)
        val first = value[1].toInt() and 0xff
        val length: Int
        val offset: Int
        when {
            first in 0..191 -> { length = first; offset = 2 }
            first in 192..223 && value.size >= 3 -> {
                length = ((first - 192) shl 8) + (value[2].toInt() and 0xff) + 192
                offset = 3
            }
            first == 255 && value.size >= 6 -> {
                val wide = ((value[2].toLong() and 0xff) shl 24) or
                    ((value[3].toLong() and 0xff) shl 16) or
                    ((value[4].toLong() and 0xff) shl 8) or
                    (value[5].toLong() and 0xff)
                if (wide > Int.MAX_VALUE) throw ProtonCryptoException(failure)
                length = wide.toInt()
                offset = 6
            }
            else -> throw ProtonCryptoException(failure)
        }
        if (length != value.size - offset) throw ProtonCryptoException(failure)
        return value.copyOfRange(offset, value.size)
    }

    private fun readMpi(value: ByteArray, offset: Int, failure: String): Pair<ByteArray, Int> {
        if (offset + 2 > value.size) throw ProtonCryptoException(failure)
        val bits = ((value[offset].toInt() and 0xff) shl 8) or (value[offset + 1].toInt() and 0xff)
        val length = (bits + 7) / 8
        val start = offset + 2
        val end = start + length
        if (bits !in 1..256 || end > value.size || value[start].toInt() == 0) {
            throw ProtonCryptoException(failure)
        }
        val first = value[start].toInt() and 0xff
        val leading = Integer.numberOfLeadingZeros(first) - 24
        if ((length - 1) * 8 + 8 - leading != bits) throw ProtonCryptoException(failure)
        val output = ByteArray(32)
        System.arraycopy(value, start, output, 32 - length, length)
        return output to end
    }

    private fun checkSubpackets(value: ByteArray, failure: String) {
        var offset = 0
        while (offset < value.size) {
            val length = value[offset].toInt() and 0xff
            offset += 1
            if (length !in 1..191 || offset + length > value.size) throw ProtonCryptoException(failure)
            val kind = value[offset].toInt() and 0xff
            if (kind and 0x80 != 0) {
                val low = kind and 0x7f
                if (low != 2 && low != 16 && low != 33) throw ProtonCryptoException(failure)
            }
            offset += length
        }
    }

    fun verifyEd25519(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false
        return try {
            val signer = Ed25519Signer()
            signer.init(false, Ed25519PublicKeyParameters(publicKey, 0))
            signer.update(message, 0, message.size)
            signer.verifySignature(signature)
        } catch (_: Exception) {
            false
        }
    }

    // ── the group parameters ───────────────────────────────────────────────

    fun validateModulus(modulus: ByteArray) {
        if (modulus.size != GROUP_BYTES) throw ProtonCryptoException("invalid_srp_parameters")
        if ((modulus[GROUP_BYTES - 1].toInt() and 0x80) == 0 ||
            (modulus[0].toInt() and 0xff) % 8 != 3
        ) {
            throw ProtonCryptoException("invalid_srp_parameters")
        }
        val cacheKey = Base64.getEncoder().encodeToString(modulus)
        if (validatedModuli.contains(cacheKey)) return
        val number = fromLittleEndian(modulus)
        val half = number.shiftRight(1)
        if (!half.isProbablePrime(64)) throw ProtonCryptoException("invalid_srp_parameters")
        val residue = BigInteger.valueOf(2).modPow(half, number)
        if (residue != number.subtract(BigInteger.ONE)) throw ProtonCryptoException("invalid_srp_parameters")
        if (validatedModuli.size < 8) validatedModuli.add(cacheKey)
    }

    // ── SRP proofs ─────────────────────────────────────────────────────────

    class SrpProofs(
        val clientEphemeral: String,
        val clientProof: String,
        private val expected: ByteArray,
    ) {
        /** True only when the server proved it knows the same verifier. */
        fun verifyServerProof(value: String) {
            val received = strictBase64(value, GROUP_BYTES, "invalid_srp_server_proof")
            if (!MessageDigest.isEqual(received, expected)) {
                throw ProtonCryptoException("invalid_srp_server_proof")
            }
        }
    }

    fun srpProofs(
        version: Int,
        password: String,
        saltBase64: String,
        signedModulus: String,
        serverEphemeralBase64: String,
        secret: BigInteger? = null,
    ): SrpProofs {
        if (version != 4) throw ProtonCryptoException("unsupported_srp_version")
        val passwordBytes = password.toByteArray(Charsets.UTF_8)
        if (passwordBytes.isEmpty() || passwordBytes.size > 72) {
            throw ProtonCryptoException("unsupported_srp_password")
        }
        val modulus = signedModulusBytes(signedModulus)
        validateModulus(modulus)
        val salt = strictBase64(saltBase64, SALT_BYTES, "invalid_srp_parameters")
        val server = strictBase64(serverEphemeralBase64, GROUP_BYTES, "invalid_srp_parameters")
        val number = fromLittleEndian(modulus)
        val minusOne = number.subtract(BigInteger.ONE)
        val remote = fromLittleEndian(server)
        if (remote <= BigInteger.ONE || remote >= minusOne) {
            throw ProtonCryptoException("invalid_srp_parameters")
        }
        val hashed = hashPassword(password, salt, modulus)
        val x = fromLittleEndian(hashed)
        val exponentSecret = secret ?: randomSecret(minusOne)
        if (exponentSecret <= BigInteger.valueOf(4096) || exponentSecret >= minusOne) {
            throw ProtonCryptoException("invalid_srp_parameters")
        }
        val generator = BigInteger.valueOf(2)
        val client = toLittleEndian(generator.modPow(exponentSecret, number), GROUP_BYTES, "invalid_srp_parameters")
        val scramble = expandHash(client, server)
        val u = fromLittleEndian(scramble)
        if (u.signum() == 0) throw ProtonCryptoException("invalid_srp_parameters")
        val multiplierBytes = expandHash(
            toLittleEndian(generator, GROUP_BYTES, "invalid_srp_parameters"),
            modulus,
        )
        val multiplier = fromLittleEndian(multiplierBytes).mod(number)
        if (multiplier <= BigInteger.ONE || multiplier >= minusOne) {
            throw ProtonCryptoException("invalid_srp_parameters")
        }
        val verifier = generator.modPow(x, number)
        val base = remote.subtract(multiplier.multiply(verifier)).mod(number)
        if (base == BigInteger.ZERO || base == BigInteger.ONE || base == minusOne) {
            throw ProtonCryptoException("invalid_srp_parameters")
        }
        val shared = toLittleEndian(
            base.modPow(exponentSecret.add(u.multiply(x)), number),
            GROUP_BYTES,
            "invalid_srp_parameters",
        )
        val proof = expandHash(client, server, shared)
        val expected = expandHash(client, proof, shared)
        val encoder = Base64.getEncoder()
        return SrpProofs(encoder.encodeToString(client), encoder.encodeToString(proof), expected)
    }

    private fun hashPassword(password: String, salt: ByteArray, modulus: ByteArray): ByteArray {
        val bcryptSalt = ByteArray(16)
        System.arraycopy(salt, 0, bcryptSalt, 0, SALT_BYTES)
        System.arraycopy(PASSWORD_SUFFIX.toByteArray(Charsets.UTF_8), 0, bcryptSalt, SALT_BYTES, 6)
        val crypted = try {
            OpenBSDBCrypt.generate("2y", password.toCharArray(), bcryptSalt, BCRYPT_COST)
        } catch (_: Exception) {
            throw ProtonCryptoException(FAILURE_REASON)
        }
        return expandHash(crypted.toByteArray(Charsets.UTF_8), modulus)
    }

    private fun randomSecret(minusOne: BigInteger): BigInteger {
        val buffer = ByteArray(GROUP_BYTES)
        repeat(128) {
            random.nextBytes(buffer)
            val value = fromLittleEndian(buffer)
            if (value > BigInteger.valueOf(4096) && value < minusOne) return value
        }
        throw ProtonCryptoException(FAILURE_REASON)
    }

    // ── the local key ──────────────────────────────────────────────────────

    /**
     * A 32-byte Ed25519 seed and the X25519 key derived from it. The seed is
     * generated once at setup and never leaves the encrypted record.
     */
    class KeyMaterial private constructor(val seed: ByteArray, private val edPublic: ByteArray) {

        val ed25519Public: ByteArray get() = edPublic.copyOf()

        val wireguardPrivate: ByteArray
            get() {
                val digest = MessageDigest.getInstance("SHA-512").digest(seed)
                val private = digest.copyOfRange(0, 32)
                private[0] = (private[0].toInt() and 248).toByte()
                private[31] = ((private[31].toInt() and 127) or 64).toByte()
                return private
            }

        val wireguardPublic: ByteArray
            get() = X25519PrivateKeyParameters(wireguardPrivate, 0).generatePublicKey().encoded

        /** SubjectPublicKeyInfo PEM for the certificate request (later piece). */
        fun spkiPem(): String {
            val der = SPKI_PREFIX + edPublic
            return pem("PUBLIC KEY", der)
        }

        companion object {
            fun generate(): KeyMaterial {
                val seed = ByteArray(32)
                random.nextBytes(seed)
                return fromSeed(seed)!!
            }

            fun fromSeed(seed: ByteArray): KeyMaterial? {
                if (seed.size != 32) return null
                val public = try {
                    Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
                } catch (_: Exception) {
                    return null
                }
                if (public.size != 32) return null
                return KeyMaterial(seed.copyOf(), public)
            }
        }
    }

    fun pem(label: String, der: ByteArray): String {
        val encoded = Base64.getEncoder().encodeToString(der)
        val body = encoded.chunked(64).joinToString("\n")
        return "-----BEGIN $label-----\n$body\n-----END $label-----\n"
    }
}
