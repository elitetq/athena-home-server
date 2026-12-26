package com.athena.server.crypto

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.HexFormat
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** One shared CSPRNG. `SecureRandom` is thread-safe; on Linux it reads the kernel's random source. */
object Rand {
    val secure: SecureRandom = SecureRandom()

    fun bytes(n: Int): ByteArray = ByteArray(n).also(secure::nextBytes)

    /** A URL-safe random token with [bytes] of entropy (32 bytes = 256 bits by default). */
    fun token(bytes: Int = 32): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes(bytes))
}

object Hashes {
    fun sha256(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        parts.forEach(md::update)
        return md.digest()
    }

    fun sha256(text: String): ByteArray = sha256(text.toByteArray(Charsets.UTF_8))

    fun hmacSha256(key: ByteArray, vararg parts: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        parts.forEach(mac::update)
        return mac.doFinal()
    }

    /** Constant-time comparison. Use it for every secret: tokens, codes, hashes. */
    fun equal(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    fun equal(a: String, b: String): Boolean = equal(a.toByteArray(Charsets.UTF_8), b.toByteArray(Charsets.UTF_8))

    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }
}

/** HKDF with HMAC-SHA-256 (RFC 5869). */
object Hkdf {
    fun derive(ikm: ByteArray, salt: ByteArray, info: String, length: Int): ByteArray {
        require(length in 1..255 * 32)
        val prk = Hashes.hmacSha256(if (salt.isEmpty()) ByteArray(32) else salt, ikm)
        val out = ByteArray(length)
        var prev = ByteArray(0)
        var pos = 0
        var counter = 1
        while (pos < length) {
            prev = Hashes.hmacSha256(prk, prev, info.toByteArray(Charsets.UTF_8), byteArrayOf(counter.toByte()))
            val n = minOf(prev.size, length - pos)
            System.arraycopy(prev, 0, out, pos, n)
            pos += n
            counter++
        }
        prk.fill(0)
        return out
    }
}

/**
 * AES-256-GCM for small secrets at rest (TOTP secrets, signing keys). AES-256 keeps 128-bit strength even against a
 * quantum computer (Grover), so it needs no post-quantum replacement.
 *
 * Format: `version(1) || nonce(12) || ciphertext+tag`. The [aad] binds a value to where it is stored (for example
 * `"totp:user:7"`), so a ciphertext copied to another row will not decrypt.
 */
class SecretBox(key: ByteArray) {
    /** Its own copy of the key, so the caller can zero theirs. */
    private val keySpec = SecretKeySpec(key.also { require(it.size == 32) { "SecretBox needs a 256-bit key" } }, "AES")

    fun seal(plaintext: ByteArray, aad: String): ByteArray {
        val nonce = Rand.bytes(NONCE)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
        return byteArrayOf(VERSION) + nonce + cipher.doFinal(plaintext)
    }

    /** Throws [SecretBoxException] if the value was changed, belongs elsewhere or used another key. */
    fun open(sealed: ByteArray, aad: String): ByteArray {
        if (sealed.size < 1 + NONCE + TAG_BITS / 8 || sealed[0] != VERSION) throw SecretBoxException()
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(TAG_BITS, sealed, 1, NONCE))
            cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
            cipher.doFinal(sealed, 1 + NONCE, sealed.size - 1 - NONCE)
        } catch (e: java.security.GeneralSecurityException) {
            throw SecretBoxException()
        }
    }

    private companion object {
        const val VERSION: Byte = 1
        const val NONCE = 12
        const val TAG_BITS = 128
    }
}

class SecretBoxException : RuntimeException("A stored secret could not be decrypted (wrong key or tampered data)")

/**
 * Keys derived from `ATHENA_SECRET_KEY`. Each use gets its own label, so one leaked subkey says nothing about the
 * others, and none of them is ever stored.
 */
class KeyRing(rootKey: ByteArray) {
    /** The Argon2id secret for login passwords. A stolen database alone can't be cracked offline. */
    val pepper: ByteArray = Hkdf.derive(rootKey, SALT, "athena/v1/password-pepper", 32)

    /** The Argon2id secret for the master password (a separate key, so the two hashes share nothing). */
    val masterPepper: ByteArray = Hkdf.derive(rootKey, SALT, "athena/v1/master-pepper", 32)

    /** Encrypts secrets at rest. */
    val box: SecretBox = SecretBox(Hkdf.derive(rootKey, SALT, "athena/v1/at-rest", 32))

    /** HMAC key for recovery codes and other one-time secrets that are stored as hashes. */
    val codeKey: ByteArray = Hkdf.derive(rootKey, SALT, "athena/v1/one-time-codes", 32)

    /** Picks what an unknown user name is shown at sign-in, so it always gets the same answer. */
    val decoyKey: ByteArray = Hkdf.derive(rootKey, SALT, "athena/v1/sign-in-decoy", 32)

    /** Stored in the database to notice another key. It says nothing about the key: that is 32 random bytes. */
    val checkValue: String = HexFormat.of().formatHex(Hkdf.derive(rootKey, SALT, "athena/v1/key-check", 16))

    private companion object {
        val SALT = "athena-key-ring".toByteArray(Charsets.UTF_8)
    }
}
