package com.athena.server.crypto

import com.athena.server.config.Argon2Params
import com.athena.server.models.Ingress
import java.util.Base64

/**
 * The master password guards the vault key. Nothing about the master password is stored except the vault key
 * wrapped (AES-256-GCM) under a key derived from it with Argon2id:
 *
 *     kek  = Argon2id(master password, salt, secret = master pepper)
 *     wrap = AES-256-GCM(kek, vault key, aad = "athena/vault-key/v1/user:<id>")
 *
 * Checking the master password means unwrapping the vault key: a wrong password fails the GCM tag. So the vault
 * key can only exist in memory after someone typed the master password, and a copy of the SD card (database and
 * env file together) still needs the master password to open the vault. All symmetric, so it is quantum-safe.
 *
 * Stored form: `v1$<m>$<t>$<p>$<salt b64>$<box b64>`.
 */
class MasterKey(
    private val runner: Argon2Runner,
    private val params: Argon2Params,
    private val pepper: ByteArray,
) {
    class Created(val encoded: String, val vaultKey: ByteArray)

    /** Makes a new vault key and wraps it under [master]. */
    suspend fun create(userId: Long, master: String, ingress: Ingress?): Created {
        requireValid(master)
        val vaultKey = Rand.bytes(32)
        return Created(wrap(userId, master, vaultKey, ingress), vaultKey)
    }

    /** The vault key, or null if [master] is wrong or [encoded] is damaged. Never throws for a wrong password. */
    suspend fun unlock(userId: Long, master: String, encoded: String, ingress: Ingress?): ByteArray? {
        if (master.length !in 1..MAX_LENGTH) return null
        val parsed = parse(encoded) ?: return null
        val input = master.toByteArray(Charsets.UTF_8)
        val kek = try {
            runner.run(ingress) { Argon2Runner.derive(input, parsed.salt, pepper, parsed.params) }
        } finally {
            input.fill(0)
        }
        return try {
            SecretBox(kek).open(parsed.box, aad(userId))
        } catch (e: SecretBoxException) {
            null
        } finally {
            kek.fill(0)
        }
    }

    /** True if [encoded] was made with weaker settings than today's. */
    fun needsRewrap(encoded: String): Boolean = paramsOf(encoded)?.atLeast(params) == false

    /** Re-wraps the same vault key under [newMaster] (after [unlock] succeeded with the old one). */
    suspend fun rewrap(userId: Long, vaultKey: ByteArray, newMaster: String, ingress: Ingress?): String {
        requireValid(newMaster)
        return wrap(userId, newMaster, vaultKey, ingress)
    }

    private suspend fun wrap(userId: Long, master: String, vaultKey: ByteArray, ingress: Ingress?): String {
        val salt = Rand.bytes(16)
        val kek = runner.run(ingress) { Argon2Runner.derive(master.toByteArray(Charsets.UTF_8), salt, pepper, params) }
        try {
            val box = SecretBox(kek).seal(vaultKey, aad(userId))
            val b64 = Base64.getEncoder().withoutPadding()
            return listOf(
                "v1", params.memoryKiB.toString(), params.iterations.toString(), params.parallelism.toString(),
                b64.encodeToString(salt), b64.encodeToString(box),
            ).joinToString("$")
        } finally {
            kek.fill(0)
        }
    }

    private fun aad(userId: Long) = "athena/vault-key/v1/user:$userId"

    companion object {
        const val MIN_LENGTH = 14
        const val MAX_LENGTH = 256

        /** The settings [encoded] was really made with, or null if it is damaged. */
        fun paramsOf(encoded: String): Argon2Params? = parse(encoded)?.params

        private class Parsed(val params: Argon2Params, val salt: ByteArray, val box: ByteArray)

        private fun parse(encoded: String): Parsed? {
            val parts = encoded.split('$')
            if (parts.size != 6 || parts[0] != "v1") return null
            val p = Argon2Params(
                parts[1].toIntOrNull() ?: return null,
                parts[2].toIntOrNull() ?: return null,
                parts[3].toIntOrNull() ?: return null,
            )
            // Never derive with parameters weaker than the floor, whatever the stored string says.
            if (!p.atLeast(Argon2Params.FLOOR) || p.memoryKiB > 1024 * 1024 || p.iterations > 20 || p.parallelism > 8) return null
            val dec = Base64.getDecoder()
            val salt = runCatching { dec.decode(parts[4]) }.getOrNull() ?: return null
            val box = runCatching { dec.decode(parts[5]) }.getOrNull() ?: return null
            return Parsed(p, salt, box)
        }

        fun requireValid(master: String) {
            require(master.length in MIN_LENGTH..MAX_LENGTH) { "The master password must be $MIN_LENGTH to $MAX_LENGTH characters" }
        }
    }
}
