package com.athena.server.crypto

import com.athena.server.config.Argon2Params
import com.athena.server.models.Ingress
import com.athena.server.plugins.Errors
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration

/**
 * Runs Argon2id, the slow, memory-hard part of every password check, with a strict budget so a flood of sign-in
 * attempts can't use up the Pi's memory or stop the owner from signing in.
 *
 * Each ingress (and the admin CLI) has its own lane: one hash at a time, at most [maxWaiting] queued, and a queued
 * caller gives up after [queueTimeout] with `503 busy`. A flood through the tunnel therefore never delays a sign-in
 * over Tailscale. Hashes run on their own threads, never on Netty's or the database's.
 */
class Argon2Runner(private val maxWaiting: Int, private val queueTimeout: Duration) : AutoCloseable {
    private class Lane {
        val permit = Semaphore(1)
        val waiting = AtomicInteger(0)
    }

    private val lanes = mapOf(Ingress.TUNNEL to Lane(), Ingress.PRIVATE to Lane())
    private val cliLane = Lane()
    private val executor = Executors.newFixedThreadPool(3) { r -> Thread(r, "athena-argon2").apply { isDaemon = true } }
    private val dispatcher = executor.asCoroutineDispatcher()

    /** Runs [block] in the lane for [ingress] (null is the admin CLI). Throws `503 busy` if the lane is full. */
    suspend fun <T> run(ingress: Ingress?, block: () -> T): T {
        val lane = ingress?.let { lanes.getValue(it) } ?: cliLane
        if (lane.waiting.incrementAndGet() > maxWaiting + 1) {
            lane.waiting.decrementAndGet()
            throw Errors.busy()
        }
        try {
            // Remembered in a variable: the time limit can pass in the instant after the permit was given, and a permit
            // that nobody gives back would close this lane until a restart.
            var permitted = false
            withTimeoutOrNull(queueTimeout) {
                lane.permit.acquire()
                permitted = true
            }
            if (!permitted) throw Errors.busy()
            try {
                return withContext(dispatcher) { block() }
            } finally {
                lane.permit.release()
            }
        } finally {
            lane.waiting.decrementAndGet()
        }
    }

    override fun close() {
        dispatcher.close()
    }

    companion object {
        /** Raw Argon2id (version 1.3). [secret] is the Argon2 key (the pepper), never stored with the hash. */
        fun derive(password: ByteArray, salt: ByteArray, secret: ByteArray, params: Argon2Params, length: Int = 32): ByteArray {
            val p = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withMemoryAsKB(params.memoryKiB)
                .withIterations(params.iterations)
                .withParallelism(params.parallelism)
                .withSalt(salt)
                .withSecret(secret)
                .build()
            val out = ByteArray(length)
            Argon2BytesGenerator().apply { init(p) }.generateBytes(password, out)
            return out
        }
    }
}

/**
 * Login password hashes: Argon2id keyed with the pepper (so a copy of the database alone can't be cracked offline),
 * stored in the standard PHC form `$argon2id$v=19$m=…,t=…,p=…$salt$hash`.
 */
class PasswordHasher(
    private val runner: Argon2Runner,
    private val params: Argon2Params,
    private val pepper: ByteArray,
) {
    data class Verification(val ok: Boolean, val needsRehash: Boolean)

    // A real hash of a random password, so checking an unknown username costs the same as a known one.
    private val dummy: String = encode(params, Rand.bytes(SALT_BYTES), Argon2Runner.derive(Rand.bytes(16), Rand.bytes(SALT_BYTES), pepper, params))

    suspend fun hash(password: String, ingress: Ingress?): String {
        checkLength(password)
        val salt = Rand.bytes(SALT_BYTES)
        val hash = runner.run(ingress) { Argon2Runner.derive(password.toByteArray(Charsets.UTF_8), salt, pepper, params) }
        return encode(params, salt, hash)
    }

    /**
     * Checks [password] against [encoded] in constant time. A null [encoded] (unknown user) still runs a full hash
     * and returns false. A malformed hash is a failure, never an exception the caller could tell apart.
     */
    suspend fun verify(password: String, encoded: String?, ingress: Ingress?): Verification {
        val parsed = decode(encoded ?: dummy) ?: decode(dummy)!!
        val input = password.take(MAX_LENGTH).toByteArray(Charsets.UTF_8)
        val actual = runner.run(ingress) { Argon2Runner.derive(input, parsed.salt, pepper, parsed.params, parsed.hash.size) }
        val ok = encoded != null && password.length <= MAX_LENGTH && Hashes.equal(actual, parsed.hash)
        return Verification(ok, ok && !parsed.params.atLeast(params))
    }

    private fun checkLength(password: String) {
        require(password.length in 1..MAX_LENGTH) { "Passwords are 1 to $MAX_LENGTH characters" }
    }

    companion object {
        const val MAX_LENGTH = 256
        private const val SALT_BYTES = 16
        private val B64 = Base64.getEncoder().withoutPadding()

        /** The settings [encoded] was really made with, or null if it isn't one of ours. */
        fun paramsOf(encoded: String): Argon2Params? = decode(encoded)?.params

        private data class Parsed(val params: Argon2Params, val salt: ByteArray, val hash: ByteArray)

        /** Parses `$argon2id$v=19$m=<kib>,t=<n>,p=<n>$<salt>$<hash>`; null for anything else. */
        private fun decode(encoded: String): Parsed? {
            val parts = encoded.split('$')
            if (parts.size != 6 || parts[0].isNotEmpty() || parts[1] != "argon2id" || parts[2] != "v=19") return null
            val kv = parts[3].split(',').associate { it.substringBefore('=') to it.substringAfter('=', "") }
            if (kv.keys != setOf("m", "t", "p")) return null
            val p = Argon2Params(kv["m"]?.toIntOrNull() ?: return null, kv["t"]?.toIntOrNull() ?: return null, kv["p"]?.toIntOrNull() ?: return null)
            // Never run a hash with parameters weaker than the floor, whatever the stored string says, nor absurd ones.
            if (!p.atLeast(Argon2Params.FLOOR) || p.memoryKiB > 1024 * 1024 || p.iterations > 20 || p.parallelism > 8) return null
            val dec = Base64.getDecoder()
            val salt = runCatching { dec.decode(parts[4]) }.getOrNull()?.takeIf { it.size in 16..64 } ?: return null
            val hash = runCatching { dec.decode(parts[5]) }.getOrNull()?.takeIf { it.size in 16..64 } ?: return null
            return Parsed(p, salt, hash)
        }

        private fun encode(p: Argon2Params, salt: ByteArray, hash: ByteArray) = listOf(
            "", "argon2id", "v=19", "m=${p.memoryKiB},t=${p.iterations},p=${p.parallelism}", B64.encodeToString(salt), B64.encodeToString(hash),
        ).joinToString("$")
    }
}
