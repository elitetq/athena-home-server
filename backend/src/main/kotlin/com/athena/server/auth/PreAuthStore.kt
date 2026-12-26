package com.athena.server.auth

import com.athena.server.crypto.Hashes
import com.athena.server.crypto.Rand
import com.athena.server.models.ClientContext
import com.athena.server.models.Ingress
import java.time.Clock
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.time.Duration

/**
 * Half-finished sign-ins (password given, second factor or master password still to come). In memory only: a
 * restart simply means signing in again. Each one is bound to the ingress and IP that started it, lives
 * [lifetime], allows [MAX_ATTEMPTS] tries, and holds at most one passkey challenge, used once.
 */
class PreAuthStore(private val clock: Clock, private val lifetime: Duration) {
    enum class Stage { SECOND_FACTOR, MASTER }

    class PreAuth(
        /** Null when the username doesn't exist. */
        val userId: Long?,
        /** The stored hash that the password was right for, or null when it was wrong. The client is never told. */
        val verifiedHash: String?,
        val ingress: Ingress,
        val ip: String,
        val createdAt: Long,
    ) {
        val passwordOk: Boolean get() = verifiedHash != null

        /** A stronger hash of the right password, made when the stored one is weaker than today's settings. */
        @Volatile var pendingHash: kotlinx.coroutines.Deferred<String>? = null
        @Volatile var stage: Stage = Stage.SECOND_FACTOR
        /** Atomic, so requests sent at the same moment can't get more tries than one after another would. */
        val attempts = AtomicInteger()
        private val challenge = AtomicReference<PasskeyChallenge?>()
        var passkey: PasskeyChallenge?
            get() = challenge.get()
            set(value) = challenge.set(value)

        /** The WebAuthn challenge, which works once. */
        fun takePasskey(): PasskeyChallenge? = challenge.getAndSet(null)

        /** True once the password and the second factor were both right. */
        val factorDone: Boolean get() = stage == Stage.MASTER
    }

    private val entries = ConcurrentHashMap<String, PreAuth>()

    /** Stores [entry] and returns the token for the pre-auth cookie. */
    fun put(entry: PreAuth): String {
        purge()
        if (entries.size >= MAX_ENTRIES) {
            entries.entries.minByOrNull { it.value.createdAt }?.let { entries.remove(it.key) }
        }
        val token = Rand.token()
        entries[key(token)] = entry
        return token
    }

    /** The live pre-auth for [token] from the same client, or null. */
    fun get(token: String?, client: ClientContext): PreAuth? {
        if (token == null || token.length !in 40..64) return null
        val entry = entries[key(token)] ?: return null
        if (clock.millis() - entry.createdAt > lifetime.inWholeMilliseconds || entry.ingress != client.ingress || entry.ip != client.ip) {
            entries.remove(key(token))
            return null
        }
        return entry
    }

    /** Counts a try. Returns false (and forgets the entry) when the tries are used up. */
    fun attempt(token: String, entry: PreAuth): Boolean {
        if (entry.attempts.incrementAndGet() > MAX_ATTEMPTS) {
            entries.remove(key(token))
            return false
        }
        return true
    }

    fun remove(token: String) {
        entries.remove(key(token))
    }

    private fun purge() {
        val oldest = clock.millis() - lifetime.inWholeMilliseconds
        entries.entries.removeIf { it.value.createdAt < oldest }
    }

    private fun key(token: String) = Hashes.hex(Hashes.sha256(token))

    companion object {
        const val MAX_ATTEMPTS = 3
        const val MAX_ENTRIES = 256
    }
}
