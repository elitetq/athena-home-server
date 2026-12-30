package com.athena.server.auth

import com.athena.server.config.AuthConfig
import com.athena.server.crypto.MasterKey
import com.athena.server.models.Actor
import com.athena.server.models.ClientContext
import com.athena.server.models.Ingress
import com.athena.server.models.UserPrincipal
import com.athena.server.plugins.Errors
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.LockdownService
import com.athena.server.services.MasterPasswordCheck
import com.athena.server.services.VaultKeyHolder
import kotlinx.coroutines.delay
import org.slf4j.Logger
import org.slf4j.LoggerFactory
import java.time.Clock
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TimeSource

/**
 * Step-up: confirming it's still you before a sensitive action. Only a second factor counts (TOTP, or a passkey
 * where the policy wants one), never the master password alone. Five failures sign the session out. A success
 * marks the session elevated for a few minutes and gives it a new token.
 */
class StepUpService(
    private val clock: Clock,
    private val config: AuthConfig,
    private val users: UserRepository,
    private val login: LoginService,
    private val sessions: SessionService,
    private val passkeys: PasskeyLogin?,
    private val audit: AuditLog,
) {
    private class Pending(val challenge: PasskeyChallenge, val at: Long)

    private val challenges = ConcurrentHashMap<String, Pending>()

    class Elevated(val token: String, val until: Long)

    suspend fun passkeyOptions(principal: UserPrincipal, client: ClientContext): String {
        val rpId = passkeys?.rpIdFor(client.host) ?: throw Errors.badRequest("Passkeys aren't set up for this address.")
        val oldest = clock.millis() - CHALLENGE_MS
        challenges.entries.removeIf { it.value.at < oldest }
        val challenge = passkeys.startLogin(rpId)
        challenges[principal.sessionId] = Pending(challenge, clock.millis())
        return challenge.optionsJson
    }

    suspend fun stepUp(principal: UserPrincipal, client: ClientContext, factor: Factor, value: String): Elevated {
        val user = users.byId(principal.userId) ?: throw Errors.unauthorized()
        // Counted before it is checked, so many tries at the same moment can't all pass before the first one counts.
        if (!sessions.takeStepUp(principal.sessionId)) {
            sessions.endAfterFailedStepUps(principal.sessionId)
            throw Errors.unauthorized()
        }
        val allowed = login.factorsFor(user, client, passkeys?.rpIdFor(client.host)) - Factor.RECOVERY
        val pending = if (factor == Factor.PASSKEY) challenges.remove(principal.sessionId) else null
        val entry = pending?.takeIf { clock.millis() - it.at <= CHALLENGE_MS }?.let { p ->
            // checkFactor reads the challenge from a pre-auth shaped holder; reuse it rather than a second code path.
            PreAuthStore.PreAuth(user.id, user.passwordHash, client.ingress, client.ip, clock.millis()).also { it.passkey = p.challenge }
        }
        val ok = factor in allowed && login.checkFactor(user, factor, value, entry, client)
        val actor = Actor(user.id, principal.sessionId, client.ip, client.ingress)
        if (!ok) {
            audit.record(AuditType.STEP_UP_FAILED, actor, mapOf("factor" to factor.wire))
            if (sessions.endAfterFailedStepUps(principal.sessionId)) throw Errors.unauthorized()
            throw Errors.signInFailed()
        }
        val until = clock.millis() + config.elevation.inWholeMilliseconds
        val token = sessions.elevate(principal.sessionId, until) ?: throw Errors.unauthorized()
        audit.record(AuditType.STEP_UP, actor, mapOf("factor" to factor.wire))
        return Elevated(token, until)
    }

    private companion object {
        const val CHALLENGE_MS = 2 * 60_000L
    }
}

/**
 * The master password: checked for signed-in actions (kill switch release, crypto changes), and used to turn Lockdown
 * off, which is the only thing that opens the vault. A wrong one counts toward the sign-in block like a wrong second
 * factor.
 */
class MasterPasswordService(
    private val users: UserRepository,
    private val masterKey: MasterKey,
    private val limits: SignInLimits,
    private val lockdown: LockdownService,
    private val vaultKeys: VaultKeyHolder,
    private val audit: AuditLog,
    /** Minimum time a failed/refused check takes, so a blocked account doesn't answer noticeably faster than Argon2. */
    private val failureTime: Duration = 750.milliseconds,
    /** The kill switch is on. Requests from the internet that were let in before it must not open anything after it. */
    private val tunnelClosed: () -> Boolean = { false },
) : MasterPasswordCheck {
    override suspend fun check(user: UserPrincipal, client: ClientContext, password: String): Boolean {
        val stored = users.byId(user.userId) ?: return false
        val key = unlock(stored, Actor(stored.id, user.sessionId, client.ip, client.ingress), client, password, step = null) ?: return false
        key.fill(0)
        return true
    }

    /**
     * Turns Lockdown off and opens the vault, if [password] is right. [step] says in the security log where it
     * happened. The key is kept only once Lockdown is off, so a failure in between leaves the vault shut.
     */
    suspend fun liftLockdown(user: User, actor: Actor, client: ClientContext, password: String, step: String? = null): Boolean {
        val asOf = lockdown.timesTurnedOn()
        val key = unlock(user, actor, client, password, step) ?: return false
        try {
            if (client.ingress == Ingress.TUNNEL && tunnelClosed()) throw Errors.lockdown()
            lockdown.turnOffVerified(actor, asOf) { vaultKeys.put(user.id, key) }
            upgradeWrap(user, client, password, key)
        } finally {
            key.fill(0)
        }
        return true
    }

    /** The vault key, or null for a wrong password or a blocked account. Zero it when done. */
    suspend fun unlock(user: User, actor: Actor, client: ClientContext, password: String, step: String?): ByteArray? {
        val started = TimeSource.Monotonic.markNow()
        val tried = limits.attempt(user.id, client, FailureKind.MASTER) {
            masterKey.unlock(user.id, password, user.masterWrap, client.ingress).also { key ->
                if (key == null) audit.record(AuditType.MASTER_FAILED, actor, step?.let { mapOf("step" to it) }.orEmpty())
            }
        }
        if (tried.value == null && failureTime > Duration.ZERO) {
            val remaining = failureTime - started.elapsedNow()
            if (remaining.isPositive()) delay(remaining)
        }
        return tried.value
    }

    /** Wraps the vault key again when the hash settings were raised since. The old wrap would stay as cheap to guess as it was. */
    private suspend fun upgradeWrap(user: User, client: ClientContext, password: String, key: ByteArray) {
        if (!masterKey.needsRewrap(user.masterWrap)) return
        try {
            users.replaceMasterWrap(user.id, user.masterWrap, masterKey.rewrap(user.id, key, password, client.ingress))
        } catch (e: Exception) {
            // The old wrap still works, and the next right password tries again.
            log.warn("Could not strengthen the vault key's wrap: {}", e.javaClass.simpleName)
        }
    }

    private companion object {
        val log: Logger = LoggerFactory.getLogger(MasterPasswordService::class.java)
    }
}
