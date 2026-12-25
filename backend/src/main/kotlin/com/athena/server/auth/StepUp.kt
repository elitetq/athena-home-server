package com.athena.server.auth

import com.athena.server.config.AuthConfig
import com.athena.server.models.Actor
import com.athena.server.models.ClientContext
import com.athena.server.models.UserPrincipal
import com.athena.server.plugins.Errors
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.MasterPasswordCheck
import com.athena.server.services.VaultKeyHolder
import com.athena.server.crypto.MasterKey
import java.time.Clock
import java.util.concurrent.ConcurrentHashMap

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
        val allowed = login.factorsFor(user, client, passkeys?.rpIdFor(client.host)) - Factor.RECOVERY
        val pending = if (factor == Factor.PASSKEY) challenges.remove(principal.sessionId) else null
        val entry = pending?.takeIf { clock.millis() - it.at <= CHALLENGE_MS }?.let { p ->
            // checkFactor reads the challenge from a pre-auth shaped holder; reuse it rather than a second code path.
            PreAuthStore.PreAuth(user.id, true, client.ingress, client.ip, clock.millis()).also { it.passkey = p.challenge }
        }
        val ok = factor in allowed && login.checkFactor(user, factor, value, entry, client)
        val actor = Actor(user.id, principal.sessionId, client.ip, client.ingress)
        if (!ok) {
            audit.record(AuditType.STEP_UP_FAILED, actor, mapOf("factor" to factor.wire))
            if (sessions.stepUpFailed(principal.sessionId)) throw Errors.unauthorized()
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
 * The master password check for signed-in actions (Lockdown off, kill switch release, crypto changes). A wrong
 * password counts toward the sign-in block like a wrong second factor; a right one opens the vault for this run.
 */
class MasterPasswordService(
    private val users: UserRepository,
    private val masterKey: MasterKey,
    private val limits: SignInLimits,
    private val vaultKeys: VaultKeyHolder,
    private val audit: AuditLog,
) : MasterPasswordCheck {
    override suspend fun check(user: UserPrincipal, client: ClientContext, password: String): Boolean {
        val stored = users.byId(user.userId) ?: return false
        if (limits.isBlocked(stored.id, client.ingress)) return false
        val key = masterKey.unlock(stored.id, password, stored.masterWrap, client.ingress)
        if (key == null) {
            audit.record(AuditType.MASTER_FAILED, Actor(stored.id, user.sessionId, client.ip, client.ingress))
            limits.recordFailure(stored.id, client, FailureKind.MASTER)
            return false
        }
        try {
            vaultKeys.put(stored.id, key)
        } finally {
            key.fill(0)
        }
        return true
    }
}
