package com.athena.server.auth

import com.athena.server.config.AuthConfig
import com.athena.server.config.MfaPolicy
import com.athena.server.crypto.Hashes
import com.athena.server.crypto.MasterKey
import com.athena.server.crypto.PasswordHasher
import com.athena.server.crypto.Rand
import com.athena.server.models.Actor
import com.athena.server.models.ClientContext
import com.athena.server.models.Ingress
import com.athena.server.models.Place
import com.athena.server.plugins.Errors
import com.athena.server.repository.Database
import com.athena.server.repository.queryOne
import com.athena.server.repository.update
import com.athena.server.services.AlertLevel
import com.athena.server.services.AlertSink
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.LockdownService
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import com.athena.server.services.Priority
import com.athena.server.services.VaultKeyHolder
import com.athena.server.util.IpAddresses
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.slf4j.LoggerFactory
import java.nio.ByteBuffer
import java.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TimeSource

/** A WebAuthn challenge in progress. [state] is the library's request object, opaque to everyone else. */
class PasskeyChallenge(val rpId: String, val optionsJson: String, val state: Any)

/** Passkey sign-in, implemented by [PasskeyService]. Usernameless, so the options never list anyone's credentials. */
interface PasskeyLogin {
    /** The RP id for a request Host, or null if passkeys aren't set up for it. */
    fun rpIdFor(host: String): String?
    suspend fun hasPasskeys(userId: Long, rpId: String): Boolean
    suspend fun startLogin(rpId: String): PasskeyChallenge

    /** Verifies the browser's response. Returns the id of the user the passkey belongs to, or null. */
    suspend fun finishLogin(challenge: PasskeyChallenge, responseJson: String): Long?
}

enum class Factor(val wire: String) { TOTP("totp"), PASSKEY("passkey"), RECOVERY("recovery"), MASTER("master") }

/**
 * The sign-in flow (DESIGN.md §3). Step one never says whether the username or password was right: a wrong one is
 * only found out at step two, with the same `401 sign_in_failed` as a wrong code. Every failure looks the same and
 * takes about the same time.
 */
class LoginService(
    private val db: Database,
    private val clock: Clock,
    private val config: AuthConfig,
    private val users: UserRepository,
    private val hasher: PasswordHasher,
    private val masterKey: MasterKey,
    private val totp: TotpService,
    private val recovery: RecoveryCodeService,
    private val passkeys: PasskeyLogin?,
    private val sessions: SessionService,
    private val limits: SignInLimits,
    private val preAuth: PreAuthStore,
    private val lockdown: LockdownService,
    private val vaultKeys: VaultKeyHolder,
    private val audit: AuditLog,
    private val alerts: AlertSink,
    private val notifier: Notifier,
    private val background: CoroutineScope,
    /** Picks which account an unknown user name imitates. Keep it the same across restarts and secret. */
    private val decoyKey: ByteArray = Rand.bytes(32),
    /** Every failed second step answers after at least this long, whatever went wrong. */
    private val failureTime: Duration = 750.milliseconds,
) {
    private val log = LoggerFactory.getLogger(LoginService::class.java)

    class Started(val preAuthToken: String, val factors: List<Factor>, val passkeyOptionsJson: String?)

    sealed interface Outcome {
        /** The second factor was right and Lockdown is on: the master password comes next. */
        data object NeedsMaster : Outcome

        class SignedIn(val session: SessionService.Created, val user: User) : Outcome
    }

    /** Step one. Always answers the same shape, whatever was wrong. Throws only for rate limits and `busy`. */
    suspend fun start(username: String, password: String, client: ClientContext): Started {
        if (!limits.takeStart(client)) throw Errors.tooManyRequests()
        val user = username.trim().takeIf { it.length in 1..64 }?.let { users.byUsername(it) }
        val check = hasher.verify(password, user?.passwordHash, client.ingress)
        val ok = user != null && check.ok
        if (!ok) {
            // Written after the answer: waiting for the disk only on a wrong password would tell the two apart.
            background.launch { audit.record(AuditType.SIGN_IN_FAILED, Actor(user?.id, null, client.ip, client.ingress), mapOf("step" to "password")) }
        }
        val rpId = passkeys?.rpIdFor(client.host)
        // Looked up for real names too, so both take the same steps.
        val decoy = decoyFor(username)
        val factors = (user ?: decoy)?.let { factorsFor(it, client, rpId) } ?: listOf(Factor.TOTP)
        val entry = PreAuthStore.PreAuth(user?.id, ok, client.ingress, client.ip, clock.millis())
        if (ok && check.needsRehash) {
            // Only a new hash is kept until the sign-in finishes, never the password itself.
            // It waits in this visitor's lane: the start-up check only leaves room in memory for one hash per lane.
            entry.pendingHash = background.async { hasher.hash(password, client.ingress) }
        }
        val options = if (Factor.PASSKEY in factors && rpId != null) {
            passkeys!!.startLogin(rpId).also { entry.passkey = it }.optionsJson
        } else null
        return Started(preAuth.put(entry), factors, options)
    }

    /** Step two: a TOTP code, a recovery code or a passkey response. */
    suspend fun secondFactor(token: String?, factor: Factor, value: String, client: ClientContext): Outcome {
        val started = TimeSource.Monotonic.markNow()
        val entry = preAuth.get(token, client) ?: throw Errors.signInFailed()
        if (entry.stage != PreAuthStore.Stage.SECOND_FACTOR || factor == Factor.MASTER) throw Errors.signInFailed()
        if (!preAuth.attempt(token!!, entry)) throw Errors.signInFailed()
        val user = entry.userId?.let { users.byId(it) }
        val blocked = user != null && limits.isBlocked(user.id, client.ingress)
        val allowed = user != null && factor in factorsFor(user, client, passkeys?.rpIdFor(client.host))
        // Only checked after a right password: checking uses up a recovery code or a TOTP step, and a stranger who
        // guesses at the password must not be able to do that. The fixed failure time below hides the difference.
        val factorOk = user != null && entry.passwordOk && !blocked && allowed && checkFactor(user, factor, value, entry, client)
        if (!entry.passwordOk || user == null || blocked || !factorOk) {
            val actor = Actor(user?.id, null, client.ip, client.ingress)
            audit.record(AuditType.SIGN_IN_FAILED, actor, mapOf("step" to factor.wire))
            if (entry.passwordOk && user != null && !blocked) {
                limits.recordFailure(user.id, client, FailureKind.SECOND_FACTOR)
                alerts.raise(
                    "password_wrong_factor", "${user.id}", AlertLevel.CRIT, "Someone has your password",
                    "Someone signed in with your password but got the second step wrong. Change your password.",
                )
            }
            delay(failureTime - started.elapsedNow())
            throw Errors.signInFailed()
        }
        if (factor == Factor.RECOVERY) {
            audit.record(AuditType.RECOVERY_CODE_USED, Actor(user.id, null, client.ip, client.ingress), mapOf("left" to "${recovery.remaining(user.id)}"))
            notifier.send(Notification("Recovery code used", "A recovery code was used to sign in to Athena.", Priority.HIGH, listOf("key")))
        }
        if (lockdown.isOn()) {
            entry.stage = PreAuthStore.Stage.MASTER
            entry.attempts.set(0)
            return Outcome.NeedsMaster
        }
        preAuth.remove(token)
        return Outcome.SignedIn(finish(user, entry, client), user)
    }

    /** Step three while Lockdown is on: the master password lifts it (never the kill switch) and opens the vault. */
    suspend fun master(token: String?, masterPassword: String, client: ClientContext): Outcome.SignedIn {
        val entry = preAuth.get(token, client) ?: throw Errors.signInFailed()
        if (entry.stage != PreAuthStore.Stage.MASTER || !entry.passwordOk) throw Errors.signInFailed()
        if (!preAuth.attempt(token!!, entry)) throw Errors.signInFailed()
        val user = entry.userId?.let { users.byId(it) } ?: throw Errors.signInFailed()
        if (limits.isBlocked(user.id, client.ingress)) throw Errors.signInFailed()
        val key = masterKey.unlock(user.id, masterPassword, user.masterWrap, client.ingress)
        val actor = Actor(user.id, null, client.ip, client.ingress)
        if (key == null) {
            audit.record(AuditType.MASTER_FAILED, actor, mapOf("step" to "sign-in"))
            limits.recordFailure(user.id, client, FailureKind.MASTER)
            throw Errors.signInFailed()
        }
        try {
            vaultKeys.put(user.id, key)
        } finally {
            key.fill(0)
        }
        lockdown.turnOffVerified(actor)
        preAuth.remove(token)
        return Outcome.SignedIn(finish(user, entry, client), user)
    }

    /** The factors [user] can use from [client], after the policy (DESIGN.md §3). */
    suspend fun factorsFor(user: User, client: ClientContext, rpId: String?): List<Factor> {
        val hasPasskey = rpId != null && passkeys?.hasPasskeys(user.id, rpId) == true
        val passkeyOnly = hasPasskey && when (config.mfaPolicy) {
            MfaPolicy.ANY -> false
            MfaPolicy.PASSKEY_OUTSIDE -> client.ingress == Ingress.TUNNEL
            MfaPolicy.PASSKEY -> true
        }
        if (passkeyOnly) return listOf(Factor.PASSKEY)
        return buildList {
            if (hasPasskey) add(Factor.PASSKEY)
            if (user.totpSecretEnc != null) add(Factor.TOTP)
            if (recovery.remaining(user.id) > 0) add(Factor.RECOVERY)
        }
    }

    /**
     * The account whose second factors are shown for [username] when nobody has that name. Any fixed answer would give
     * real names away as soon as the accounts here look different from it. The same name always gets the same account,
     * and without [decoyKey] nobody can tell which one that should be. Null while there are no accounts.
     */
    private suspend fun decoyFor(username: String): User? {
        val ids = users.ids()
        if (ids.isEmpty()) return null
        val pick = Hashes.hmacSha256(decoyKey, username.trim().lowercase().toByteArray(Charsets.UTF_8))
        return users.byId(ids[ByteBuffer.wrap(pick).getLong().mod(ids.size)])
    }

    /** Checks one factor for [user]. Used by sign-in and step-up. TOTP steps are single-use across both. */
    suspend fun checkFactor(user: User, factor: Factor, value: String, entry: PreAuthStore.PreAuth?, client: ClientContext): Boolean =
        when (factor) {
            Factor.TOTP -> {
                val secret = user.totpSecretEnc?.let { runCatching { totp.open(user.id, it) }.getOrNull() }
                val step = secret?.let { totp.matchStep(it, value.take(16)) }
                secret?.fill(0)
                step != null && users.claimTotpStep(user.id, step, totp.currentStep())
            }
            Factor.RECOVERY -> recovery.consume(user.id, value.take(64))
            Factor.PASSKEY -> {
                val challenge = entry?.takePasskey()
                challenge != null && passkeys != null && value.length <= MAX_PASSKEY_JSON &&
                    passkeys.finishLogin(challenge, value) == user.id
            }
            Factor.MASTER -> false
        }

    private suspend fun finish(user: User, entry: PreAuthStore.PreAuth, client: ClientContext): SessionService.Created {
        limits.clearFailures(user.id, client.ingress)
        val unfamiliar = client.place == Place.OUTSIDE && isNewPlace(user.id, client)
        val created = sessions.create(user, client, flagged = unfamiliar)
        val actor = Actor(user.id, created.principal.sessionId, client.ip, client.ingress)
        audit.record(AuditType.SIGN_IN, actor, mapOf("place" to client.place.name, "country" to (client.country ?: "")))
        if (unfamiliar) {
            alerts.raise(
                "unfamiliar_sign_in", created.principal.sessionId, AlertLevel.CRIT, "Sign-in from an unfamiliar place",
                "A sign-in came from a network not seen in the last 90 days. If it wasn't you, sign it out and change your password.",
            )
        } else if (client.place == Place.OUTSIDE) {
            notifier.send(Notification("New sign-in", "Someone signed in to Athena from outside your network.", Priority.DEFAULT, listOf("bust_in_silhouette")))
        }
        entry.pendingHash?.let { pending ->
            // Stronger settings than when the hash was made: swap it in quietly, after the sign-in has answered.
            background.launch {
                runCatching { users.replaceHash(user.id, user.passwordHash, pending.await()) }
                    .onFailure { log.warn("Could not upgrade a password hash: {}", it.javaClass.simpleName) }
            }
        }
        return created
    }

    /** True if [client]'s network (country and /24 or /48) wasn't seen for this user in 90 days. Records it either way. */
    private suspend fun isNewPlace(userId: Long, client: ClientContext): Boolean {
        val key = placeKey(client)
        val now = clock.millis()
        val since = now - 90.days.inWholeMilliseconds
        return db.tx { c ->
            val seen = c.queryOne("SELECT last_seen_at FROM known_places WHERE user_id = ? AND place_key = ?", userId, key) { it.getLong(1) }
            c.update(
                "INSERT INTO known_places(user_id, place_key, last_seen_at) VALUES (?, ?, ?) " +
                    "ON CONFLICT(user_id, place_key) DO UPDATE SET last_seen_at = excluded.last_seen_at",
                userId, key, now,
            )
            seen == null || seen < since
        }
    }

    companion object {
        const val MAX_PASSKEY_JSON = 8 * 1024

        fun placeKey(client: ClientContext): String {
            val b = IpAddresses.parse(client.ip) ?: return "${client.country}:${client.ip}"
            val prefix = if (b.size == 4) b.copyOf(3) + ByteArray(1) else b.copyOf(6) + ByteArray(10)
            return "${client.country ?: "--"}:${IpAddresses.format(prefix)}/${if (b.size == 4) 24 else 48}"
        }
    }
}
