package com.athena.server.routes

import com.athena.server.auth.FailureKind
import com.athena.server.auth.MasterPasswordService
import com.athena.server.auth.PasskeyInfo
import com.athena.server.auth.PasskeyService
import com.athena.server.auth.RecoveryCodeService
import com.athena.server.auth.SessionService
import com.athena.server.auth.SignInLimits
import com.athena.server.auth.TotpService
import com.athena.server.auth.UserRepository
import com.athena.server.config.MfaPolicy
import com.athena.server.crypto.MasterKey
import com.athena.server.crypto.PasswordHasher
import com.athena.server.models.OkResponse
import com.athena.server.plugins.ApiJson
import com.athena.server.plugins.Errors
import com.athena.server.plugins.RateLimits
import com.athena.server.plugins.actor
import com.athena.server.plugins.client
import com.athena.server.plugins.lockdownGuarded
import com.athena.server.plugins.requireElevated
import com.athena.server.plugins.user
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.LockdownService
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import com.athena.server.services.Priority
import io.ktor.server.application.ApplicationCall
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.delete
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import java.time.Clock
import java.util.concurrent.ConcurrentHashMap

@Serializable
data class PasskeyItem(val id: Long, val host: String, val label: String, val createdAt: Long, val lastUsedAt: Long?)

@Serializable
data class AccountResponse(val totp: Boolean, val recoveryCodesLeft: Int, val passkeys: List<PasskeyItem>, val mfaPolicy: String)

@Serializable
data class PasskeyRegistration(val credential: JsonObject, val label: String)

@Serializable
data class PasswordChange(val currentPassword: String, val newPassword: String)

@Serializable
data class MasterChange(val currentMasterPassword: String, val newMasterPassword: String)

@Serializable
data class RecoveryCodesResponse(val codes: List<String>)

@Serializable
data class TotpEnrolment(val otpauthUri: String, val secret: String)

@Serializable
data class IdResponse(val id: Long)

class AccountRouteDeps(
    val clock: Clock,
    val users: UserRepository,
    val sessions: SessionService,
    val hasher: PasswordHasher,
    val masterKey: MasterKey,
    val totp: TotpService,
    val recovery: RecoveryCodeService,
    val passkeys: PasskeyService?,
    val master: MasterPasswordService,
    val lockdown: LockdownService,
    val audit: AuditLog,
    val notifier: Notifier,
    val mfaPolicy: MfaPolicy,
    val limits: SignInLimits,
)

private const val TOTP_SETUP_MS = 10 * 60_000L

/**
 * Account security. Every change needs a fresh step-up, is refused in Lockdown, is audited, tells the phone, and
 * signs out the other devices (except adding a passkey, which only adds a way in).
 */
fun Route.accountRoutes(d: AccountRouteDeps) {
    val pendingTotp = ConcurrentHashMap<String, Pair<ByteArray, Long>>()

    rateLimit(RateLimits.READ) {
        get("/account") {
            // It tells which ways in there are, so it needs the same as changing them.
            call.requireElevated(d.clock)
            if (d.lockdown.isOn()) throw Errors.lockdown()
            val me = call.user
            val user = d.users.byId(me.userId) ?: throw Errors.unauthorized()
            call.respond(
                AccountResponse(
                    totp = user.totpSecretEnc != null,
                    recoveryCodesLeft = d.recovery.remaining(me.userId),
                    passkeys = d.passkeys?.list(me.userId).orEmpty().map(PasskeyInfo::item),
                    mfaPolicy = d.mfaPolicy.name.lowercase().replace('_', '-'),
                ),
            )
        }
    }

    lockdownGuarded(d.lockdown) {
        route("/account") {
            rateLimit(RateLimits.ACTION) {
                post("/passkeys/options") {
                    call.requireElevated(d.clock)
                    val passkeys = d.passkeys ?: throw Errors.notConfigured("Passkeys")
                    val rpId = passkeys.rpIdFor(call.client.host) ?: throw Errors.badRequest("Passkeys aren't set up for this address.")
                    val user = d.users.byId(call.user.userId) ?: throw Errors.unauthorized()
                    val options = passkeys.startRegistration(call.user.sessionId, user, rpId)
                    call.respond(PasskeyOptions(ApiJson.parseToJsonElement(options) as JsonObject))
                }
                post("/passkeys") {
                    call.requireElevated(d.clock)
                    val passkeys = d.passkeys ?: throw Errors.notConfigured("Passkeys")
                    val body = call.receive<PasskeyRegistration>()
                    val label = cleanLabel(body.label)
                    val id = passkeys.finishRegistration(call.user.sessionId, call.user.userId, body.credential.toString(), label)
                        ?: throw Errors.badRequest("That passkey couldn't be checked. Try again.")
                    d.audit.record(AuditType.PASSKEY_ADDED, call.actor(), mapOf("label" to label, "host" to call.client.host))
                    d.notifier.send(Notification("Passkey added", "A new passkey was added to your Athena account.", Priority.HIGH, listOf("key")))
                    call.respond(IdResponse(id))
                }
                delete("/passkeys/{id}") {
                    call.requireElevated(d.clock)
                    val passkeys = d.passkeys ?: throw Errors.notFound()
                    val me = call.user
                    val id = call.parameters["id"]?.toLongOrNull() ?: throw Errors.notFound()
                    val rpId = passkeys.rpIdOf(me.userId, id) ?: throw Errors.notFound()
                    if (d.mfaPolicy == MfaPolicy.ANY) {
                        if (!passkeys.delete(me.userId, id)) throw Errors.notFound()
                    } else if (!passkeys.deleteUnlessLast(me.userId, rpId, id)) {
                        throw Errors.conflict("That is your last passkey for this address. Add another one first.", "last_passkey")
                    }
                    d.audit.record(AuditType.PASSKEY_REMOVED, call.actor(), mapOf("id" to "$id"))
                    call.changed(d, "A passkey was removed from your Athena account.")
                    call.respond(OkResponse())
                }
                post("/recovery-codes") {
                    call.requireElevated(d.clock)
                    val codes = d.recovery.regenerate(call.user.userId)
                    d.audit.record(AuditType.RECOVERY_CODES_RESET, call.actor())
                    call.changed(d, "New recovery codes were made. The old ones no longer work.")
                    call.respond(RecoveryCodesResponse(codes))
                }
                post("/totp/start") {
                    call.requireElevated(d.clock)
                    val me = call.user
                    val secret = d.totp.newSecret()
                    // Setups that were never finished must not stay in memory; wipe them before dropping.
                    val it = pendingTotp.entries.iterator()
                    while (it.hasNext()) {
                        val (oldSecret, at) = it.next().value
                        if (d.clock.millis() - at !in 0..TOTP_SETUP_MS) {
                            oldSecret.fill(0)
                            it.remove()
                        }
                    }
                    pendingTotp.put(me.sessionId, secret to d.clock.millis())?.first?.fill(0)
                    call.respond(TotpEnrolment(d.totp.otpauthUri(secret, me.username), TotpService.base32(secret)))
                }
                post("/totp/confirm") {
                    call.requireElevated(d.clock)
                    val me = call.user
                    val code = call.receive<CodeRequest>().code
                    val (secret, at) = pendingTotp.remove(me.sessionId) ?: throw Errors.badRequest("Start again.")
                    try {
                        val step = d.totp.matchStep(secret, code)
                        if (d.clock.millis() - at !in 0..TOTP_SETUP_MS || step == null) {
                            throw Errors.badRequest("That code didn't match. Start again.")
                        }
                        d.users.setTotp(me.userId, d.totp.seal(me.userId, secret))
                        d.users.claimTotpStep(me.userId, step, d.totp.currentStep()) // The code is used up now.
                    } finally {
                        secret.fill(0)
                    }
                    d.audit.record(AuditType.TOTP_ENROLLED, call.actor())
                    call.changed(d, "The authenticator app for your Athena account was changed.")
                    call.respond(OkResponse())
                }
            }
            rateLimit(RateLimits.SECOND_FACTOR) {
                post("/password") {
                    call.requireElevated(d.clock)
                    val body = call.receive<PasswordChange>()
                    val me = call.user
                    val user = d.users.byId(me.userId) ?: throw Errors.unauthorized()
                    if (body.newPassword.length !in 12..PasswordHasher.MAX_LENGTH) throw Errors.badRequest("Use 12 to 256 characters.")
                    d.limits.attempt(me.userId, call.client, FailureKind.PASSWORD) {
                        Unit.takeIf { d.hasher.verify(body.currentPassword, user.passwordHash, call.client.ingress).ok }
                    }.value ?: throw Errors.signInFailed()
                    if (!d.limits.takeSecretChange(me.userId)) throw Errors.tooManyRequests()
                    // The only way to compare with the master password is to try it as one.
                    d.masterKey.unlock(me.userId, body.newPassword, user.masterWrap, call.client.ingress)?.let { key ->
                        key.fill(0)
                        d.audit.record(AuditType.MASTER_FAILED, call.actor(), mapOf("step" to "password_change_match"))
                        throw Errors.badRequest("The password must be different from the master password.")
                    }
                    d.users.setPassword(me.userId, d.hasher.hash(body.newPassword, call.client.ingress))
                    d.audit.record(AuditType.PASSWORD_CHANGED, call.actor())
                    call.changed(d, "Your Athena password was changed.")
                    call.respond(OkResponse())
                }
                post("/master-password") {
                    call.requireElevated(d.clock)
                    val body = call.receive<MasterChange>()
                    val me = call.user
                    val user = d.users.byId(me.userId) ?: throw Errors.unauthorized()
                    if (body.newMasterPassword.length !in MasterKey.MIN_LENGTH..MasterKey.MAX_LENGTH) {
                        throw Errors.badRequest("Use ${MasterKey.MIN_LENGTH} to ${MasterKey.MAX_LENGTH} characters.")
                    }
                    if (body.newMasterPassword == body.currentMasterPassword) throw Errors.badRequest("Choose a different master password.")
                    val key = d.master.unlock(user, call.actor(), call.client, body.currentMasterPassword, "change") ?: throw Errors.signInFailed()
                    try {
                        if (!d.limits.takeSecretChange(me.userId)) throw Errors.tooManyRequests()
                        if (d.hasher.verify(body.newMasterPassword, user.passwordHash, call.client.ingress).ok) {
                            throw Errors.badRequest("The master password must be different from the password.")
                        }
                        d.users.setMasterWrap(me.userId, d.masterKey.rewrap(me.userId, key, body.newMasterPassword, call.client.ingress))
                    } finally {
                        key.fill(0)
                    }
                    d.audit.record(AuditType.MASTER_PASSWORD_CHANGED, call.actor())
                    call.changed(d, "Your Athena master password was changed.")
                    call.respond(OkResponse())
                }
            }
        }
    }
}

private fun PasskeyInfo.item() = PasskeyItem(id, rpId, label, createdAt, lastUsedAt)

private fun cleanLabel(raw: String): String {
    val s = raw.filter { it >= ' ' && it != '\u007f' }.trim().take(64)
    return s.ifEmpty { "Passkey" }
}

/** After a change to how this account signs in: rotate this session's token, sign out the other devices and tell the phone. */
private suspend fun ApplicationCall.changed(d: AccountRouteDeps, message: String) {
    d.sessions.rotateToken(user.sessionId)?.let(::setSessionCookie)
    d.sessions.revokeAllForUser(user.userId, user.sessionId, "account security changed")
    d.notifier.send(Notification("Account changed", message, Priority.HIGH, listOf("lock")))
}
