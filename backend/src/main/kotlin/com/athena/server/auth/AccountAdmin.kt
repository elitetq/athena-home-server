package com.athena.server.auth

import com.athena.server.crypto.MasterKey
import com.athena.server.crypto.PasswordHasher
import com.athena.server.models.Actor
import com.athena.server.models.Ingress
import com.athena.server.repository.Database
import com.athena.server.repository.query
import com.athena.server.repository.queryOne
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import com.athena.server.services.Priority

/** Something the person at the terminal did wrong. The message is for them and holds no secrets. */
class AccountAdminException(message: String) : RuntimeException(message)

/** An authenticator app being set up. Nothing is stored until a code from it was right. */
class TotpSetup internal constructor(internal val username: String, internal val secret: ByteArray, val otpauthUri: String) {
    /** For typing in by hand when the QR code can't be scanned. */
    val secretText: String get() = TotpService.base32(secret)
}

/** A checked account that doesn't exist yet. Ask for a code from [totp], then call [AccountAdmin.finishCreate]. */
class NewAccount internal constructor(
    internal val username: String,
    internal val displayName: String,
    internal val password: String,
    internal val masterPassword: String,
    val totp: TotpSetup,
)

/** [recoveryCodes] exist in clear only here. Print them once. */
class CreatedAccount(val id: Long, val username: String, val recoveryCodes: List<String>)

data class AccountSummary(
    val id: Long,
    val username: String,
    val displayName: String,
    val totp: Boolean,
    val passkeys: Int,
    val recoveryCodesLeft: Int,
    val sessions: Int,
    /** Where sign-in is blocked right now. */
    val blockedOn: List<Ingress>,
    val createdAt: Long,
)

/**
 * Account work for `athena-admin` on the Pi. A shell there is the security boundary, so nothing here asks for the
 * old password. Everything is audited. A new account tells the phone, and so does every change to how an account signs
 * in, which also signs it out everywhere.
 *
 * No method here can open the vault or replace a forgotten master password: see [VAULT_NOTE].
 */
class AccountAdmin(
    private val db: Database,
    private val users: UserRepository,
    private val hasher: PasswordHasher,
    private val masterKey: MasterKey,
    private val totp: TotpService,
    private val recovery: RecoveryCodeService,
    private val passkeys: PasskeyService?,
    private val sessions: SessionService,
    private val limits: SignInLimits,
    private val audit: AuditLog,
    private val notifier: Notifier,
) {
    // ---- creating an account

    /** Single-owner enforcement: Athena allows only [MAX_USERS] account (which can still sign in on multiple devices). */
    suspend fun checkCanCreate() {
        if (users.count() >= MAX_USERS) throw AccountAdminException(SINGLE_USER_MESSAGE)
    }

    /** For the CLI to complain right after the user name was typed, before it asks for passwords. */
    suspend fun checkUsername(username: String) {
        if (!USERNAME.matches(username)) {
            throw AccountAdminException("Use 3 to 32 letters, digits, dots, dashes or underscores, starting with a letter.")
        }
        if (users.byUsername(username) != null) throw AccountAdminException("That user name is taken.")
    }

    fun checkPassword(password: String) {
        if (password.length !in MIN_PASSWORD..PasswordHasher.MAX_LENGTH) {
            throw AccountAdminException("The password must be $MIN_PASSWORD to ${PasswordHasher.MAX_LENGTH} characters.")
        }
    }

    /** The master password must stay secret from someone who has the password, so near copies are refused too. */
    fun checkMasterPassword(password: String, master: String) {
        if (master.length !in MasterKey.MIN_LENGTH..MasterKey.MAX_LENGTH) {
            throw AccountAdminException("The master password must be ${MasterKey.MIN_LENGTH} to ${MasterKey.MAX_LENGTH} characters.")
        }
        if (master.contains(password.trim(), ignoreCase = true) || password.contains(master.trim(), ignoreCase = true)) {
            throw AccountAdminException("The master password must be different from the password.")
        }
    }

    /** Checks everything and starts the authenticator setup. Nothing is stored yet. */
    suspend fun startCreate(username: String, displayName: String, password: String, masterPassword: String): NewAccount {
        checkCanCreate()
        checkUsername(username)
        val name = displayName.trim().ifEmpty { username }
        if (name.length > 64 || name.any { it < ' ' || it == '\u007f' }) throw AccountAdminException("The display name must be 1 to 64 plain characters.")
        checkPassword(password)
        checkMasterPassword(password, masterPassword)
        return NewAccount(username, name, password, masterPassword, newTotp(username))
    }

    /** Creates the account if [code] is right. A wrong code creates nothing, and the CLI can simply ask again. */
    suspend fun finishCreate(account: NewAccount, code: String): CreatedAccount {
        val step = matchStep(account.totp, code)
        checkCanCreate()
        checkUsername(account.username)
        val hash = hasher.hash(account.password, null)
        var codes = emptyList<String>()
        // If anything in here fails, the repository deletes the new row again, and what hangs off it goes with it.
        val user = try {
            users.create(account.username, account.displayName, hash, null, maxUsers = MAX_USERS) { id ->
                val created = masterKey.create(id, account.masterPassword, null)
                created.vaultKey.fill(0)
                codes = recovery.regenerate(id)
                // The second factor comes last: without one nobody can sign in, so a half-made account is no use to anyone.
                storeTotp(id, account.totp, step)
                created.encoded
            }
        } catch (_: UserLimitReachedException) {
            throw AccountAdminException(SINGLE_USER_MESSAGE)
        }
        account.totp.secret.fill(0)
        record(AuditType.USER_CREATED, user.id)
        notifier.sendAndConfirm(Notification("Account created", "A new Athena account was created on the Pi.", Priority.HIGH, listOf("bust_in_silhouette")))
        return CreatedAccount(user.id, user.username, codes)
    }

    // ---- looking

    suspend fun list(): List<AccountSummary> {
        val ids = db.read { c -> c.query("SELECT id FROM users ORDER BY username LIMIT $MAX_LISTED") { it.getLong(1) } }
        return ids.mapNotNull { users.byId(it) }.map { u ->
            AccountSummary(
                id = u.id,
                username = u.username,
                displayName = u.displayName,
                totp = u.totpSecretEnc != null,
                passkeys = db.read { c -> c.queryOne("SELECT count(*) FROM passkeys WHERE user_id = ?", u.id) { it.getInt(1) } } ?: 0,
                recoveryCodesLeft = recovery.remaining(u.id),
                sessions = sessions.count(u.id),
                blockedOn = Ingress.entries.filter { limits.isBlocked(u.id, it) },
                createdAt = u.createdAt,
            )
        }
    }

    suspend fun listPasskeys(username: String): List<PasskeyInfo> {
        val user = find(username)
        return passkeyService().list(user.id)
    }

    // ---- changing how an account signs in

    /** Sets a new password. The master password and the vault are untouched. */
    suspend fun resetPassword(username: String, newPassword: String) {
        val user = find(username)
        checkPassword(newPassword)
        // The only way to compare with the master password is to try it as one.
        masterKey.unlock(user.id, newPassword, user.masterWrap, null)?.let { key ->
            key.fill(0)
            throw AccountAdminException("The password must be different from the master password.")
        }
        users.setPassword(user.id, hasher.hash(newPassword, null))
        changed(user, AuditType.PASSWORD_CHANGED, "The password was reset on the Pi.")
    }

    suspend fun startTotpReset(username: String): TotpSetup = newTotp(find(username).username)

    /** Swaps the authenticator if [code] is right. Until then the old one keeps working. */
    suspend fun finishTotpReset(setup: TotpSetup, code: String) {
        val user = find(setup.username)
        storeTotp(user.id, setup, matchStep(setup, code))
        setup.secret.fill(0)
        changed(user, AuditType.TOTP_ENROLLED, "The authenticator app was replaced on the Pi.")
    }

    /** Ten new recovery codes. The old ones stop working. Print them once. */
    suspend fun newRecoveryCodes(username: String): List<String> {
        val user = find(username)
        val codes = recovery.regenerate(user.id)
        changed(user, AuditType.RECOVERY_CODES_RESET, "New recovery codes were made on the Pi. The old ones no longer work.")
        return codes
    }

    /** Removes a passkey, even the last one: this is the way back in when the policy wants a passkey that is lost. */
    suspend fun removePasskey(username: String, passkeyId: Long) {
        val user = find(username)
        if (!passkeyService().delete(user.id, passkeyId)) throw AccountAdminException("${user.username} has no passkey $passkeyId.")
        changed(user, AuditType.PASSKEY_REMOVED, "A passkey was removed on the Pi.", mapOf("id" to "$passkeyId"))
    }

    // ---- blocks and sessions

    /** Lifts every sign-in block and forgets the failures behind it. Returns how many blocks there were. */
    suspend fun unblock(username: String): Int {
        val user = find(username)
        val lifted = limits.unblock(user.id)
        record(AuditType.ACCOUNT_UNBLOCKED, user.id, mapOf("blocks" to "$lifted"))
        return lifted
    }

    /** Ends every session of the account. A running server notices on the next request of each. */
    suspend fun signOutEverywhere(username: String): Int = sessions.revokeAllForUser(find(username).id, null, VIA)

    private suspend fun find(username: String): User =
        users.byUsername(username) ?: throw AccountAdminException("There is no user with that name.")

    private fun passkeyService(): PasskeyService =
        passkeys ?: throw AccountAdminException("Passkeys aren't set up (ATHENA_WEBAUTHN_RP_IDS).")

    private fun newTotp(username: String): TotpSetup {
        val secret = totp.newSecret()
        return TotpSetup(username, secret, totp.otpauthUri(secret, username))
    }

    private fun matchStep(setup: TotpSetup, code: String): Long {
        // A finished setup is wiped. Matching against zeros would accept a code anyone can compute.
        if (setup.secret.all { it == 0.toByte() }) throw AccountAdminException("This setup was already used. Start again.")
        return totp.matchStep(setup.secret, code)
            ?: throw AccountAdminException("That code doesn't match. Check the clocks of the Pi and the phone, and use the newest code.")
    }

    /** Also uses up the code that confirmed the setup, so it can't sign anyone in. */
    private suspend fun storeTotp(userId: Long, setup: TotpSetup, step: Long) {
        users.setTotp(userId, totp.seal(userId, setup.secret))
        users.claimTotpStep(userId, step, totp.currentStep())
    }

    private suspend fun record(type: AuditType, userId: Long, detail: Map<String, String> = emptyMap()) =
        audit.record(type, Actor(userId, null, null, null), mapOf("via" to VIA) + detail)

    /**
     * Whoever was signed in may be the reason for the change, so sessions end first, whatever fails after that. The
     * phone hears about it, in case it wasn't the owner.
     */
    private suspend fun changed(user: User, type: AuditType, message: String, detail: Map<String, String> = emptyMap()) {
        sessions.revokeAllForUser(user.id, null, VIA)
        record(type, user.id, detail)
        // Waits, because the CLI exits right after. A dead notifier doesn't undo the change.
        notifier.sendAndConfirm(Notification("Account changed", message, Priority.HIGH, listOf("lock")))
    }

    companion object {
        const val MAX_USERS = 1
        const val MIN_PASSWORD = 12
        private const val MAX_LISTED = 100
        private const val VIA = "athena-admin"
        private const val SINGLE_USER_MESSAGE =
            "Athena already has an owner account (single-user mode). " +
                "One account can sign in from multiple devices; reset the existing account instead of adding another."
        private val USERNAME = Regex("^[A-Za-z][A-Za-z0-9._-]{2,31}$")

        /** For the CLI to print after a password reset, and when someone asks for a master password reset. */
        const val VAULT_NOTE =
            "This doesn't change the master password. Turning Lockdown off and opening the vault still need it. " +
                "If it is lost, nothing on the Pi can recover it, and what is in the vault is gone."
    }
}
