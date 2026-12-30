package com.athena.server.auth

import com.athena.server.crypto.Argon2Runner
import com.athena.server.crypto.KeyRing
import com.athena.server.crypto.MasterKey
import com.athena.server.crypto.PasswordHasher
import com.athena.server.crypto.Rand
import com.athena.server.models.ClientContext
import com.athena.server.models.Ingress
import com.athena.server.models.Place
import com.athena.server.repository.Database
import com.athena.server.services.AuditType
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAlerts
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import com.athena.server.testing.TestHosts
import com.athena.server.testing.testConfig
import kotlinx.coroutines.runBlocking
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class AccountAdminTest {
    private val clock = MutableClock()
    private val config = testConfig()
    private val db = Database.inMemory()
    private val keys = KeyRing(Rand.bytes(32))
    private val runner = Argon2Runner(4, 30.seconds)
    private val hasher = PasswordHasher(runner, config.auth.argon2, keys.pepper)
    private val masterKey = MasterKey(runner, config.auth.vaultArgon2, keys.masterPepper)
    private val audit = RecordingAudit()
    private val notifier = RecordingNotifier()
    private val users = UserRepository(db, clock)
    private val totp = TotpService(keys.box, clock)
    private val recovery = RecoveryCodeService(db, keys.codeKey, clock)
    private val passkeys = PasskeyService(db, clock, config.auth.webAuthn!!, users)
    private val sessions = SessionService(db, clock, config.auth, audit, RecordingAlerts(), notifier)
    private val limits = SignInLimits(db, clock, config.auth, audit, RecordingAlerts())
    private val admin = AccountAdmin(db, users, hasher, masterKey, totp, recovery, passkeys, sessions, limits, audit, notifier)

    @AfterTest
    fun close() {
        runner.close()
        db.close()
    }

    private fun code(setup: TotpSetup) = totp.codeAt(setup.secret, totp.currentStep())

    private suspend fun owner(): User {
        val account = admin.startCreate("owner", "", PASSWORD, MASTER)
        admin.finishCreate(account, code(account.totp))
        return users.byUsername("owner")!!
    }

    private suspend fun signIn(user: User): SessionService.Created = sessions.create(user, CLIENT, flagged = false)

    @Test
    fun `an account exists only once a code from its authenticator was right`(): Unit = runBlocking {
        val account = admin.startCreate("owner", " The Owner ", PASSWORD, MASTER)
        assertFailsWith<AccountAdminException> { admin.finishCreate(account, "000000") }
        assertEquals(0, users.count())

        val right = code(account.totp)
        val created = admin.finishCreate(account, right)
        val user = users.byUsername("owner")!!
        assertEquals("The Owner", user.displayName)
        assertEquals(10, created.recoveryCodes.toSet().size)
        assertTrue(recovery.consume(user.id, created.recoveryCodes[0]))
        assertTrue(hasher.verify(PASSWORD, user.passwordHash, null).ok)
        assertNotNull(masterKey.unlock(user.id, MASTER, user.masterWrap, null))
        assertNotNull(user.totpSecretEnc)
        assertFalse(users.claimTotpStep(user.id, totp.currentStep(), totp.currentStep()), "the code that confirmed it can't sign anyone in")
        assertEquals(listOf(AuditType.USER_CREATED), audit.types())
        assertFailsWith<AccountAdminException> { admin.finishCreate(account, right) }
    }

    @Test
    fun `names and passwords are checked before anything is stored`(): Unit = runBlocking {
        suspend fun refused(name: String = "owner", display: String = "", password: String = PASSWORD, master: String = MASTER) =
            assertFailsWith<AccountAdminException> { admin.startCreate(name, display, password, master) }.message!!
        for (name in listOf("", "ab", "a".repeat(33), "1owner", "own er", "owner\n", "öwner", "-owner")) assertTrue("letters" in refused(name = name), name)
        refused(display = "x".repeat(65))
        refused(display = "bell\u0007")
        assertTrue("12 to 256" in refused(password = "elevenchars"))
        refused(password = "x".repeat(257))
        assertTrue("14 to 256" in refused(master = "thirteenchars"))
        val same = "the same long password"
        assertTrue("different" in refused(password = same, master = same))
        assertTrue("different" in refused(password = same, master = same.uppercase()))
        assertTrue("different" in refused(password = same, master = "$same!"))
        assertFalse(refused(password = same, master = same).contains(same), "a message never repeats a password")
        assertEquals(0, users.count())

        owner()
        assertTrue("taken" in assertFailsWith<AccountAdminException> { admin.checkUsername("OWNER") }.message!!)
        assertTrue("single-user" in refused(name = "other"))
    }

    @Test
    fun `two overlapping account creations only ever create one owner`(): Unit = runBlocking {
        val first = admin.startCreate("owner", "Owner", PASSWORD, MASTER)
        val second = admin.startCreate("other", "Other", PASSWORD, MASTER)
        admin.finishCreate(first, code(first.totp))
        val err = assertFailsWith<AccountAdminException> { admin.finishCreate(second, code(second.totp)) }
        assertTrue("single-user" in err.message.orEmpty(), err.message)
        assertEquals(1, users.count())
    }

    @Test
    fun `a password reset signs everyone out and can't touch the vault`(): Unit = runBlocking {
        val before = owner()
        val vaultKey = masterKey.unlock(before.id, MASTER, before.masterWrap, null)
        val session = signIn(before)
        admin.resetPassword("Owner", "a brand new password")
        val after = users.byId(before.id)!!
        assertTrue(hasher.verify("a brand new password", after.passwordHash, null).ok)
        assertFalse(hasher.verify(PASSWORD, after.passwordHash, null).ok)
        assertContentEquals(vaultKey, masterKey.unlock(after.id, MASTER, after.masterWrap, null))
        assertNull(masterKey.unlock(after.id, "a brand new password", after.masterWrap, null))
        assertNull(sessions.authenticate(session.token, CLIENT, interactive = true))
        assertTrue(AuditType.PASSWORD_CHANGED in audit.types())
        assertTrue(audit.entries.last { it.type == AuditType.PASSWORD_CHANGED }.detail["via"] == "athena-admin")
        assertTrue(notifier.sent.any { it.title == "Account changed" })
    }

    @Test
    fun `the new password can't be the master password`(): Unit = runBlocking {
        val user = owner()
        assertFailsWith<AccountAdminException> { admin.resetPassword("owner", MASTER) }
        assertFailsWith<AccountAdminException> { admin.resetPassword("owner", "short") }
        assertTrue(hasher.verify(PASSWORD, users.byId(user.id)!!.passwordHash, null).ok)
    }

    @Test
    fun `the old authenticator works until the new one is confirmed`(): Unit = runBlocking {
        val user = owner()
        val session = signIn(user)
        val setup = admin.startTotpReset("owner")
        assertFailsWith<AccountAdminException> { admin.finishTotpReset(setup, "000000") }
        assertContentEquals(user.totpSecretEnc, users.byId(user.id)!!.totpSecretEnc)
        assertNotNull(sessions.authenticate(session.token, CLIENT, interactive = true))

        clock.advance(30.seconds)
        val secret = setup.secret.copyOf()
        admin.finishTotpReset(setup, code(setup))
        assertContentEquals(secret, totp.open(user.id, users.byId(user.id)!!.totpSecretEnc!!))
        assertNull(sessions.authenticate(session.token, CLIENT, interactive = true))
    }

    @Test
    fun `a used setup can't be finished again with a code for an empty secret`(): Unit = runBlocking {
        owner()
        val setup = admin.startTotpReset("owner")
        clock.advance(30.seconds)
        admin.finishTotpReset(setup, code(setup))
        assertTrue(setup.secret.all { it == 0.toByte() })
        clock.advance(30.seconds)
        assertFailsWith<AccountAdminException> { admin.finishTotpReset(setup, code(setup)) }
    }

    @Test
    fun `recovery codes, the last passkey and blocks can be dealt with`(): Unit = runBlocking {
        val user = owner()
        val old = recovery.regenerate(user.id)
        val new = admin.newRecoveryCodes("owner")
        assertFalse(recovery.consume(user.id, old[0]))
        assertTrue(recovery.consume(user.id, new[0]))

        val key = SoftAuthenticator()
        val id = passkeys.finishRegistration("s", user.id, key.register(passkeys.startRegistration("s", user, TestHosts.PUBLIC)), "Laptop")!!
        assertEquals(listOf(id), admin.listPasskeys("owner").map { it.id })
        assertFailsWith<AccountAdminException> { admin.removePasskey("owner", id + 1) }
        admin.removePasskey("owner", id)
        assertEquals(emptyList(), admin.listPasskeys("owner"))

        repeat(config.auth.maxFailures) { limits.recordFailure(user.id, CLIENT, FailureKind.SECOND_FACTOR) }
        signIn(user)
        val shown = admin.list().single()
        assertEquals(listOf(Ingress.PRIVATE), shown.blockedOn)
        assertEquals(1, shown.sessions)
        assertEquals(9, shown.recoveryCodesLeft)
        assertEquals(1, admin.unblock("owner"))
        assertFalse(limits.isBlocked(user.id, Ingress.PRIVATE))
        assertEquals(1, admin.signOutEverywhere("owner"))
        assertEquals(0, admin.list().single().sessions)
        assertTrue(audit.types().containsAll(listOf(AuditType.RECOVERY_CODES_RESET, AuditType.PASSKEY_REMOVED, AuditType.ACCOUNT_UNBLOCKED, AuditType.SESSION_REVOKED)))
    }

    @Test
    fun `an unknown name changes nothing`(): Unit = runBlocking {
        owner()
        val before = audit.entries.size
        assertFailsWith<AccountAdminException> { admin.resetPassword("nobody", "a brand new password") }
        assertFailsWith<AccountAdminException> { admin.startTotpReset("nobody") }
        assertFailsWith<AccountAdminException> { admin.newRecoveryCodes("nobody") }
        assertFailsWith<AccountAdminException> { admin.unblock("nobody") }
        assertFailsWith<AccountAdminException> { admin.signOutEverywhere("nobody") }
        assertEquals(before, audit.entries.size)
    }

    private companion object {
        const val PASSWORD = "correct horse battery staple"
        const val MASTER = "a much longer master password"
        val CLIENT = ClientContext("100.100.1.2", Ingress.PRIVATE, Place.TAILNET, "test")
    }
}
