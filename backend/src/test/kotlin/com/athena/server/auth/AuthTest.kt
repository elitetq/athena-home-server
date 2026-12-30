package com.athena.server.auth

import com.athena.server.crypto.Argon2Runner
import com.athena.server.crypto.KeyRing
import com.athena.server.crypto.MasterKey
import com.athena.server.crypto.PasswordHasher
import com.athena.server.crypto.Rand
import com.athena.server.models.ClientContext
import com.athena.server.models.Ingress
import com.athena.server.models.Place
import com.athena.server.plugins.ApiException
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.services.LockdownService
import com.athena.server.services.VaultKeyHolder
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAlerts
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import com.athena.server.testing.TestHosts
import com.athena.server.testing.testConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

class AuthTest {
    private val clock = MutableClock()
    private val config = testConfig()
    private val db = Database.inMemory()
    private val keys = KeyRing(Rand.bytes(32))
    private val runner = Argon2Runner(4, 30.seconds)
    private val hasher = PasswordHasher(runner, config.auth.argon2, keys.pepper)
    private val masterKey = MasterKey(runner, config.auth.vaultArgon2, keys.masterPepper)
    private val audit = RecordingAudit()
    private val alerts = RecordingAlerts()
    private val notifier = RecordingNotifier()
    private val users = UserRepository(db, clock)
    private val totp = TotpService(keys.box, clock)
    private val recovery = RecoveryCodeService(db, keys.codeKey, clock)
    private val sessions = SessionService(db, clock, config.auth, audit, alerts, notifier)
    private val limits = SignInLimits(db, clock, config.auth, audit, alerts)
    private val preAuth = PreAuthStore(clock, config.auth.preAuthLifetime)
    private val settings = SettingsRepository(db, clock)
    private val lockdown = LockdownService(settings, audit, notifier)
    private val vault = VaultKeyHolder()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val login = LoginService(
        db, clock, config.auth, users, hasher, MasterPasswordService(users, masterKey, limits, lockdown, vault, audit, failureTime = Duration.ZERO), totp, recovery, null,
        sessions, limits, preAuth, lockdown, audit, alerts, notifier, scope, failureTime = Duration.ZERO,
    )

    private val tailnet = ClientContext("100.100.1.2", Ingress.PRIVATE, Place.TAILNET, UA, null, TestHosts.TAILNET)
    private val internet = ClientContext("203.0.113.7", Ingress.TUNNEL, Place.OUTSIDE, UA, "CA", TestHosts.PUBLIC)

    @AfterTest
    fun close() {
        runner.close()
        db.close()
    }

    private suspend fun owner(): Pair<User, ByteArray> {
        val secret = totp.newSecret()
        val user = users.create("owner", "Owner", hasher.hash(PASSWORD, null), null) { id ->
            masterKey.create(id, MASTER, null).encoded
        }
        users.setTotp(user.id, totp.seal(user.id, secret))
        return users.byId(user.id)!! to secret
    }

    private fun code(secret: ByteArray) = totp.codeAt(secret, totp.currentStep())

    @Test
    fun `totp matches the RFC 6238 vector`() {
        val secret = "12345678901234567890".toByteArray()
        assertEquals("287082", totp.codeAt(secret, 59L / 30))
        assertEquals("081804", totp.codeAt(secret, 1111111109L / 30))
    }

    @Test
    fun `password hashes verify and reject`(): Unit = runBlocking {
        val hash = hasher.hash(PASSWORD, null)
        assertTrue(hasher.verify(PASSWORD, hash, null).ok)
        assertFalse(hasher.verify("wrong password!", hash, null).ok)
        assertFalse(hasher.verify(PASSWORD, null, null).ok)
        assertFalse(hasher.verify(PASSWORD, "\$argon2id\$v=19\$m=1024,t=1,p=1\$c2FsdHNhbHRzYWx0c2FsdA\$aGFzaGhhc2hoYXNoaGFzaGhhc2g", null).ok)
    }

    @Test
    fun `the master password unwraps the vault key and nothing else does`(): Unit = runBlocking {
        val created = masterKey.create(7, MASTER, null)
        assertTrue(created.vaultKey.contentEquals(masterKey.unlock(7, MASTER, created.encoded, null)!!))
        assertNull(masterKey.unlock(7, "not the master password", created.encoded, null))
        assertNull(masterKey.unlock(8, MASTER, created.encoded, null), "bound to the user")
        assertNull(masterKey.unlock(7, "", created.encoded, null), "empty master password is refused")
        val maxLen = "a".repeat(MasterKey.MAX_LENGTH)
        val createdMax = masterKey.create(7, maxLen, null)
        assertNull(masterKey.unlock(7, maxLen + "x", createdMax.encoded, null), "overlong master password is refused instead of truncated")
    }

    @Test
    fun `blocked master password checks still obey the failure delay floor`(): Unit = runBlocking {
        val (user, _) = owner()
        repeat(config.auth.maxFailures) { limits.recordFailure(user.id, tailnet, FailureKind.MASTER) }
        assertTrue(limits.isBlocked(user.id, Ingress.PRIVATE))
        val timed = MasterPasswordService(users, masterKey, limits, lockdown, vault, audit, failureTime = kotlin.time.Duration.parse("150ms"))
        val actor = com.athena.server.models.Actor(user.id, null, tailnet.ip, tailnet.ingress)
        val startNs = System.nanoTime()
        assertNull(timed.unlock(user, actor, tailnet, MASTER, "test"))
        val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
        assertTrue(elapsedMs >= 130, "expected blocked unlock to delay at least ~150ms, took ${elapsedMs}ms")
    }

    @Test
    fun `recovery codes work once`(): Unit = runBlocking {
        val (user, _) = owner()
        val codes = recovery.regenerate(user.id)
        assertEquals(10, codes.size)
        assertTrue(recovery.consume(user.id, codes[0].lowercase()))
        assertFalse(recovery.consume(user.id, codes[0]))
        assertEquals(9, recovery.remaining(user.id))
    }

    @Test
    fun `a wrong password looks the same as a right one until the second step`(): Unit = runBlocking {
        val (_, secret) = owner()
        lockdown.turnOffVerified(com.athena.server.models.Actor.SYSTEM)
        val right = login.start("owner", PASSWORD, tailnet)
        val wrong = login.start("owner", "wrong password!!", tailnet)
        val nobody = login.start("nobody", PASSWORD, tailnet)
        assertEquals(right.factors, wrong.factors)
        assertEquals(right.factors, nobody.factors)
        val e = assertFailsWith<ApiException> { login.secondFactor(wrong.preAuthToken, Factor.TOTP, code(secret), tailnet) }
        assertEquals("sign_in_failed", e.code)
        assertIs<LoginService.Outcome.SignedIn>(login.secondFactor(right.preAuthToken, Factor.TOTP, code(secret), tailnet))
    }

    @Test
    fun `a sign-in from before a password change doesn't finish after it`(): Unit = runBlocking {
        val (user, secret) = owner()
        val waiting = login.start("owner", PASSWORD, tailnet)
        login.secondFactor(waiting.preAuthToken, Factor.TOTP, code(secret), tailnet)
        lockdown.turnOffVerified(com.athena.server.models.Actor.SYSTEM)
        val started = login.start("owner", PASSWORD, tailnet)
        val new = hasher.hash("a brand new password", null)
        assertEquals(1, users.replaceHash(user.id, users.byId(user.id)!!.passwordHash, new))
        clock.advance(kotlin.time.Duration.parse("30s"))
        assertEquals("sign_in_failed", assertFailsWith<ApiException> { login.secondFactor(started.preAuthToken, Factor.TOTP, code(secret), tailnet) }.code)
        assertEquals("sign_in_failed", assertFailsWith<ApiException> { login.master(waiting.preAuthToken, MASTER, tailnet) }.code)
        assertFalse(vault.isUnlocked(user.id))
        val again = login.start("owner", "a brand new password", tailnet)
        assertIs<LoginService.Outcome.SignedIn>(login.secondFactor(again.preAuthToken, Factor.TOTP, code(secret), tailnet))
        assertEquals(new, users.byId(user.id)!!.passwordHash)
    }

    @Test
    fun `a TOTP code can't be used twice`(): Unit = runBlocking {
        val (_, secret) = owner()
        lockdown.turnOffVerified(com.athena.server.models.Actor.SYSTEM)
        val c = code(secret)
        assertIs<LoginService.Outcome.SignedIn>(login.secondFactor(login.start("owner", PASSWORD, tailnet).preAuthToken, Factor.TOTP, c, tailnet))
        assertFailsWith<ApiException> { login.secondFactor(login.start("owner", PASSWORD, tailnet).preAuthToken, Factor.TOTP, c, tailnet) }
        Unit
    }

    @Test
    fun `a wrong password never uses up a recovery code or a TOTP step`(): Unit = runBlocking {
        val (user, secret) = owner()
        lockdown.turnOffVerified(com.athena.server.models.Actor.SYSTEM)
        val codes = recovery.regenerate(user.id)
        val wrong = login.start("owner", "wrong password!!", tailnet)
        assertFailsWith<ApiException> { login.secondFactor(wrong.preAuthToken, Factor.RECOVERY, codes[0], tailnet) }
        assertFailsWith<ApiException> { login.secondFactor(wrong.preAuthToken, Factor.TOTP, code(secret), tailnet) }
        assertEquals(10, recovery.remaining(user.id))
        val right = login.start("owner", PASSWORD, tailnet)
        assertIs<LoginService.Outcome.SignedIn>(login.secondFactor(right.preAuthToken, Factor.TOTP, code(secret), tailnet))
    }

    @Test
    fun `lockdown needs the master password and opens the vault`(): Unit = runBlocking {
        val (user, secret) = owner()
        assertTrue(lockdown.isOn(), "a fresh install starts locked")
        val started = login.start("owner", PASSWORD, tailnet)
        assertIs<LoginService.Outcome.NeedsMaster>(login.secondFactor(started.preAuthToken, Factor.TOTP, code(secret), tailnet))
        assertFailsWith<ApiException> { login.master(started.preAuthToken, "wrong master password", tailnet) }
        login.master(started.preAuthToken, MASTER, tailnet)
        assertFalse(lockdown.isOn())
        assertTrue(vault.isUnlocked(user.id))
    }

    @Test
    fun `failures from the internet block only the internet`(): Unit = runBlocking {
        val (user, secret) = owner()
        lockdown.turnOffVerified(com.athena.server.models.Actor.SYSTEM)
        repeat(config.auth.maxFailures) {
            val s = login.start("owner", PASSWORD, internet)
            assertFailsWith<ApiException> { login.secondFactor(s.preAuthToken, Factor.TOTP, "000000", internet) }
            clock.advance(1.seconds)
        }
        assertTrue(limits.isBlocked(user.id, Ingress.TUNNEL))
        assertFalse(limits.isBlocked(user.id, Ingress.PRIVATE))
        assertTrue(alerts.raised.any { it.rule == "sign_in_blocked" })
        // The owner still gets in over Tailscale.
        val s = login.start("owner", PASSWORD, tailnet)
        assertIs<LoginService.Outcome.SignedIn>(login.secondFactor(s.preAuthToken, Factor.TOTP, code(secret), tailnet))
    }

    @Test
    fun `sessions are bound to the browser and expire when idle`(): Unit = runBlocking {
        val (user, _) = owner()
        val created = sessions.create(user, tailnet, flagged = false)
        assertNotNull(sessions.authenticate(created.token, tailnet, interactive = true))
        val otherBrowser = tailnet.copy(userAgent = "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/140.0")
        assertNull(sessions.authenticate(created.token, otherBrowser, interactive = false))
        assertNull(sessions.authenticate(created.token, tailnet, interactive = false), "revoked after the mismatch")
        assertTrue(alerts.raised.any { it.rule == "session_replay" })

        val second = sessions.create(user, internet, flagged = false)
        clock.advance(30.minutes)
        assertNotNull(sessions.authenticate(second.token, internet, interactive = false))
        clock.advance(31.minutes)
        assertNull(sessions.authenticate(second.token, internet, interactive = false), "polling doesn't keep it alive")
    }

    @Test
    fun `a session can't be used on the other ingress`(): Unit = runBlocking {
        val (user, _) = owner()
        val created = sessions.create(user, tailnet, flagged = false)
        assertNull(sessions.authenticate(created.token, internet, interactive = false))
    }

    @Test
    fun `pre-auth is bound to the client and runs out`(): Unit = runBlocking {
        owner()
        val s = login.start("owner", PASSWORD, tailnet)
        assertNull(preAuth.get(s.preAuthToken, tailnet.copy(ip = "100.100.9.9")))
        val t = login.start("owner", PASSWORD, tailnet)
        clock.advance(3.minutes)
        assertNull(preAuth.get(t.preAuthToken, tailnet))
        clock.advance(1.hours)
    }

    private companion object {
        const val PASSWORD = "correct horse battery staple"
        const val MASTER = "a much longer master password"
        const val UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"
    }
}
