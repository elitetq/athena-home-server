package com.athena.server.routes

import com.athena.server.auth.SoftAuthenticator
import com.athena.server.auth.TotpService
import com.athena.server.models.Ingress
import com.athena.server.services.AuditType
import com.athena.server.testing.TestHosts
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

class AccountRoutesTest {
    private val stack = AuthStack()

    @AfterTest
    fun close() = stack.close()

    private val changes = listOf(
        Triple("POST", "/account/passkeys/options", null),
        Triple("POST", "/account/passkeys", """{"credential":{},"label":"x"}"""),
        Triple("DELETE", "/account/passkeys/1", null),
        Triple("POST", "/account/password", """{"currentPassword":"a","newPassword":"b"}"""),
        Triple("POST", "/account/master-password", """{"currentMasterPassword":"a","newMasterPassword":"b"}"""),
        Triple("POST", "/account/recovery-codes", null),
        Triple("POST", "/account/totp/start", null),
        Triple("POST", "/account/totp/confirm", """{"code":"123456"}"""),
    )

    /** The owner signed in and stepped up, and a second device of theirs. */
    private suspend fun Browser.ready(): Pair<AuthStack.Owner, Browser> {
        val owner = stack.createUser()
        stack.unlock()
        val other = another().signIn(owner)
        signIn(owner)
        assertEquals(200, stepUp(owner).status)
        return owner to other
    }

    private suspend fun passkeyId(userId: Long, key: SoftAuthenticator): Long {
        val service = stack.passkeys!!
        val options = service.startRegistration("setup", stack.users.byId(userId)!!, TestHosts.TAILNET)
        return assertNotNull(service.finishRegistration("setup", userId, key.register(options), "key"))
    }

    @Test
    fun `every change needs a fresh second factor, and Lockdown stops them all`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        signIn(owner)
        changes.forEach { (method, path, body) -> assertEquals("step_up_required", send(method, path, body).error, path) }
        stepUp(owner)
        post("/lockdown")
        changes.forEach { (method, path, body) -> assertEquals("lockdown", send(method, path, body).error, path) }
    }

    @Test
    fun `the ways to sign in are shown only after a fresh second factor and never in Lockdown`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        signIn(owner)
        assertEquals("step_up_required", get("/account").error)
        stepUp(owner)
        assertEquals(200, get("/account").status)
        post("/lockdown")
        assertEquals("lockdown", get("/account").error)
    }

    @Test
    fun `password changes can't be used to guess the master password`() = stack.run {
        ready()
        suspend fun change(to: String) = post("/account/password", """{"currentPassword":"${AuthStack.PASSWORD}","newPassword":"$to"}""")
        repeat(stack.config.auth.maxFailures) { assertEquals(400, change(AuthStack.MASTER).status) }
        assertTrue(stack.audit.entries.any { it.type == AuditType.MASTER_FAILED && it.detail["step"] == "password_change_match" })
        assertEquals(429, change(AuthStack.MASTER).status)
        assertEquals(429, change("a brand new password").status, "a wrong guess gets the same answer")
    }

    @Test
    fun `a new password needs the old one and signs the other devices out`() = stack.run {
        val (owner, other) = ready()
        val beforeToken = session!!
        assertEquals("sign_in_failed", post("/account/password", """{"currentPassword":"not the password","newPassword":"a brand new password"}""").error)
        assertEquals(400, post("/account/password", """{"currentPassword":"${AuthStack.PASSWORD}","newPassword":"short"}""").status)
        assertEquals(200, other.get("/session").status)

        assertEquals(200, post("/account/password", """{"currentPassword":"${AuthStack.PASSWORD}","newPassword":"a brand new password"}""").status)
        assertEquals(401, other.get("/session").status)
        assertTrue(session != beforeToken, "the current session cookie must rotate on credential change")
        val stale = another()
        stale.session = beforeToken
        assertEquals(401, stale.get("/session").status, "the pre-rotation session cookie must no longer work")
        assertEquals(200, get("/session").status)
        assertTrue(stack.hasher.verify("a brand new password", stack.users.byId(owner.user.id)!!.passwordHash, null).ok)
        assertTrue(AuditType.PASSWORD_CHANGED in stack.audit.types())
        assertTrue(stack.notifier.sent.any { it.title == "Account changed" })
    }

    @Test
    fun `guessing the current password from a stolen session ends in a block`() = stack.run {
        val (owner, _) = ready()
        repeat(5) { post("/account/password", """{"currentPassword":"guess number $it","newPassword":"a brand new password"}""") }
        assertTrue(stack.limits.isBlocked(owner.user.id, Ingress.PRIVATE))
        assertEquals("sign_in_failed", post("/account/password", """{"currentPassword":"${AuthStack.PASSWORD}","newPassword":"a brand new password"}""").error)
        assertTrue(stack.hasher.verify(AuthStack.PASSWORD, stack.users.byId(owner.user.id)!!.passwordHash, null).ok)
    }

    @Test
    fun `a new master password opens the same vault`() = stack.run {
        val (owner, other) = ready()
        val before = stack.masterKey.unlock(owner.user.id, AuthStack.MASTER, owner.user.masterWrap, null)!!
        assertEquals("sign_in_failed", post("/account/master-password", """{"currentMasterPassword":"${AuthStack.PASSWORD}","newMasterPassword":"another long master password"}""").error)
        assertEquals(400, post("/account/master-password", """{"currentMasterPassword":"${AuthStack.MASTER}","newMasterPassword":"too short"}""").status)
        assertEquals(400, post("/account/master-password", """{"currentMasterPassword":"${AuthStack.MASTER}","newMasterPassword":"${AuthStack.MASTER}"}""").status)
        assertEquals(200, post("/account/master-password", """{"currentMasterPassword":"${AuthStack.MASTER}","newMasterPassword":"another long master password"}""").status)

        val wrap = stack.users.byId(owner.user.id)!!.masterWrap
        assertNull(stack.masterKey.unlock(owner.user.id, AuthStack.MASTER, wrap, null))
        assertContentEquals(before, stack.masterKey.unlock(owner.user.id, "another long master password", wrap, null))
        assertEquals(401, other.get("/session").status)
    }

    @Test
    fun `new recovery codes replace the old ones`() = stack.run {
        val (owner, other) = ready()
        val old = stack.recovery.regenerate(owner.user.id)
        val codes = post("/account/recovery-codes").json.getValue("codes").jsonArray.map { it.jsonPrimitive.content }
        assertEquals(10, codes.toSet().size)
        assertFalse(stack.recovery.consume(owner.user.id, old[0]))
        assertTrue(stack.recovery.consume(owner.user.id, codes[0]))
        assertEquals("9", get("/account").json.getValue("recoveryCodesLeft").jsonPrimitive.content)
        assertEquals(401, other.get("/session").status)
        assertFalse(stack.audit.entries.any { e -> codes.any { it in e.detail.toString() } })
    }

    @Test
    fun `a new authenticator needs a right code from it`() = stack.run {
        val (owner, other) = ready()
        val old = stack.users.byId(owner.user.id)!!.totpSecretEnc
        post("/account/totp/start")
        assertEquals(400, post("/account/totp/confirm", """{"code":"000000"}""").status)
        assertEquals(400, post("/account/totp/confirm", """{"code":"000000"}""").status, "a wrong code ends the setup")
        assertContentEquals(old, stack.users.byId(owner.user.id)!!.totpSecretEnc)

        val secret = base32(post("/account/totp/start").json.getValue("secret").jsonPrimitive.content)
        stack.clock.advance(30.seconds)
        val code = stack.totp.codeAt(secret, stack.totp.currentStep())
        assertEquals(200, post("/account/totp/confirm", """{"code":"$code"}""").status)
        assertEquals(401, post("/auth/step-up", """{"factor":"totp","code":"$code"}""").status, "the code that confirmed it is used up")
        assertEquals(401, stepUp(owner).status, "the old app no longer works")
        assertEquals(200, stepUp(AuthStack.Owner(owner.user, secret)).status)
        assertEquals(401, other.get("/session").status)
    }

    @Test
    fun `an authenticator setup runs out`() = stack.run {
        val (owner, _) = ready()
        val secret = base32(post("/account/totp/start").json.getValue("secret").jsonPrimitive.content)
        stack.clock.advance(11.minutes)
        stepUp(owner)
        assertEquals(400, post("/account/totp/confirm", """{"code":"${stack.totp.codeAt(secret, stack.totp.currentStep())}"}""").status)
    }

    @Test
    fun `a passkey can be added from the page`() = stack.run {
        val (_, other) = ready()
        val key = SoftAuthenticator(TestHosts.TAILNET)
        val options = post("/account/passkeys/options").json.getValue("passkey").toString()
        assertEquals(200, post("/account/passkeys", """{"credential":${key.register(options)},"label":" Phone\u0007 "}""").status)
        val stored = get("/account").json.getValue("passkeys").jsonArray.single().toString()
        assertTrue("\"label\":\"Phone\"" in stored && TestHosts.TAILNET in stored)
        assertEquals(200, other.get("/session").status, "a new way in doesn't end other sessions")
        assertTrue(stack.notifier.sent.any { it.title == "Passkey added" })
        assertEquals(400, post("/account/passkeys", """{"credential":${key.register(options)},"label":"again"}""").status)
    }

    @Test
    fun `the last passkey and other people's passkeys can't be removed`() = stack.run {
        val (owner, _) = ready()
        val stranger = stack.createUser("stranger")
        val theirs = passkeyId(stranger.user.id, SoftAuthenticator(TestHosts.TAILNET))
        val first = passkeyId(owner.user.id, SoftAuthenticator(TestHosts.TAILNET))
        assertEquals("last_passkey", send("DELETE", "/account/passkeys/$first").error)
        assertEquals(404, send("DELETE", "/account/passkeys/$theirs").status)
        val second = passkeyId(owner.user.id, SoftAuthenticator(TestHosts.TAILNET))
        assertEquals(200, send("DELETE", "/account/passkeys/$first").status)
        assertEquals(listOf(second), stack.passkeys!!.list(owner.user.id).map { it.id })
        assertEquals(1, stack.passkeys.list(stranger.user.id).size)
    }

    private fun base32(text: String): ByteArray {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        val bits = text.map { alphabet.indexOf(it).toString(2).padStart(5, '0') }.joinToString("")
        return bits.chunked(8).filter { it.length == 8 }.map { it.toInt(2).toByte() }.toByteArray().also { assertEquals(text, TotpService.base32(it)) }
    }
}
