package com.athena.server.routes

import com.athena.server.auth.LoginService
import com.athena.server.auth.MasterPasswordService
import com.athena.server.auth.PasskeyService
import com.athena.server.auth.PreAuthStore
import com.athena.server.auth.RecoveryCodeService
import com.athena.server.auth.SessionService
import com.athena.server.auth.SignInLimits
import com.athena.server.auth.SoftAuthenticator
import com.athena.server.auth.StepUpService
import com.athena.server.auth.TotpService
import com.athena.server.auth.User
import com.athena.server.auth.UserRepository
import com.athena.server.config.Argon2Params
import com.athena.server.crypto.Argon2Runner
import com.athena.server.crypto.KeyRing
import com.athena.server.crypto.MasterKey
import com.athena.server.crypto.PasswordHasher
import com.athena.server.crypto.Rand
import com.athena.server.models.Actor
import com.athena.server.models.Ingress
import com.athena.server.plugins.CSRF_HEADER
import com.athena.server.plugins.PRE_AUTH_COOKIE
import com.athena.server.plugins.SESSION_COOKIE
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.services.AuditType
import com.athena.server.services.KillSwitchFlag
import com.athena.server.services.LockdownService
import com.athena.server.services.VaultKeyHolder
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAlerts
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import com.athena.server.testing.TestHosts
import com.athena.server.testing.installTestPlugins
import com.athena.server.testing.signedIn
import com.athena.server.testing.testConfig
import com.athena.server.testing.viaTailscale
import com.athena.server.testing.viaTunnel
import io.ktor.client.HttpClient
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.cookie
import io.ktor.client.request.header
import io.ktor.client.request.request
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.contentType
import io.ktor.http.encodedPath
import io.ktor.server.routing.Route
import io.ktor.server.routing.RouteSelector
import io.ktor.server.routing.RouteSelectorEvaluation
import io.ktor.server.routing.RoutingResolveContext
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/** A branch of its own for each group of routes, because `lockdownGuarded` can't be used twice in one place (see GuardsTest). */
private fun Route.branch(build: Route.() -> Unit) {
    createChild(object : RouteSelector() {
        override suspend fun evaluate(context: RoutingResolveContext, segmentIndex: Int) = RouteSelectorEvaluation.Transparent
        override fun toString() = "(test branch)"
    }).build()
}

/** The real sign-in, session and account services behind the real routes, for tests that go through HTTP. */
internal class AuthStack(env: Map<String, String?> = emptyMap()) : AutoCloseable {
    val clock = MutableClock()
    val config = testConfig(env)
    val db = Database.inMemory()
    private val keys = KeyRing(Rand.bytes(32))
    val runner = Argon2Runner(4, 30.seconds)
    val hasher = PasswordHasher(runner, config.auth.argon2, keys.pepper)

    /** Hashes as an installation with older settings did. */
    fun hasherWith(params: Argon2Params) = PasswordHasher(runner, params, keys.pepper)
    val masterKey = MasterKey(runner, config.auth.vaultArgon2, keys.masterPepper)
    fun masterKeyWith(params: Argon2Params) = MasterKey(runner, params, keys.masterPepper)
    val audit = RecordingAudit()
    val alerts = RecordingAlerts()
    val notifier = RecordingNotifier()
    val users = UserRepository(db, clock)
    val totp = TotpService(keys.box, clock)
    val recovery = RecoveryCodeService(db, keys.codeKey, clock)
    val sessions = SessionService(db, clock, config.auth, audit, alerts, notifier)
    val limits = SignInLimits(db, clock, config.auth, audit, alerts)
    private val settings = SettingsRepository(db, clock)
    val lockdown = LockdownService(settings, audit, notifier)
    val vaultKeys = VaultKeyHolder().also { v -> lockdown.onLock { v.wipeAll() } }
    val passkeys = config.auth.webAuthn?.let { PasskeyService(db, clock, it, users) }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    /** Runs after the master password was checked, before anything opens. True means the kill switch is on. */
    var duringMasterCheck: () -> Boolean = { false }
    private val master = MasterPasswordService(users, masterKey, limits, lockdown, vaultKeys, audit, failureTime = Duration.ZERO) { duringMasterCheck() }
    private val login = LoginService(
        db, clock, config.auth, users, hasher, master, totp, recovery, passkeys, sessions, limits,
        PreAuthStore(clock, config.auth.preAuthLifetime), lockdown, audit, alerts, notifier, scope, failureTime = Duration.ZERO,
    )
    private val markerDir = Files.createTempDirectory("athena-auth")
    val killSwitch = KillSwitchFlag(settings, markerDir.resolve("killswitch"))
    private val authDeps = AuthRouteDeps(
        login, StepUpService(clock, config.auth, users, login, sessions, passkeys, audit), sessions, users, passkeys, recovery,
        master, lockdown, killSwitch, settings, audit, remoteEnabled = false,
    )
    private val accountDeps = AccountRouteDeps(
        clock, users, sessions, hasher, masterKey, totp, recovery, passkeys, master, lockdown, audit, notifier, config.auth.mfaPolicy, limits,
    )

    class Owner(val user: User, val secret: ByteArray)

    suspend fun createUser(name: String = "owner"): Owner {
        val secret = totp.newSecret()
        val user = users.create(name, "Owner", hasher.hash(PASSWORD, null), null) { id -> masterKey.create(id, MASTER, null).encoded }
        users.setTotp(user.id, totp.seal(user.id, secret))
        return Owner(users.byId(user.id)!!, secret)
    }

    suspend fun unlock() = lockdown.turnOffVerified(Actor.SYSTEM)

    /** The current code. Steps are single use, so it moves the clock to a new one first. */
    fun code(owner: Owner): String {
        clock.advance(30.seconds)
        return totp.codeAt(owner.secret, totp.currentStep())
    }

    fun run(test: suspend Browser.() -> Unit) = testApplication {
        application {
            installTestPlugins(config, sessions) { !killSwitch.engaged }
            routing {
                route("/api") {
                    authPublicRoutes(authDeps)
                    signedIn {
                        branch { authSessionRoutes(authDeps) }
                        branch { accountRoutes(accountDeps) }
                        branch { sessionRoutes(sessions, lockdown, audit) }
                    }
                }
            }
        }
        Browser(client, this@AuthStack) { viaTailscale() }.test()
    }

    override fun close() {
        scope.cancel()
        runner.close()
        db.close()
        markerDir.toFile().deleteRecursively()
    }

    companion object {
        const val PASSWORD = "correct horse battery staple"
        const val MASTER = "a much longer master password"
    }
}

internal class Reply(val status: Int, val text: String, val setCookies: List<String>) {
    val json: JsonObject get() = Json.parseToJsonElement(text).jsonObject
    val error: String? get() = json["error"]?.jsonObject?.get("code")?.jsonPrimitive?.content

    /** The value the browser would store for [name], or null if it wasn't set. */
    fun cookie(name: String): String? = setCookies.firstOrNull { it.startsWith("$name=") }?.substringAfter('=')?.substringBefore(';')
}

/** One browser: it keeps its cookies and CSRF token and always comes in the same [way]. */
internal class Browser(private val client: HttpClient, val stack: AuthStack, private val way: HttpRequestBuilder.() -> Unit) {
    var session: String? = null
    var preAuth: String? = null
    var csrf: String? = null

    fun another(way: HttpRequestBuilder.() -> Unit = this.way) = Browser(client, stack, way)

    suspend fun send(method: String, path: String, body: String? = null, change: HttpRequestBuilder.() -> Unit = {}): Reply {
        val r: HttpResponse = client.request("/api$path") {
            this.method = HttpMethod(method)
            way()
            session?.let { cookie(SESSION_COOKIE, it) }
            preAuth?.let { cookie(PRE_AUTH_COOKIE, it) }
            csrf?.let { header(CSRF_HEADER, it) }
            if (body != null) {
                contentType(ContentType.Application.Json)
                setBody(body)
            }
            change()
        }
        val reply = Reply(r.status.value, r.bodyAsText(), r.headers.getAll(HttpHeaders.SetCookie).orEmpty())
        reply.cookie(PRE_AUTH_COOKIE)?.let { preAuth = it.ifEmpty { null } }
        reply.cookie(SESSION_COOKIE)?.let { session = it.ifEmpty { null } }
        return reply
    }

    suspend fun get(path: String) = send("GET", path)
    suspend fun post(path: String, body: String? = null) = send("POST", path, body)

    suspend fun start(username: String = "owner", password: String = AuthStack.PASSWORD): Reply =
        post("/auth/login", """{"username":"$username","password":"$password"}""")

    /** Signs in with the password and a code, and keeps the CSRF token. Lockdown must be off. */
    suspend fun signIn(owner: AuthStack.Owner): Browser {
        start(owner.user.username)
        val done = post("/auth/login/totp", """{"code":"${stack.code(owner)}"}""")
        check(done.status == 200) { done.text }
        csrf = done.json.getValue("session").jsonObject.getValue("csrfToken").jsonPrimitive.content
        return this
    }

    suspend fun stepUp(owner: AuthStack.Owner): Reply = post("/auth/step-up", """{"factor":"totp","code":"${stack.code(owner)}"}""")
}

private fun JsonObject.strings(key: String) = getValue(key).jsonArray.map { it.jsonPrimitive.content }

class AuthRoutesTest {
    private val stack = AuthStack()

    @AfterTest
    fun close() = stack.close()

    private val tunnel: HttpRequestBuilder.() -> Unit = { viaTunnel() }

    @Test
    fun `signing in over Tailscale sets hardened cookies and gives the CSRF token once signed in`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        val started = start()
        assertEquals(200, started.status)
        assertEquals(listOf("totp"), started.json.strings("next"))
        val pre = started.setCookies.single()
        listOf("Secure", "HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=120").forEach { assertTrue(it in pre, "$it in $pre") }
        assertFalse("Domain" in pre)

        val done = post("/auth/login/totp", """{"code":"${stack.code(owner)}"}""")
        assertEquals("signed_in", done.json.getValue("status").jsonPrimitive.content)
        val cookie = done.setCookies.single { it.startsWith("$SESSION_COOKIE=") }
        listOf("Secure", "HttpOnly", "SameSite=Strict", "Path=/").forEach { assertTrue(it in cookie, "$it in $cookie") }
        assertFalse("Domain" in cookie)
        assertNull(preAuth, "the half-finished sign-in is cleared")
        assertFalse(session!! in done.text, "the token is only ever in the cookie")

        val me = get("/session").json
        assertEquals("owner", me.getValue("user").jsonObject.getValue("username").jsonPrimitive.content)
        assertEquals(done.json.getValue("session").jsonObject["csrfToken"], me["csrfToken"])
        assertEquals("PRIVATE", me.getValue("ingress").jsonPrimitive.content)
    }

    @Test
    fun `an old hash is replaced at sign-in, in the visitor's own queue`() = AuthStack(mapOf("ATHENA_ARGON2_ITERATIONS" to "3")).use { it.run {
        val owner = stack.createUser()
        stack.unlock()
        val old = stack.hasherWith(Argon2Params.FLOOR).hash(AuthStack.PASSWORD, null)
        stack.users.setPassword(owner.user.id, old)

        // The queue of athena-admin is taken the whole time. The start-up check leaves no memory for a third hash there.
        val held = CountDownLatch(1)
        val admin = CoroutineScope(Dispatchers.Default).launch { stack.runner.run(null) { held.await() } }
        try {
            signIn(owner)
            withTimeout(10.seconds) { while (stack.users.byId(owner.user.id)!!.passwordHash == old) delay(20.milliseconds) }
        } finally {
            held.countDown()
            admin.join()
        }
        val check = stack.hasher.verify(AuthStack.PASSWORD, stack.users.byId(owner.user.id)!!.passwordHash, null)
        assertTrue(check.ok)
        assertFalse(check.needsRehash)
    } }

    @Test
    fun `the session cookie lives until the browser closes`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        start()
        val cookie = post("/auth/login/totp", """{"code":"${stack.code(owner)}"}""").setCookies.single { it.startsWith("$SESSION_COOKIE=") }
        assertFalse("Max-Age" in cookie || "Expires" in cookie, "Max-Age=0 would make the browser drop it at once: $cookie")
    }

    @Test
    fun `signing in through the tunnel works and is remembered as from outside`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        val outside = another(tunnel).signIn(owner)
        val me = outside.get("/session").json
        assertEquals("TUNNEL", me.getValue("ingress").jsonPrimitive.content)
        assertTrue(stack.alerts.raised.any { it.rule == "unfamiliar_sign_in" })
        val atHome = another()
        atHome.session = outside.session
        assertEquals(401, atHome.get("/session").status, "a cookie from the tunnel is no use over Tailscale")
        assertEquals(401, outside.get("/session").status, "and trying it ends the session")
        assertTrue(AuditType.SESSION_REPLAY in stack.audit.types())
    }

    @Test
    fun `a wrong user, a wrong password and a wrong code get the same answers`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        val key = SoftAuthenticator(TestHosts.TAILNET)
        val options = stack.passkeys!!.startRegistration("s", owner.user, TestHosts.TAILNET)
        stack.passkeys.finishRegistration("s", owner.user.id, key.register(options), "key")
        stack.recovery.regenerate(owner.user.id)

        val code = stack.code(owner)
        val answers = listOf(
            Triple("nobody", AuthStack.PASSWORD, code),
            Triple("owner", "not the password", code),
            Triple("owner", AuthStack.PASSWORD, "000000"),
        ).map { (user, password, tried) ->
            val browser = another()
            val first = browser.start(user, password)
            val second = browser.post("/auth/login/totp", """{"code":"$tried"}""")
            // The challenge is random on purpose. Everything else must match.
            val shape = first.text.replace(Regex("\"challenge\":\"[^\"]+\""), "")
            listOf(first.status, shape, first.setCookies.map { it.replace(Regex("=[^;]{40,}"), "") }, second.status, second.text, second.setCookies)
        }
        assertEquals(answers[2], answers[0], "wrong user")
        assertEquals(answers[2], answers[1], "wrong password")
        assertEquals(401, answers[2][3])
        assertTrue("sign_in_failed" in answers[2][4] as String)
    }

    @Test
    fun `step one doesn't tell which user names exist before a passkey is enrolled`() = stack.run {
        stack.createUser().also { stack.recovery.regenerate(it.user.id) }
        for (way in listOf<HttpRequestBuilder.() -> Unit>({ viaTailscale() }, tunnel)) {
            val real = another(way).start("owner", "not the password").json.strings("next")
            assertEquals(real, another(way).start("nobody", "not the password").json.strings("next"))
        }
    }

    @Test
    fun `a half-finished sign-in allows three tries and only from the same address`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        start()
        val thief = another { viaTailscale("100.100.7.7") }
        thief.preAuth = preAuth
        assertEquals(401, thief.post("/auth/login/totp", """{"code":"${stack.code(owner)}"}""").status)
        assertEquals(401, post("/auth/login/totp", """{"code":"${stack.code(owner)}"}""").status, "it was forgotten when the address didn't match")

        start()
        repeat(3) { assertEquals(401, post("/auth/login/totp", """{"code":"000000"}""").status) }
        assertEquals(401, post("/auth/login/totp", """{"code":"${stack.code(owner)}"}""").status)
        assertNull(session)
    }

    @Test
    fun `too many starts from one address are refused`() = stack.run {
        stack.createUser()
        val answers = List(12) { start("nobody", "x").status }
        assertEquals(200, answers.first())
        assertEquals(429, answers.last())
        assertEquals(200, another { viaTailscale("100.100.8.8") }.start("nobody", "x").status)
    }

    @Test
    fun `Lockdown asks for the master password and lifts it only with that`() = stack.run {
        val owner = stack.createUser()
        assertTrue(stack.lockdown.isOn())
        start()
        assertEquals(401, post("/auth/login/master", """{"masterPassword":"${AuthStack.MASTER}"}""").status, "not before the second factor")
        val asked = post("/auth/login/totp", """{"code":"${stack.code(owner)}"}""")
        assertEquals("master_required", asked.json.getValue("status").jsonPrimitive.content)
        assertEquals(listOf("master"), asked.json.strings("next"))
        assertNull(session)

        assertEquals("sign_in_failed", post("/auth/login/master", """{"masterPassword":"${AuthStack.PASSWORD}"}""").error)
        assertTrue(stack.lockdown.isOn())
        assertEquals(200, post("/auth/login/master", """{"masterPassword":"${AuthStack.MASTER}"}""").status)
        assertFalse(stack.lockdown.isOn())
        assertTrue(stack.vaultKeys.isUnlocked(owner.user.id))
        assertEquals(200, get("/session").status)
    }

    @Test
    fun `Lockdown can be turned on by anyone signed in and off only with the master password`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        signIn(owner)
        stack.vaultKeys.put(owner.user.id, ByteArray(32))
        assertEquals(200, post("/lockdown").status)
        assertTrue(stack.lockdown.isOn())
        assertFalse(stack.vaultKeys.isUnlocked(owner.user.id))
        assertEquals("true", get("/session").json.getValue("lockdown").jsonPrimitive.content)

        assertEquals("sign_in_failed", post("/lockdown/off", """{"masterPassword":"wrong master password"}""").error)
        assertTrue(stack.lockdown.isOn())
        assertTrue(AuditType.MASTER_FAILED in stack.audit.types())
        assertEquals(200, post("/lockdown/off", """{"masterPassword":"${AuthStack.MASTER}"}""").status)
        assertFalse(stack.lockdown.isOn())
        assertTrue(stack.vaultKeys.isUnlocked(owner.user.id))
    }

    @Test
    fun `Lockdown or the kill switch pressed during a master password check wins`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        val outside = another(tunnel).signIn(owner)
        outside.post("/lockdown")
        val right = """{"masterPassword":"${AuthStack.MASTER}"}"""
        stack.duringMasterCheck = { runBlocking { stack.lockdown.turnOn(Actor.SYSTEM, "button") }; false }
        assertEquals("lockdown", outside.post("/lockdown/off", right).error)
        stack.duringMasterCheck = { true }
        assertEquals("lockdown", outside.post("/lockdown/off", right).error)
        assertTrue(stack.lockdown.isOn())
        assertFalse(stack.vaultKeys.isUnlocked(owner.user.id))
        stack.duringMasterCheck = { false }
        assertEquals(200, outside.post("/lockdown/off", right).status)
        assertTrue(stack.vaultKeys.isUnlocked(owner.user.id))
    }

    @Test
    fun `five wrong master passwords block the account there, even for the right one`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        signIn(owner)
        post("/lockdown")
        repeat(5) { post("/lockdown/off", """{"masterPassword":"wrong master password"}""") }
        assertTrue(stack.limits.isBlocked(owner.user.id, Ingress.PRIVATE))
        assertEquals(401, post("/lockdown/off", """{"masterPassword":"${AuthStack.MASTER}"}""").status)
        assertTrue(stack.lockdown.isOn())
        assertFalse(stack.vaultKeys.isUnlocked(owner.user.id))
    }

    @Test
    fun `requests that change something need the CSRF token and an allowed origin`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        signIn(owner)
        val token = csrf
        csrf = null
        assertEquals("bad_csrf", post("/lockdown").error)
        csrf = another().signIn(owner).csrf
        assertEquals("bad_csrf", post("/lockdown").error, "another session's token")
        csrf = token
        assertEquals("bad_origin", send("POST", "/lockdown") { headers[HttpHeaders.Origin] = "https://evil.test" }.error)
        assertEquals("bad_origin", send("POST", "/lockdown") { headers.remove(HttpHeaders.Origin) }.error)
        assertEquals("bad_origin", send("POST", "/lockdown") { headers[HttpHeaders.Origin] = "null" }.error)
        assertEquals("bad_origin", send("POST", "/lockdown") { header("Sec-Fetch-Site", "cross-site") }.error)
        // Other spellings of the path reach the same routes, so they must meet the same check.
        listOf("//api/lockdown", "/%61pi/lockdown", "/api//lockdown").forEach { path ->
            val reply = send("POST", "/lockdown") {
                url { encodedPath = path }
                headers[HttpHeaders.Origin] = "https://evil.test"
            }
            assertEquals("bad_origin", reply.error, path)
        }
        assertFalse(stack.lockdown.isOn())
        assertEquals("bad_origin", another().send("POST", "/auth/login", """{"username":"owner","password":"x"}""") { headers.remove(HttpHeaders.Origin) }.error)
        assertEquals(200, post("/lockdown").status)
    }

    @Test
    fun `step-up codes sent at the same moment count one by one`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        signIn(owner)
        val id = stack.sessions.list(owner.user.id).single().publicId
        val taken = coroutineScope { List(30) { async(Dispatchers.Default) { stack.sessions.takeStepUp(id) } }.awaitAll() }
        assertEquals(stack.config.auth.maxFailures, taken.count { it })
        assertEquals(401, stepUp(owner).status, "nothing is left, even for a right code")
        assertEquals(401, get("/session").status)
    }

    @Test
    fun `a session from the internet ends when its country changes or goes missing`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        listOf("T1", null).forEach { country ->
            val outside = another(tunnel).signIn(owner)
            assertEquals(200, outside.get("/session").status)
            val moved = another { viaTunnel(country = country) }
            moved.session = outside.session
            assertEquals(401, moved.get("/session").status, "$country")
            assertEquals(401, outside.get("/session").status, "$country")
        }
    }

    @Test
    fun `a tunnel session created without a country cannot be reused from any country`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        val outside = another { viaTunnel(country = null) }.signIn(owner)
        assertEquals(401, outside.get("/session").status, "missing country on tunnel session is revoked")
        val moved = another { viaTunnel(country = "CA") }
        moved.session = outside.session
        assertEquals(401, moved.get("/session").status)
    }

    @Test
    fun `overlong master passwords are rejected before verification`() = stack.run {
        val owner = stack.createUser()
        start()
        assertEquals("master_required", post("/auth/login/totp", """{"code":"${stack.code(owner)}"}""").json["status"]?.jsonPrimitive?.content)
        val tooLong = "x".repeat(MasterKey.MAX_LENGTH + 1)
        assertEquals(400, post("/auth/login/master", """{"masterPassword":"$tooLong"}""").status)
        assertEquals(200, post("/auth/login/master", """{"masterPassword":"${AuthStack.MASTER}"}""").status)
        csrf = get("/session").json.getValue("csrfToken").jsonPrimitive.content
        assertEquals(200, post("/lockdown").status)
        assertEquals(400, post("/lockdown/off", """{"masterPassword":"$tooLong"}""").status)
    }

    @Test
    fun `Lockdown has its own emergency rate limit`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        signIn(owner)
        val statuses = List(11) { post("/lockdown").status }
        assertEquals(200, statuses.first())
        assertEquals(429, statuses.last())
    }

    @Test
    fun `Lockdown can be turned on when the sign-in limit is used up`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        signIn(owner)
        val last = List(15) { post("/auth/step-up", "{}").status }.last()
        assertEquals(429, last)
        assertEquals(200, post("/lockdown").status)
        assertTrue(stack.lockdown.isOn())
        assertNull(get("/session").json["remoteEnabled"]?.jsonPrimitive?.booleanOrNull)
    }

    @Test
    fun `the request limit counts a whole IPv6 network as one visitor and each session by itself`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        signIn(owner)
        val statuses = List(11) { n ->
            another { viaTunnel(clientIp = "2001:db8:1:2::${n + 1}") }.post("/auth/login/totp", """{"code":"000000"}""").status
        }
        assertEquals(listOf(401, 429), listOf(statuses.first(), statuses.last()))
        assertEquals(200, stepUp(owner).status)

        val second = another().signIn(owner)
        repeat(12) { second.post("/auth/step-up", "{}") }
        assertEquals(429, second.post("/auth/step-up", "{}").status)
        assertEquals(200, stepUp(owner).status, "another device at the same address has its own limit")
    }

    @Test
    fun `the vault key's wrap is strengthened with the right master password`() = stack.run {
        val owner = stack.createUser()
        val before = stack.users.byId(owner.user.id)!!.masterWrap
        val weak = stack.masterKeyWith(Argon2Params.FLOOR)
        val key = stack.masterKey.unlock(owner.user.id, AuthStack.MASTER, before, null)!!
        stack.users.setMasterWrap(owner.user.id, weak.rewrap(owner.user.id, key, AuthStack.MASTER, null))
        assertTrue(stack.masterKey.needsRewrap(stack.users.byId(owner.user.id)!!.masterWrap))

        start()
        post("/auth/login/totp", """{"code":"${stack.code(owner)}"}""")
        assertEquals(200, post("/auth/login/master", """{"masterPassword":"${AuthStack.MASTER}"}""").status)
        val now = stack.users.byId(owner.user.id)!!.masterWrap
        assertFalse(stack.masterKey.needsRewrap(now))
        assertTrue(key.contentEquals(stack.masterKey.unlock(owner.user.id, AuthStack.MASTER, now, null)))
    }

    @Test
    fun `step-up gives a new token, and the old one is dead`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        signIn(owner)
        val before = session!!
        val until = stepUp(owner)
        assertEquals(200, until.status)
        assertNotEquals(before, session)
        assertTrue("SameSite=Strict" in until.setCookies.single() && "HttpOnly" in until.setCookies.single())
        assertEquals(until.json["elevatedUntil"], get("/session").json["elevatedUntil"])
        val old = another()
        old.session = before
        assertEquals(401, old.get("/session").status)
    }

    @Test
    fun `step-up refuses a used code, other factors and too many tries`() = stack.run {
        val owner = stack.createUser()
        val codes = stack.recovery.regenerate(owner.user.id)
        stack.unlock()
        start()
        val used = stack.code(owner)
        csrf = post("/auth/login/totp", """{"code":"$used"}""").json.getValue("session").jsonObject.getValue("csrfToken").jsonPrimitive.content
        assertEquals(401, post("/auth/step-up", """{"factor":"totp","code":"$used"}""").status)
        assertEquals(400, post("/auth/step-up", """{"factor":"recovery","code":"${codes[0]}"}""").status)
        assertEquals(400, post("/auth/step-up", """{"factor":"master","code":"${AuthStack.MASTER}"}""").status)
        assertEquals(400, post("/auth/step-up", """{"factor":"totp"}""").status)
        assertEquals("0", get("/session").json.getValue("elevatedUntil").jsonPrimitive.content)
        repeat(4) { post("/auth/step-up", """{"factor":"totp","code":"000000"}""") }
        assertEquals(401, get("/session").status, "five failures sign the session out")
    }

    @Test
    fun `signing out works in Lockdown and ends the session on the server`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        signIn(owner)
        val token = session!!
        post("/lockdown")
        val out = post("/auth/logout")
        assertEquals(200, out.status)
        assertNull(session)
        assertTrue("Expires=Thu, 01 Jan 1970" in out.setCookies.single(), out.setCookies.single())
        val old = another()
        old.session = token
        assertEquals(401, old.get("/session").status)
        assertTrue(AuditType.SIGN_OUT in stack.audit.types())
    }

    @Test
    fun `sessions run out when idle and polling doesn't count`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        val outside = another(tunnel).signIn(owner)
        repeat(5) {
            stack.clock.advance(10.minutes)
            assertEquals(200, outside.get("/session").status)
        }
        stack.clock.advance(11.minutes)
        assertEquals(401, outside.get("/session").status)

        val active = another(tunnel).signIn(owner)
        repeat(3) {
            stack.clock.advance(50.minutes)
            assertEquals(200, active.send("GET", "/session") { header("X-Athena-Interactive", "1") }.status)
        }
        stack.clock.advance(12.hours)
        assertEquals(401, active.send("GET", "/session") { header("X-Athena-Interactive", "1") }.status)
    }

    @Test
    fun `with a passkey, codes no longer work from the internet but still do over Tailscale`() = stack.run {
        val owner = stack.createUser()
        val codes = stack.recovery.regenerate(owner.user.id)
        stack.unlock()
        val key = SoftAuthenticator()
        val passkeys = stack.passkeys!!
        assertNotNull(passkeys.finishRegistration("s", owner.user.id, key.register(passkeys.startRegistration("s", owner.user, TestHosts.PUBLIC)), "key"))

        val phished = another(tunnel)
        assertEquals(listOf("passkey"), phished.start().json.strings("next"))
        assertEquals(401, phished.post("/auth/login/totp", """{"code":"${stack.code(owner)}"}""").status)
        assertEquals(401, phished.post("/auth/login/recovery", """{"code":"${codes[0]}"}""").status)
        assertEquals(10, stack.recovery.remaining(owner.user.id))

        val outside = another(tunnel)
        val options = outside.start().json.getValue("passkey").toString()
        val answer = """{"credential":${key.signIn(options)}}"""
        val done = outside.post("/auth/login/passkey", answer)
        assertEquals(200, done.status, done.text)
        outside.csrf = done.json.getValue("session").jsonObject.getValue("csrfToken").jsonPrimitive.content
        assertEquals(401, outside.stepUp(owner).status, "step-up from the internet wants the passkey too")
        val again = outside.post("/auth/step-up/passkey/options").json.getValue("passkey").toString()
        val stepped = """{"factor":"passkey","credential":${key.signIn(again)}}"""
        assertEquals(200, outside.post("/auth/step-up", stepped).status)
        assertEquals(401, outside.post("/auth/step-up", stepped).status, "a challenge works once")

        val replay = another(tunnel)
        replay.start()
        assertEquals(401, replay.post("/auth/login/passkey", answer).status)
        another().signIn(owner)
    }

    @Test
    fun `a recovery code signs in once`() = stack.run {
        val owner = stack.createUser()
        val codes = stack.recovery.regenerate(owner.user.id)
        stack.unlock()
        start()
        assertEquals(200, post("/auth/login/recovery", """{"code":"${codes[0]}"}""").status)
        val again = another()
        again.start()
        assertEquals(401, again.post("/auth/login/recovery", """{"code":"${codes[0]}"}""").status)
        assertTrue(stack.notifier.sent.any { it.title == "Recovery code used" })
    }

    @Test
    fun `odd input is refused before it costs anything`() = stack.run {
        stack.createUser()
        assertEquals(400, start(username = "x".repeat(65)).status)
        assertEquals(400, start(password = "x".repeat(257)).status)
        assertEquals(400, post("/auth/login", """{"username":"owner","password":"x","admin":true}""").status)
        assertEquals(400, post("/auth/login", "not json").status)
        assertEquals(401, post("/auth/login/totp", """{"code":"123456"}""").status, "without a first step")
        assertNull(preAuth)
        assertEquals(401, get("/session").status)
    }

    @Test
    fun `the kill switch shuts sign-in from the internet only`() = stack.run {
        val owner = stack.createUser()
        stack.unlock()
        val outside = another(tunnel).signIn(owner)
        stack.killSwitch.close()
        assertEquals("kill_switch", outside.get("/session").error)
        assertEquals(503, another(tunnel).start().status)
        signIn(owner)
        assertEquals("true", get("/session").json.getValue("killSwitch").jsonPrimitive.content)
    }
}
