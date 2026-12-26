package com.athena.server.routes

import com.athena.server.config.UnitRef
import com.athena.server.killswitch.KillSwitchService
import com.athena.server.models.ClientContext
import com.athena.server.models.Ingress
import com.athena.server.models.UserPrincipal
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.services.KillSwitchFlag
import com.athena.server.services.LockdownService
import com.athena.server.services.MasterPasswordCheck
import com.athena.server.services.SessionRevoker
import com.athena.server.services.VaultKeyHolder
import com.athena.server.testing.FakeServiceControl
import com.athena.server.testing.FakeSessions
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import com.athena.server.testing.installTestPlugins
import com.athena.server.testing.session
import com.athena.server.testing.signedIn
import com.athena.server.testing.testConfig
import com.athena.server.testing.viaTailscale
import com.athena.server.testing.viaTunnel
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.cookie
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.contentType
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class KillSwitchRoutesTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val dir = Files.createTempDirectory("athena-kill-routes")
    private val settings = SettingsRepository(db, clock)
    private val audit = RecordingAudit()
    private val notifier = RecordingNotifier()
    private val lockdown = LockdownService(settings, audit, notifier)
    private val flag = KillSwitchFlag(settings, dir.resolve("killswitch"))
    private val control = FakeServiceControl(setOf(TUNNEL))
    private val vault = VaultKeyHolder()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val sessions = FakeSessions(clock)
    private val revoker = object : SessionRevoker {
        override suspend fun revokeAllOnIngress(ingress: Ingress, reason: String) = 0
        override suspend fun revokeAllForUser(userId: Long, exceptPublicId: String?, reason: String) = 0
    }
    private var duringMasterCheck: suspend () -> Unit = {}
    private val master = object : MasterPasswordCheck {
        override suspend fun check(user: UserPrincipal, client: ClientContext, password: String) = (password == MASTER).also { duringMasterCheck() }
    }
    private val service = KillSwitchService(
        flag, dir.resolve("killswitch"), settings, UnitRef(TUNNEL), null, control, lockdown, revoker, vault, audit, notifier, scope,
    )

    @AfterTest
    fun close() {
        scope.cancel()
        db.close()
        dir.toFile().deleteRecursively()
    }

    private fun app(test: suspend ApplicationTestBuilder.() -> Unit) = testApplication {
        application {
            installTestPlugins(testConfig(), sessions) { !flag.engaged }
            routing { route("/api") { signedIn { killSwitchRoutes(service, lockdown, master, clock) } } }
        }
        test()
    }

    private suspend fun ApplicationTestBuilder.engage(build: HttpRequestBuilder.() -> Unit): HttpResponse = client.post("/api/killswitch", build)

    private suspend fun ApplicationTestBuilder.release(
        signed: FakeSessions.Signed, password: String = MASTER, via: HttpRequestBuilder.() -> Unit = { viaTailscale() },
    ): HttpResponse = client.post("/api/killswitch/release") {
        via()
        session(signed)
        contentType(ContentType.Application.Json)
        setBody("""{"masterPassword":"$password"}""")
    }

    @Test
    fun `engaging works in Lockdown and without a step-up, but not without a session and the CSRF token`() = app {
        assertTrue(lockdown.isOn())
        val me = sessions.signIn()
        assertEquals(401, engage { viaTailscale() }.status.value)
        assertEquals(403, engage { viaTailscale(); cookie("__Host-athena_sid", me.token) }.status.value)
        assertFalse(flag.engaged)
        val done = engage { viaTailscale(); session(me) }
        assertEquals(200, done.status.value)
        assertEquals("""{"engaged":true,"lockdown":true,"tunnel":"stopped","stream":"not_set_up","problems":[]}""", done.bodyAsText())
        assertTrue(flag.engaged)
    }

    @Test
    fun `pressing it through the tunnel answers and then shuts that door`() = app {
        val me = sessions.signIn(ingress = Ingress.TUNNEL)
        assertEquals(200, engage { viaTunnel(); session(me) }.status.value)
        val next = engage { viaTunnel(); session(me) }
        assertEquals(503, next.status.value)
        assertTrue("kill_switch" in next.bodyAsText())
    }

    @Test
    fun `it says honestly that the tunnel is still up`() = app {
        control.failStop = true
        val body = engage { viaTailscale(); session(sessions.signIn()) }.bodyAsText()
        assertTrue("\"tunnel\":\"running\"" in body && "still running" in body)
    }

    @Test
    fun `releasing needs the private listener, a second factor and the master password`() = app {
        val tunnel = sessions.signIn(elevated = true, ingress = Ingress.TUNNEL)
        val refusedOutside = release(tunnel) { viaTunnel() }
        assertEquals(403, refusedOutside.status.value)
        assertTrue("private_only" in refusedOutside.bodyAsText())

        val me = sessions.signIn(elevated = true)
        assertEquals(409, release(me).status.value, "not engaged yet")
        engage { viaTailscale(); session(me) }
        assertTrue("step_up_required" in release(sessions.signIn()).bodyAsText())
        assertEquals(401, release(me, "not the master password").status.value)
        assertTrue(flag.engaged)
        assertEquals(503, release(tunnel) { viaTunnel() }.status.value)

        val done = release(me)
        assertEquals("""{"engaged":false,"lockdown":true,"tunnel":"running","problems":[]}""", done.bodyAsText())
        assertFalse(flag.engaged)
        assertTrue(lockdown.isOn())
        assertFalse(vault.isUnlocked(1), "Lockdown is still on, so the vault stays shut")
    }

    @Test
    fun `a press while a release still checks the master password wins`() = app {
        val me = sessions.signIn(elevated = true)
        engage { viaTailscale(); session(me) }
        duringMasterCheck = { assertEquals(200, engage { viaTailscale(); session(me) }.status.value) }
        val refused = release(me)
        assertEquals(409, refused.status.value)
        assertTrue("pressed_again" in refused.bodyAsText())
        assertTrue(flag.engaged)
        assertFalse(TUNNEL in control.active)
        duringMasterCheck = {}
        assertEquals(200, release(me).status.value)
    }

    private companion object {
        const val TUNNEL = "cloudflared-athena.service"
        const val MASTER = "a much longer master password"
    }
}
