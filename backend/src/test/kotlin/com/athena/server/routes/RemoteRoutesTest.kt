package com.athena.server.routes

import com.athena.server.config.RemoteConfig
import com.athena.server.config.UnitRef
import com.athena.server.models.Actor
import com.athena.server.remote.FakePc
import com.athena.server.remote.FakeStreamAccess
import com.athena.server.remote.RemoteDesktopService
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.repository.insert
import com.athena.server.services.KillSwitchStatus
import com.athena.server.services.LockdownService
import com.athena.server.services.Notifier
import com.athena.server.testing.FakeServiceControl
import com.athena.server.testing.FakeSessions
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAlerts
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import com.athena.server.testing.installTestPlugins
import com.athena.server.testing.session
import com.athena.server.testing.signedIn
import com.athena.server.testing.testConfig
import com.athena.server.testing.viaTailscale
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import java.net.URI
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class RemoteRoutesTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val control = FakeServiceControl()
    private val lockdown = LockdownService(SettingsRepository(db, clock), RecordingAudit(), RecordingNotifier())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val sessions = FakeSessions(clock)
    private val off = object : KillSwitchStatus {
        override val engaged = false
        override val tunnelStillUp = false
    }

    @AfterTest
    fun close() {
        scope.cancel()
        db.close()
    }

    private fun app(notifier: Notifier = RecordingNotifier(), enabled: Boolean = true, test: suspend ApplicationTestBuilder.() -> Unit) = testApplication {
        val remote = RemoteDesktopService(
            RemoteConfig(enabled, "25", URI("https://stream.example.com/"), true, UnitRef(UNIT), 10), FakeStreamAccess(), db, clock, control,
            FakePc(clock), lockdown, off, notifier, RecordingAudit(), RecordingAlerts(), scope,
        )
        runBlocking {
            db.read { c ->
                c.insert(
                    "INSERT INTO users(id, username, display_name, password_hash, master_wrap, webauthn_handle, created_at, password_changed_at) " +
                        "VALUES (1, 'owner', 'Owner', '', '', ?, 0, 0)", ByteArray(32),
                )
            }
            lockdown.turnOffVerified(Actor.SYSTEM)
        }
        application {
            installTestPlugins(testConfig(), sessions)
            routing { route("/api") { signedIn { remoteRoutes(remote, lockdown, clock) } } }
        }
        test()
    }

    private suspend fun ApplicationTestBuilder.status(signed: FakeSessions.Signed): HttpResponse =
        client.get("/api/remote") { viaTailscale(); session(signed) }

    private suspend fun ApplicationTestBuilder.act(verb: String, signed: FakeSessions.Signed): HttpResponse =
        client.post("/api/remote/$verb") { viaTailscale(); session(signed) }

    @Test
    fun `the address is only given out by a launch`() = app {
        val me = sessions.signIn(elevated = true)
        val before = status(me).bodyAsText()
        assertTrue("\"ready\":true" in before)
        assertTrue("Tailscale" in before)
        assertFalse("stream.example.com" in before)
        val launched = act("launch", me)
        assertEquals(200, launched.status.value)
        assertTrue("https://stream.example.com/" in launched.bodyAsText())
        val after = status(me).bodyAsText()
        assertTrue("\"open\":true" in after && "\"tunnel\":\"running\"" in after)
        assertFalse("stream.example.com" in after)
        assertTrue("\"tunnel\":\"stopped\"" in act("stop", me).bodyAsText())
        assertTrue(control.active.isEmpty())
    }

    @Test
    fun `a refused launch gives no address`() = app(notifier = RecordingNotifier(confirm = false)) {
        val r = act("launch", sessions.signIn(elevated = true))
        assertEquals(503, r.status.value)
        assertFalse("stream.example.com" in r.bodyAsText())
        assertTrue(control.calls.none { it.startsWith("start") })
    }

    @Test
    fun `without a fresh second factor it says so and refuses`() = app {
        val me = sessions.signIn()
        val shown = status(me).bodyAsText()
        assertTrue("\"ready\":false" in shown && "Confirm it's you" in shown)
        assertEquals(403, act("launch", me).status.value)
        assertTrue(control.calls.isEmpty())
        assertEquals(200, act("stop", me).status.value, "closing needs no second factor")
    }

    @Test
    fun `when it is off every missing gate is explained`() = app(notifier = RecordingNotifier(configured = false), enabled = false) {
        val me = sessions.signIn(elevated = true)
        val shown = status(me).bodyAsText()
        assertTrue("Remote desktop is off" in shown && "phone alerts aren't set up" in shown)
        assertEquals(409, act("launch", me).status.value)
    }

    @Test
    fun `Lockdown hides everything and refuses launches`() = app {
        val me = sessions.signIn(elevated = true)
        act("launch", me)
        lockdown.turnOn(Actor.SYSTEM, "test")
        assertEquals("""{"lockdown":true,"ready":false}""", status(me).bodyAsText())
        assertEquals(423, act("launch", me).status.value)
        assertEquals(200, act("stop", me).status.value, "closing the stream tunnel still works during Lockdown")
        assertTrue(control.active.isEmpty())
    }

    private companion object {
        const val UNIT = "cloudflared-stream.service"
    }
}
