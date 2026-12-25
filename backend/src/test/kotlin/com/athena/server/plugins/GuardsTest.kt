package com.athena.server.plugins

import com.athena.server.models.Actor
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.services.LockdownService
import com.athena.server.testing.FakeSessions
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import com.athena.server.testing.installTestPlugins
import com.athena.server.testing.session
import com.athena.server.testing.signedIn
import com.athena.server.testing.testConfig
import com.athena.server.testing.viaTailscale
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals

class GuardsTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val lockdown = LockdownService(SettingsRepository(db, clock), RecordingAudit(), RecordingNotifier())
    private val sessions = FakeSessions(clock)

    @AfterTest
    fun close() = db.close()

    private fun app(routes: Route.() -> Unit, test: suspend ApplicationTestBuilder.() -> Unit) = testApplication {
        application {
            installTestPlugins(testConfig(), sessions)
            routing { route("/api") { signedIn(routes) } }
        }
        test()
    }

    private suspend fun ApplicationTestBuilder.post(path: String, signed: FakeSessions.Signed): Int =
        client.post("/api$path") { viaTailscale(); session(signed) }.status.value

    @Test
    fun `Lockdown stops actions, not reads`() = app({
        lockdownGuarded(lockdown) {
            post("/act") { call.respondText("done") }
            get("/act") { call.respondText("read") }
        }
    }) {
        val me = sessions.signIn()
        assertEquals(423, post("/act", me))
        assertEquals(200, client.get("/api/act") { viaTailscale(); session(me) }.status.value)
        lockdown.turnOffVerified(Actor.SYSTEM)
        assertEquals(200, post("/act", me))
    }

    @Test
    fun `someone who isn't signed in isn't told about Lockdown`() = app({
        lockdownGuarded(lockdown) { post("/act") { call.respondText("done") } }
    }) {
        assertEquals(401, client.post("/api/act") { viaTailscale() }.status.value)
    }

    @Test
    fun `two groups of routes can each have a Lockdown guard`() = app({
        lockdownGuarded(lockdown) { post("/one") { call.respondText("1") } }
        lockdownGuarded(lockdown) { post("/two") { call.respondText("2") } }
    }) {
        val me = sessions.signIn()
        assertEquals(423, post("/one", me))
        assertEquals(423, post("/two", me))
    }
}
