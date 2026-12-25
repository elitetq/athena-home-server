package com.athena.server.routes

import com.athena.server.metrics.FakePi
import com.athena.server.metrics.SdWearService
import com.athena.server.metrics.SettingsService
import com.athena.server.metrics.StorageHealth
import com.athena.server.models.Actor
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.services.AlertLevel
import com.athena.server.services.AuditType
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
import com.athena.server.watchdog.AlertKey
import com.athena.server.watchdog.AlertRepository
import com.athena.server.watchdog.AlertService
import com.athena.server.watchdog.AlertText
import io.ktor.client.request.header
import io.ktor.client.request.request
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals

/** The settings, SD card and alert routes: what they answer, what Lockdown hides and refuses, and the audit trail. */
class SettingsRoutesTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val audit = RecordingAudit()
    private val repo = SettingsRepository(db, clock)
    private val lockdown = LockdownService(repo, RecordingAudit(), RecordingNotifier())
    private val pi = FakePi(clock)
    private val storage = StorageHealth()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val sd = SdWearService(db, repo, pi, clock, storage)
    private val alerts = AlertService(AlertRepository(db), RecordingNotifier(), clock, storage, scope)
    private val sessions = FakeSessions(clock)
    private val me = sessions.signIn()

    @AfterTest
    fun close() {
        scope.cancel()
        db.close()
    }

    private fun app(test: suspend ApplicationTestBuilder.() -> Unit) = testApplication {
        application {
            installTestPlugins(testConfig(), sessions)
            routing {
                route("/api") {
                    signedIn {
                        settingsRoutes(SettingsService(repo), lockdown, audit)
                        sdRoutes(sd, lockdown, audit)
                        alertRoutes(alerts, lockdown, audit)
                    }
                }
            }
        }
        lockdown.turnOffVerified(Actor.SYSTEM)
        pi.sectors(0)
        sd.observe()
        pi.sectors(1_000)
        sd.observe()
        test()
    }

    private suspend fun ApplicationTestBuilder.call(method: HttpMethod, path: String, body: String? = null): HttpResponse =
        client.request("/api$path") {
            this.method = method
            viaTailscale()
            session(me)
            if (body != null) {
                header("Content-Type", "application/json")
                setBody(body)
            }
        }

    private suspend fun ApplicationTestBuilder.read(path: String) = call(HttpMethod.Get, path).bodyAsText()

    @Test
    fun `settings change one by one and are audited`() = app {
        assertEquals("""{"siteName":"Athena","theme":"amethyst","pricePerKwh":0.15}""", read("/settings"))
        val response = call(HttpMethod.Patch, "/settings", """{"theme":"olive"}""")
        assertEquals("""{"siteName":"Athena","theme":"olive","pricePerKwh":0.15}""", response.bodyAsText())
        assertEquals(mapOf("site.theme" to "olive"), audit.entries.single().detail)
        assertEquals(me.principal.userId, audit.entries.single().actor.userId)

        assertEquals(HttpStatusCode.OK, call(HttpMethod.Patch, "/settings", """{"theme":"olive"}""").status)
        assertEquals(1, audit.entries.size, "nothing changed, nothing to audit")
    }

    @Test
    fun `settings refuse unknown fields, wrong types and wrong values`() = app {
        for (body in listOf("""{"lockdown":"false"}""", """{"theme":"olive","sd.unit":"GB"}""", """{"pricePerKwh":"free"}""", """{"pricePerKwh":1e999}""", """{"pricePerKwh":-1}""", """{"theme":"neon"}""", """{"siteName":""}""", "{}", "[]")) {
            assertEquals(HttpStatusCode.BadRequest, call(HttpMethod.Patch, "/settings", body).status, body)
        }
        assertEquals("""{"siteName":"Athena","theme":"amethyst","pricePerKwh":0.15}""", read("/settings"))
        assertEquals(0, audit.entries.size)
    }

    @Test
    fun `the SD card can be rated, reset and undone`() = app {
        assertContains(read("/sd"), "\"writable\":true,\"writtenBytes\":512000,")
        val rated = call(HttpMethod.Put, "/sd/endurance", """{"rated":600,"unit":"GB"}""").bodyAsText()
        assertContains(rated, "\"rated\":600.0,\"unit\":\"GB\"")
        for (body in listOf("""{"rated":0,"unit":"TB"}""", """{"rated":15,"unit":"PB"}""", """{"rated":15}""")) {
            assertEquals(HttpStatusCode.BadRequest, call(HttpMethod.Put, "/sd/endurance", body).status, body)
        }

        val reset = call(HttpMethod.Post, "/sd/reset").bodyAsText()
        assertContains(reset, "\"writtenBytes\":0,")
        assertContains(reset, "\"undoUntil\":${clock.millis() + 300_000}")
        assertEquals(HttpStatusCode.Conflict, call(HttpMethod.Post, "/sd/reset").status)
        assertContains(call(HttpMethod.Post, "/sd/reset/undo").bodyAsText(), "\"writtenBytes\":512000,")
        assertEquals(HttpStatusCode.Conflict, call(HttpMethod.Post, "/sd/reset/undo").status)
        assertEquals(listOf(AuditType.SD_ENDURANCE_CHANGED, AuditType.SD_RESET, AuditType.SD_RESET_UNDONE), audit.types())
    }

    @Test
    fun `events can be dismissed once, live alerts not at all`() = app {
        alerts.raise("unfamiliar_sign_in", "s1", AlertLevel.CRIT, "Sign-in from an unfamiliar place", "Review your devices.")
        alerts.openLive(AlertKey("pihole_paused", ""), AlertText(AlertLevel.WARN, "Pi-hole is paused", "Ads are getting through.", "hole"))
        val list = read("/alerts")
        assertContains(list, """{"title":"Sign-in from an unfamiliar place","id":1,"rule":"unfamiliar_sign_in","level":"crit","detail":"Review your devices.","live":false,"canDismiss":true""")
        assertContains(list, """"level":"warn","detail":"Ads are getting through.","node":"hole","live":true,"canDismiss":false""")

        assertEquals(HttpStatusCode.OK, call(HttpMethod.Post, "/alerts/1/dismiss").status)
        assertEquals(HttpStatusCode.NotFound, call(HttpMethod.Post, "/alerts/1/dismiss").status)
        val live = call(HttpMethod.Post, "/alerts/2/dismiss")
        assertEquals(HttpStatusCode.Conflict, live.status)
        assertContains(live.bodyAsText(), "alert_is_live")
        assertEquals(HttpStatusCode.NotFound, call(HttpMethod.Post, "/alerts/x/dismiss").status)
        assertEquals(listOf(AuditType.ALERT_DISMISSED), audit.types())
    }

    @Test
    fun `Lockdown refuses every change and shows only what is on its list`() = app {
        alerts.raise("unfamiliar_sign_in", "s1", AlertLevel.CRIT, "Sign-in from an unfamiliar place", "Review your devices.")
        lockdown.turnOn(Actor.SYSTEM, "test")
        for ((method, path, body) in listOf(
            Triple(HttpMethod.Patch, "/settings", """{"theme":"olive"}"""),
            Triple(HttpMethod.Put, "/sd/endurance", """{"rated":600,"unit":"GB"}"""),
            Triple(HttpMethod.Post, "/sd/reset", null),
            Triple(HttpMethod.Post, "/sd/reset/undo", null),
            Triple(HttpMethod.Post, "/alerts/1/dismiss", null),
        )) {
            assertEquals(HttpStatusCode.Locked, call(method, path, body).status, path)
        }
        assertEquals("""{"siteName":"Athena","theme":"amethyst"}""", read("/settings"))
        assertEquals("""{"lockdown":true,"writable":true}""", read("/sd"))
        assertEquals("""{"lockdown":true,"alerts":[{"title":"Sign-in from an unfamiliar place"}]}""", read("/alerts"))
        assertEquals(0, audit.entries.size)
    }

    @Test
    fun `a change without the CSRF token is refused`() = app {
        val response = client.request("/api/sd/reset") {
            method = HttpMethod.Post
            viaTailscale()
            header("Cookie", "__Host-athena_sid=${me.token}")
        }
        assertEquals(HttpStatusCode.Forbidden, response.status)
        assertContains(read("/sd"), "\"writtenBytes\":512000,")
    }
}
