package com.athena.server.routes

import com.athena.server.models.Actor
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.services.ConnectorHealth
import com.athena.server.services.ConnectorStatus
import com.athena.server.services.ConnectorStatusSource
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
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.request
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.routing.Route
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals

/** What the connector route tests share: the real plugins and Lockdown, and a signed-in owner. */
class ConnectorRouteSetup : AutoCloseable {
    val clock = MutableClock()
    val audit = RecordingAudit()
    val notifier = RecordingNotifier()
    private val db = Database.inMemory()
    val lockdown = LockdownService(SettingsRepository(db, clock), RecordingAudit(), RecordingNotifier())
    val sessions = FakeSessions(clock)
    val owner = sessions.signIn()

    init {
        runBlocking { lockdown.turnOffVerified(Actor.SYSTEM) }
    }

    fun test(routes: Route.() -> Unit, block: suspend ApplicationTestBuilder.() -> Unit) = testApplication {
        application {
            installTestPlugins(testConfig(), sessions)
            routing { route("/api") { signedIn(routes) } }
        }
        block()
    }

    /** A request from the owner's browser over Tailscale. */
    suspend fun ApplicationTestBuilder.call(
        method: HttpMethod, path: String, json: String? = null, extra: HttpRequestBuilder.() -> Unit = { session(owner) },
    ): HttpResponse = client.request("/api$path") {
        this.method = method
        viaTailscale()
        extra()
        if (json != null) {
            contentType(ContentType.Application.Json)
            setBody(json)
        }
    }

    override fun close() = db.close()
}

suspend fun HttpResponse.json(): JsonObject = Json.parseToJsonElement(bodyAsText()).jsonObject

class ConnectorRoutesTest {
    private val setup = ConnectorRouteSetup()

    @AfterTest
    fun close() = setup.close()

    private val connectors = object : ConnectorStatusSource {
        override fun statuses() = listOf(
            ConnectorStatus("pihole", "Pi-hole", ConnectorHealth.AUTH_FAILED, "Pi-hole refused the password.", 5000),
            ConnectorStatus("ntfy", "Phone alerts", ConnectorHealth.DISABLED, null, null),
        )
    }

    private fun test(block: suspend ApplicationTestBuilder.() -> Unit) = setup.test({ connectorRoutes(connectors, setup.lockdown) }, block)

    @Test
    fun `lists every status, and only the names in Lockdown`() = test {
        with(setup) {
            assertEquals(
                """{"lockdown":false,"connectors":[{"id":"pihole","label":"Pi-hole","health":"auth_failed","detail":"Pi-hole refused the password.",""" +
                    """"checkedAt":5000},{"id":"ntfy","label":"Phone alerts","health":"disabled"}]}""",
                call(HttpMethod.Get, "/connectors").bodyAsText(),
            )
            lockdown.turnOn(Actor.SYSTEM, "test")
            assertEquals(
                """{"lockdown":true,"connectors":[{"id":"pihole","label":"Pi-hole"},{"id":"ntfy","label":"Phone alerts"}]}""",
                call(HttpMethod.Get, "/connectors").bodyAsText(),
            )
            assertEquals(HttpStatusCode.Unauthorized, call(HttpMethod.Get, "/connectors") {}.status)
        }
    }
}
