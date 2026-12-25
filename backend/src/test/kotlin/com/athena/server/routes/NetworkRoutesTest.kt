package com.athena.server.routes

import com.athena.server.connectors.FakePihole
import com.athena.server.connectors.HttpFetcher
import com.athena.server.connectors.PiholeClient
import com.athena.server.models.Actor
import com.athena.server.services.AuditType
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.ApplicationTestBuilder
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

class NetworkRoutesTest {
    private val setup = ConnectorRouteSetup()
    private val pihole = FakePihole()
    private val connector = PiholeClient(pihole.config(), HttpFetcher(), setup.clock)

    @AfterTest
    fun close() {
        pihole.close()
        setup.close()
    }

    private fun test(connector: PiholeClient = this.connector, block: suspend ApplicationTestBuilder.() -> Unit) =
        setup.test({ networkRoutes(connector, setup.lockdown, setup.audit) }, block)

    private suspend fun ApplicationTestBuilder.put(body: String) = with(setup) { call(HttpMethod.Put, "/pihole/blocking", body) }
    private suspend fun ApplicationTestBuilder.read() = with(setup) { call(HttpMethod.Get, "/network") }

    @Test
    fun `reading never waits for Pi-hole`() = test {
        assertEquals("""{"lockdown":false,"configured":true,"series":[]}""", read().bodyAsText())
        assertEquals(0, pihole.requests.size)
    }

    @Test
    fun `a pause is sent, audited and shown right away`() = test {
        val r = put("""{"enabled":false,"durationSeconds":300}""")
        assertEquals(HttpStatusCode.OK, r.status)
        val body = r.json()
        assertEquals("false", body.getValue("blocking").jsonPrimitive.content)
        assertEquals(setup.clock.millis() + 300_000, body.getValue("resumesAt").jsonPrimitive.long)
        assertEquals(2, body.getValue("series").jsonArray.size)
        assertEquals("disabled", pihole.blocking)
        val entry = setup.audit.entries.single()
        assertEquals(AuditType.PIHOLE_CHANGED, entry.type)
        assertEquals(mapOf("blocking" to "off", "seconds" to "300", "result" to "done"), entry.detail)
    }

    @Test
    fun `Lockdown shows only whether it blocks, and refuses a change`() = test {
        connector.refresh()
        setup.lockdown.turnOn(Actor.SYSTEM, "test")
        assertEquals("""{"lockdown":true,"blocking":true}""", read().bodyAsText())
        assertEquals(HttpStatusCode.Locked, put("""{"enabled":false}""").status)
        assertEquals("enabled", pihole.blocking)
    }

    @Test
    fun `bad requests change nothing and aren't in the audit log`() = test {
        val bad = listOf(
            """{"enabled":false,"durationSeconds":5}""",
            """{"enabled":false,"durationSeconds":86401}""",
            """{"enabled":true,"durationSeconds":60}""",
            """{"enabled":"no"}""",
            """{"enabled":false,"durationSeconds":1.5}""",
            """{"enabled":false,"timer":60}""",
            """{"durationSeconds":60}""",
            """[]""",
        )
        for (body in bad) assertEquals(HttpStatusCode.BadRequest, put(body).status, body)
        assertEquals("enabled", pihole.blocking)
        assertEquals(0, pihole.requests.size)
        assertEquals(0, setup.audit.entries.size)
    }

    @Test
    fun `a failure is audited and doesn't say why in detail`() = test {
        pihole.down = true
        val r = put("""{"enabled":false}""")
        assertEquals(HttpStatusCode.BadGateway, r.status)
        assertFalse("127.0.0.1" in r.bodyAsText())
        assertEquals("upstream_failed", setup.audit.entries.single().detail["result"])
    }

    @Test
    fun `without a Pi-hole a change isn't set up`() = test(PiholeClient(null, HttpFetcher(), setup.clock)) {
        assertEquals(HttpStatusCode.ServiceUnavailable, put("""{"enabled":false}""").status)
        assertEquals("""{"lockdown":false,"configured":false,"series":[]}""", read().bodyAsText())
    }
}
