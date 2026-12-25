package com.athena.server.routes

import com.athena.server.config.ManagedService
import com.athena.server.config.ServiceVerb
import com.athena.server.connectors.ServicePoller
import com.athena.server.models.Actor
import com.athena.server.services.AuditType
import com.athena.server.services.ServiceControl
import com.athena.server.testing.FakeServiceControl
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.ApplicationTestBuilder
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.time.Duration.Companion.seconds

class ServiceRoutesTest {
    private val setup = ConnectorRouteSetup()
    private val control = FakeServiceControl(setOf("gmail-mcp.service", "sshd.service"))
    private val mail = ManagedService("mail-mcp", "gmail-mcp.service", "Mail MCP", setOf(ServiceVerb.START, ServiceVerb.STOP))
    private val poller = ServicePoller(listOf(mail), control, setup.clock)

    @AfterTest
    fun close() = setup.close()

    private fun test(block: suspend ApplicationTestBuilder.() -> Unit) =
        setup.test({ serviceRoutes(poller, setup.lockdown, setup.audit) }, block)

    private suspend fun ApplicationTestBuilder.post(path: String) = with(setup) { call(HttpMethod.Post, path) }

    @Test
    fun `a stop is done, audited and answers with the new state`() = test {
        val r = post("/services/mail-mcp/stop")
        assertEquals("""{"id":"mail-mcp","label":"Mail MCP","active":false,"checkedAt":${setup.clock.millis()}}""", r.bodyAsText())
        val entry = setup.audit.entries.single()
        assertEquals(AuditType.SERVICE_ACTION, entry.type)
        assertEquals(mapOf("service" to "mail-mcp", "action" to "stop", "result" to "done"), entry.detail)
    }

    @Test
    fun `a unit name, an unknown id or an unknown verb is not found and reaches neither systemd nor the audit log`() = test {
        val paths = listOf(
            "/services/gmail-mcp.service/stop", "/services/sshd.service/stop", "/services/sshd/stop", "/services/mail-mcp/kill",
            "/services/mail-mcp/STOP", "/services/mail-mcp/is-active", "/services/..%2Fsshd/stop", "/services/--now/stop",
        )
        for (path in paths) assertEquals(HttpStatusCode.NotFound, post(path).status, path)
        assertEquals(0, control.calls.size)
        assertEquals(0, setup.audit.entries.size)
    }

    @Test
    fun `a verb that isn't turned on is refused and audited`() = test {
        assertEquals(HttpStatusCode.Forbidden, post("/services/mail-mcp/restart").status)
        assertEquals(0, control.calls.size)
        assertEquals("forbidden", setup.audit.entries.single().detail["result"])
    }

    @Test
    fun `a failed stop never reads as done`() = test {
        control.failStop = true
        val r = post("/services/mail-mcp/stop")
        assertEquals(HttpStatusCode.BadGateway, r.status)
        assertFalse("gmail-mcp.service" in r.bodyAsText(), "the unit stays private")
        assertEquals("upstream_failed", setup.audit.entries.single().detail["result"])
    }

    @Test
    fun `hanging up half-way doesn't keep an action out of the audit log`() {
        val started = CompletableDeferred<Unit>()
        val finish = CompletableDeferred<Unit>()
        val slow = object : ServiceControl by control {
            override suspend fun stop(unit: String): Boolean {
                started.complete(Unit)
                finish.await()
                return control.stop(unit)
            }
        }
        setup.test({ serviceRoutes(ServicePoller(listOf(mail), slow, setup.clock), setup.lockdown, setup.audit) }) {
            val scope = CoroutineScope(Dispatchers.Default)
            val request = scope.launch { post("/services/mail-mcp/stop") }
            started.await()
            request.cancelAndJoin()
            finish.complete(Unit)
            withTimeout(5.seconds) { while (setup.audit.entries.isEmpty()) delay(1) }
            assertEquals("done", setup.audit.entries.single().detail["result"])
        }
    }

    @Test
    fun `Lockdown refuses every action`() = test {
        setup.lockdown.turnOn(Actor.SYSTEM, "test")
        assertEquals(HttpStatusCode.Locked, post("/services/mail-mcp/stop").status)
        assertEquals(0, control.calls.size)
    }
}
