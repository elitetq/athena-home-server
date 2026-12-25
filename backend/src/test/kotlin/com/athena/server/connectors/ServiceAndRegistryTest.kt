package com.athena.server.connectors

import com.athena.server.config.ManagedService
import com.athena.server.config.ServiceVerb
import com.athena.server.config.SystemConfig
import com.athena.server.plugins.ApiException
import com.athena.server.services.ConnectorHealth
import com.athena.server.services.ConnectorStatus
import com.athena.server.services.ConnectorStatusSource
import com.athena.server.services.ServiceControl
import com.athena.server.testing.FakeServiceControl
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAlerts
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.time.Duration.Companion.minutes

class ServiceAndRegistryTest {
    private val clock = MutableClock()
    private val mail = ManagedService("mail-mcp", "gmail-mcp.service", "Mail MCP", setOf(ServiceVerb.START, ServiceVerb.STOP))
    private val other = ManagedService("other", "other.service", "Other", setOf(ServiceVerb.RESTART))

    // ----- services

    @Test
    fun `only configured ids and their own verbs get through`() = runBlocking {
        val control = FakeServiceControl(setOf("gmail-mcp.service"))
        val poller = ServicePoller(listOf(mail, other), control, clock)
        assertEquals(false, poller.act("mail-mcp", ServiceVerb.STOP).active)
        assertEquals(true, poller.act("mail-mcp", ServiceVerb.START).active)
        for (id in listOf("gmail-mcp.service", "sshd", "", "MAIL-MCP", "../other")) {
            assertEquals(HttpStatusCode.NotFound, assertFailsWith<ApiException> { poller.act(id, ServiceVerb.STOP) }.status, id)
        }
        assertEquals(HttpStatusCode.Forbidden, assertFailsWith<ApiException> { poller.act("mail-mcp", ServiceVerb.RESTART) }.status)
        assertEquals(HttpStatusCode.Forbidden, assertFailsWith<ApiException> { poller.act("other", ServiceVerb.STOP) }.status)
        assertEquals(listOf("stop gmail-mcp.service", "start gmail-mcp.service"), control.calls)
    }

    @Test
    fun `an action that fails is an error, and the real state still shows`() = runBlocking {
        val control = FakeServiceControl(setOf("gmail-mcp.service")).apply { failStop = true }
        val poller = ServicePoller(listOf(mail), control, clock)
        assertEquals(HttpStatusCode.BadGateway, assertFailsWith<ApiException> { poller.act("mail-mcp", ServiceVerb.STOP) }.status)
        assertEquals(true, poller.current().single().active)
    }

    @Test
    fun `a second action waits for nobody, it is refused while the first one runs`() = runBlocking {
        val started = CompletableDeferred<Unit>()
        val finish = CompletableDeferred<Unit>()
        val fake = FakeServiceControl()
        val slow = object : ServiceControl by fake {
            override suspend fun start(unit: String): Boolean {
                started.complete(Unit)
                finish.await()
                return fake.start(unit)
            }
        }
        val poller = ServicePoller(listOf(mail, other), slow, clock)
        val first = async { poller.act("mail-mcp", ServiceVerb.START) }
        started.await()
        assertEquals("service_busy", assertFailsWith<ApiException> { poller.act("mail-mcp", ServiceVerb.STOP) }.code)
        assertEquals(true, poller.act("other", ServiceVerb.RESTART).active, "other services aren't held up")
        finish.complete(Unit)
        assertEquals(true, first.await().active)
        assertEquals(false, poller.act("mail-mcp", ServiceVerb.STOP).active, "free again")
    }

    @Test
    fun `states are unknown until checked, and systemd being gone shows`() = runBlocking {
        val silent = object : ServiceControl by FakeServiceControl() {
            override suspend fun isActive(unit: String): Boolean? = if (unit == "other.service") null else true
        }
        val poller = ServicePoller(listOf(mail, other), silent, clock)
        assertEquals(listOf(null, null), poller.current().map { it.active })
        assertEquals(ConnectorHealth.DEGRADED, poller.statuses().single().health)
        poller.poll()
        assertEquals(listOf(true, null), poller.current().map { it.active })
        assertEquals("Can't read: Other.", poller.statuses().single().detail)
        val gone = ServicePoller(listOf(other), silent, clock)
        gone.poll()
        assertEquals(ConnectorHealth.DOWN, gone.statuses().single().health)
    }

    // ----- heartbeat

    @Test
    fun `a ping is only sent while the server is healthy`() = runBlocking {
        var healthy: suspend () -> Boolean = { true }
        Loopback { Loopback.Answer(200, "OK") }.use { server ->
            val beat = Heartbeat(server.url("/ping/secret-id"), HttpFetcher(), clock) { healthy() }
            beat.beat()
            assertEquals(listOf("GET"), server.requests.map { it.method })
            assertEquals(ConnectorHealth.OK, beat.statuses().single().health)
            healthy = { false }
            beat.beat()
            healthy = { error("the database is gone") }
            beat.beat()
            assertEquals(1, server.requests.size)
            assertEquals(ConnectorHealth.DOWN, beat.statuses().single().health)
        }
    }

    @Test
    fun `a ping that isn't accepted shows, without the secret address`() = runBlocking {
        Loopback { Loopback.Answer(404) }.use { server ->
            val beat = Heartbeat(server.url("/ping/secret-id"), HttpFetcher(), clock) { true }
            beat.beat()
            val s = beat.statuses().single()
            assertEquals(ConnectorHealth.DOWN, s.health)
            assertFalse("secret-id" in s.toString())
        }
    }

    // ----- the registry

    private fun nothingSetUp(): ConnectorRegistry {
        val http = HttpFetcher()
        val nowhere = Path.of("/nonexistent")
        val system = SystemConfig("mmcblk0", null, null, nowhere, nowhere, nowhere, nowhere, nowhere, null)
        return ConnectorRegistry(
            listOf(
                Heartbeat(null, http, clock) { true },
                PiSystemMonitor(system, ProcessRunner(), clock),
                ServicePoller(emptyList(), FakeServiceControl(), clock),
                NtfyNotifier(null, http, clock),
                PiholeClient(null, http, clock),
                PcMonitorService(null, null, null, clock, RecordingAlerts()),
            ),
            clock,
        )
    }

    @Test
    fun `every connector in the design is listed, in order, even when nothing is set up`() {
        val all = nothingSetUp().statuses()
        assertEquals(listOf("wol", "lhm", "sunshine", "moonlight-web", "pihole", "ntfy", "services", "system", "heartbeat"), all.map { it.id })
        assertEquals(all.size, all.map { it.label }.toSet().size)
        assertEquals(setOf(ConnectorHealth.DISABLED), all.filter { it.id != "system" }.map { it.health }.toSet())
    }

    @Test
    fun `an ok that hasn't been renewed isn't trusted, unless it is only checked when used`() = runBlocking {
        val now = clock.millis()
        val source = object : ConnectorStatusSource {
            override fun statuses() = listOf("pihole", "ntfy").map { ConnectorStatus(it, it, ConnectorHealth.OK, null, now) }
        }
        val registry = ConnectorRegistry(listOf(source), clock)
        clock.advance(11.minutes)
        assertEquals(listOf(ConnectorHealth.OK, ConnectorHealth.OK), registry.statuses().map { it.health })
        clock.advance(2.minutes)
        assertEquals(listOf(ConnectorHealth.DEGRADED, ConnectorHealth.OK), registry.statuses().map { it.health })
    }
}
