package com.athena.server.routes

import com.athena.server.models.Actor
import com.athena.server.plugins.Errors
import com.athena.server.plugins.SESSION_COOKIE
import com.athena.server.services.AuditType
import com.athena.server.services.PcMonitor
import com.athena.server.services.PcPowerState
import com.athena.server.services.PcSnapshot
import com.athena.server.testing.viaTunnel
import io.ktor.client.request.cookie
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.ApplicationTestBuilder
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes

class PcRoutesTest {
    private val setup = ConnectorRouteSetup()

    @AfterTest
    fun close() = setup.close()

    private class FakePc(override val configured: Boolean = true) : PcMonitor {
        var broken = false
        var wakes = 0
        var now = PcSnapshot(PcPowerState.AWAKE, 151.26, true, 60.0, 20.04, 50.0, 41.0, true, true, true, 1000, 2000)
        override fun current() = now
        override suspend fun wake(actor: Actor): PcSnapshot {
            if (broken) throw Errors.unavailable("The Pi couldn't send the wake packet.")
            wakes++
            now = now.copy(state = PcPowerState.WAKING, watts = null)
            return now
        }
    }

    private val pc = FakePc()

    private fun test(pc: PcMonitor = this.pc, block: suspend ApplicationTestBuilder.() -> Unit) =
        setup.test({ pcRoutes(pc, "192.168.1.20", setup.lockdown, setup.audit, setup.notifier, setup.clock) }, block)

    @Test
    fun `the PC's readings, rounded`() = test {
        with(setup) {
            val r = call(HttpMethod.Get, "/pc")
            assertEquals(HttpStatusCode.OK, r.status)
            assertEquals(
                """{"lockdown":false,"state":"awake","stateSince":1000,"watts":151.3,"wattsEstimated":true,"cpuWatts":60.0,"gpuWatts":20.0,""" +
                    """"cpuTempC":50.0,"gpuTempC":41.0,"sunshineUp":true,"lhmUp":true,"streaming":true,"address":"192.168.1.20","checkedAt":2000}""",
                r.bodyAsText(),
            )
        }
    }

    @Test
    fun `Lockdown leaves only the state and refuses a wake`() = test {
        with(setup) {
            lockdown.turnOn(Actor.SYSTEM, "test")
            assertEquals("""{"lockdown":true,"state":"awake"}""", call(HttpMethod.Get, "/pc").bodyAsText())
            assertEquals(HttpStatusCode.Locked, call(HttpMethod.Post, "/pc/wake").status)
            assertEquals(0, pc.wakes)
        }
    }

    @Test
    fun `a wake is audited, tells the phone and answers with the new state`() = test {
        with(setup) {
            val r = call(HttpMethod.Post, "/pc/wake")
            assertEquals("waking", r.json()["state"].toString().trim('"'))
            val entry = audit.entries.single()
            assertEquals(AuditType.PC_WAKE, entry.type)
            assertEquals(owner.principal.userId, entry.actor.userId)
            assertEquals(1, notifier.sent.size)
            assertFalse("100.100" in notifier.sent.single().run { title + message }, "no address in a phone alert")
            assertEquals(HttpStatusCode.OK, call(HttpMethod.Post, "/pc/wake").status)
            assertEquals(1, notifier.sent.size, "the phone is told once in ten minutes")
            assertEquals(2, audit.entries.size, "every wake is in the audit log")
            clock.advance(10.minutes)
            call(HttpMethod.Post, "/pc/wake")
            assertEquals(2, notifier.sent.size)
        }
    }

    @Test
    fun `a wake needs a session, its CSRF token and stays under three a minute`() = test {
        with(setup) {
            assertEquals(HttpStatusCode.Unauthorized, call(HttpMethod.Post, "/pc/wake") {}.status)
            assertEquals(HttpStatusCode.Forbidden, call(HttpMethod.Post, "/pc/wake") { cookie(SESSION_COOKIE, owner.token) }.status)
            assertEquals(HttpStatusCode.MethodNotAllowed, call(HttpMethod.Get, "/pc/wake").status)
            assertEquals(0, pc.wakes)
            val codes = List(5) { call(HttpMethod.Post, "/pc/wake").status }
            assertEquals(HttpStatusCode.TooManyRequests, codes.last())
            assertEquals(codes.count { it == HttpStatusCode.OK }, pc.wakes)
            assertTrue(pc.wakes in 1..3)
        }
    }

    @Test
    fun `a session from Tailscale is no good through the tunnel`() = test {
        with(setup) {
            val r = call(HttpMethod.Get, "/pc") {
                headers.clear()
                viaTunnel()
                cookie(SESSION_COOKIE, owner.token)
            }
            assertEquals(HttpStatusCode.Unauthorized, r.status)
        }
    }

    @Test
    fun `a wake that can't be sent is audited as failed, without a phone alert`() = test {
        with(setup) {
            pc.broken = true
            assertEquals(HttpStatusCode.ServiceUnavailable, call(HttpMethod.Post, "/pc/wake").status)
            assertEquals(mapOf("result" to "unavailable"), audit.entries.single().detail)
            assertEquals(0, notifier.sent.size)
        }
    }

    @Test
    fun `without a PC the state is empty and a wake isn't set up`() = test(FakePc(configured = false)) {
        with(setup) {
            assertEquals("""{"lockdown":false}""", call(HttpMethod.Get, "/pc").bodyAsText())
            assertEquals(HttpStatusCode.ServiceUnavailable, call(HttpMethod.Post, "/pc/wake").status)
            assertEquals(0, audit.entries.size)
        }
    }
}
