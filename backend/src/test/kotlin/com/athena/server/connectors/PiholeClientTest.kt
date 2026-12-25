package com.athena.server.connectors

import com.athena.server.plugins.ApiException
import com.athena.server.services.ConnectorHealth
import com.athena.server.services.PiholePoint
import com.athena.server.testing.MutableClock
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

class PiholeClientTest {
    private val clock = MutableClock()
    private val pihole = FakePihole()

    @AfterTest
    fun stop() = pihole.close()

    private fun client(password: String = "app-password", server: FakePihole = pihole) = PiholeClient(server.config(password), HttpFetcher(), clock)

    private fun PiholeClient.health() = statuses().single().health

    @Test
    fun `reads the state and the last day with one session, sent only in a header`() = runBlocking {
        val c = client()
        repeat(5) { c.refresh() }
        val s = assertNotNull(c.current())
        assertEquals(true, s.blocking)
        assertNull(s.resumesAt)
        assertEquals(7497, s.queries24h)
        assertEquals(3465, s.blocked24h)
        assertEquals(listOf(PiholePoint(1_798_000_000_000, 40, 10), PiholePoint(1_798_000_600_000, 50, 20)), s.series, "oldest first")
        assertEquals(ConnectorHealth.OK, c.health())
        assertEquals(1, pihole.signIns)
        val sid = pihole.sessions.single()
        assertTrue(pihole.requests.none { sid in it.uri.toString() || "app-password" in it.uri.toString() || it.uri.query != null })
        assertTrue(pihole.requests.drop(1).all { it.header("X-FTL-SID") == sid })
    }

    @Test
    fun `an expired session is renewed once, and the request still succeeds`() = runBlocking {
        val c = client()
        c.refresh()
        pihole.sessions.clear()
        assertEquals(false, c.setBlocking(false).blocking)
        assertEquals("disabled", pihole.blocking)
        assertEquals(2, pihole.signIns)
    }

    @Test
    fun `requests at the same time share one sign-in`() = runBlocking {
        val c = client()
        List(8) { async(Dispatchers.Default) { c.refresh() } }.awaitAll()
        assertEquals(1, pihole.signIns)
        assertEquals(1, pihole.sessions.size)
    }

    @Test
    fun `a wrong password is tried less and less often`() = runBlocking {
        val c = client("wrong")
        repeat(10) { c.refresh() }
        assertEquals(1, pihole.signIns)
        assertEquals(ConnectorHealth.AUTH_FAILED, c.health())
        assertNull(assertNotNull(c.current()).blocking)
        val e = assertFailsWith<ApiException> { c.setBlocking(false) }
        assertEquals(HttpStatusCode.BadGateway, e.status)
        assertFalse("wrong" in e.message)
        assertEquals(1, pihole.signIns, "the back-off covers actions too")

        // A poll every 10 seconds for 2 hours: 30 s, 1, 2, 4, 8, 16 min, then every 30 min.
        repeat(720) { clock.advance(10.seconds); c.refresh() }
        assertTrue(pihole.signIns in 8..11, "was ${pihole.signIns}")
    }

    @Test
    fun `sessions that are refused right away don't use up the seats`() = runBlocking {
        pihole.forgetful = true
        val c = client()
        repeat(720) { clock.advance(10.seconds); c.refresh() }
        assertTrue(pihole.signIns <= 11, "was ${pihole.signIns}")
        assertEquals(ConnectorHealth.AUTH_FAILED, c.health())
        pihole.forgetful = false
        clock.advance(30.minutes)
        c.refresh()
        assertEquals(ConnectorHealth.OK, c.health())
    }

    @Test
    fun `an answer that isn't there makes everything unknown, and it recovers by itself`() = runBlocking {
        val c = client()
        c.refresh()
        pihole.down = true
        clock.advance(30.seconds)
        c.refresh()
        val s = assertNotNull(c.current())
        assertNull(s.blocking)
        assertNull(s.queries24h)
        assertEquals(clock.millis(), s.checkedAt)
        assertEquals(ConnectorHealth.DOWN, c.health())
        pihole.down = false
        c.refresh()
        assertEquals(true, c.current()?.blocking)
        assertEquals(1, pihole.signIns, "the session was still good")
    }

    @Test
    fun `a pause has an end, and turning blocking on ends it`() = runBlocking {
        val c = client()
        val paused = c.setBlocking(false, 300)
        assertEquals(false, paused.blocking)
        assertEquals(clock.millis() + 300_000, paused.resumesAt)
        assertEquals(300.0, pihole.timer)
        val on = c.setBlocking(true)
        assertEquals(true, on.blocking)
        assertNull(on.resumesAt)
        // An explicit null: leaving the timer out isn't documented to end a pause.
        assertEquals("""{"blocking":true,"timer":null}""", pihole.requests.last { it.method == "POST" }.body)
    }

    @Test
    fun `a duration out of bounds, or with blocking on, never reaches Pi-hole`() = runBlocking {
        val c = client()
        for ((enabled, seconds) in listOf(false to 9L, false to 0L, false to -5L, false to 86_401L, false to Long.MAX_VALUE, true to 60L)) {
            assertEquals(HttpStatusCode.BadRequest, assertFailsWith<ApiException> { c.setBlocking(enabled, seconds) }.status)
        }
        assertEquals(0, pihole.requests.size)
        c.setBlocking(false, 86_400)
        assertEquals("disabled", pihole.blocking)
    }

    @Test
    fun `a slow refresh that read the old state doesn't undo a change`() = runBlocking {
        val c = client()
        c.refresh()
        val answered = CountDownLatch(1)
        val release = CountDownLatch(1)
        pihole.after = { r ->
            if (r.path == "/api/stats/summary") {
                pihole.after = {}
                answered.countDown()
                release.await(5, TimeUnit.SECONDS)
            }
        }
        val slow = async(Dispatchers.Default) { c.refresh() }
        assertTrue(answered.await(5, TimeUnit.SECONDS))
        val change = async(Dispatchers.Default) { c.setBlocking(false) }
        release.countDown()
        change.await()
        slow.await()
        assertEquals(false, c.current()?.blocking)
    }

    @Test
    fun `a change that worked is reported even when reading back fails`() = runBlocking {
        val c = client()
        c.refresh()
        pihole.after = { r -> if (r.method == "POST") pihole.down = true }
        val s = c.setBlocking(false, 60)
        assertEquals(false, s.blocking)
        assertEquals(clock.millis() + 60_000, s.resumesAt)
    }

    @Test
    fun `a dead DNS server and missing numbers are told apart from being down`() = runBlocking {
        val c = client()
        pihole.blocking = "failed"
        c.refresh()
        assertNull(c.current()?.blocking)
        assertEquals(ConnectorHealth.DEGRADED, c.health())
        pihole.blocking = "enabled"
        pihole.numbersBroken = true
        c.refresh()
        assertEquals(true, c.current()?.blocking)
        assertNull(c.current()?.queries24h)
        assertEquals(ConnectorHealth.DEGRADED, c.health())
    }

    @Test
    fun `absurd history is cut down and cleaned up`() = runBlocking {
        val points = (0 until 2000).joinToString(",") { """{"timestamp":${1_798_000_000 + it * 600L},"total":10,"blocked":99}""" }
        pihole.history = """{"history":[{"timestamp":1e300,"total":1},{"timestamp":"x"},7,null,{"timestamp":1798000000,"total":-4},$points]}"""
        val c = client()
        c.refresh()
        val series = assertNotNull(c.current()).series
        assertEquals(300, series.size)
        assertTrue(series.all { it.blocked <= it.total }, "never more blocked than asked")
    }

    @Test
    fun `closing signs out and sends nothing more`() = runBlocking {
        val c = client()
        c.refresh()
        c.close()
        assertEquals(0, pihole.sessions.size)
        val sent = pihole.requests.size
        c.refresh()
        assertFailsWith<ApiException> { c.setBlocking(false) }
        c.close()
        assertEquals(sent, pihole.requests.size)
    }

    @Test
    fun `a Pi-hole without a password works without a session`() = runBlocking {
        FakePihole(password = null).use { open ->
            val c = client(server = open)
            repeat(3) { c.refresh() }
            assertEquals(true, c.current()?.blocking)
            assertEquals(1, open.signIns)
            c.close()
        }
    }

    @Test
    fun `a session id that could break a header is refused`() = runBlocking {
        Loopback { Loopback.Answer(200, """{"session":{"valid":true,"sid":"abc\r\nX-Evil: 1"}}""") }.use { evil ->
            val config = com.athena.server.config.PiholeConfig(evil.url(), com.athena.server.config.SecretString("pw"))
            val c = PiholeClient(config, HttpFetcher(), clock)
            c.refresh()
            assertEquals(ConnectorHealth.DOWN, c.health())
            assertEquals(1, evil.requests.size)
        }
    }

    @Test
    fun `without a Pi-hole there is nothing to change`() = runBlocking {
        val c = PiholeClient(null, HttpFetcher(), clock)
        c.refresh()
        assertNull(c.current())
        assertEquals(ConnectorHealth.DISABLED, c.health())
        assertEquals("not_configured", assertFailsWith<ApiException> { c.setBlocking(false) }.code)
        c.close()
    }
}
