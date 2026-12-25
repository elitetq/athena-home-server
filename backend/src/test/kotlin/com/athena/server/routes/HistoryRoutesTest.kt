package com.athena.server.routes

import com.athena.server.metrics.FakePc
import com.athena.server.metrics.FakePi
import com.athena.server.metrics.HistoryService
import com.athena.server.metrics.MetricBucket
import com.athena.server.metrics.MetricsRepository
import com.athena.server.metrics.MetricsSampler
import com.athena.server.metrics.QUARTER_MS
import com.athena.server.metrics.SettingsService
import com.athena.server.metrics.Stat
import com.athena.server.metrics.StorageHealth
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
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.runBlocking
import java.time.ZoneId
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class HistoryRoutesTest {
    private val clock = MutableClock(1_798_000_200_000L)
    private val start = clock.millis() - 8 * QUARTER_MS
    private val db = Database.inMemory()
    private val settings = SettingsRepository(db, clock)
    private val lockdown = LockdownService(settings, RecordingAudit(), RecordingNotifier())
    private val repo = MetricsRepository(db)
    private val sampler = MetricsSampler(repo, FakePc(clock), FakePi(clock), clock, StorageHealth())
    private val history = HistoryService(repo, sampler, SettingsService(settings), clock, ZoneId.of("America/Edmonton"))
    private val sessions = FakeSessions(clock)
    private val me = sessions.signIn()

    @AfterTest
    fun close() = db.close()

    private fun app(test: suspend ApplicationTestBuilder.() -> Unit) = testApplication {
        application {
            installTestPlugins(testConfig(), sessions)
            routing { route("/api") { signedIn { historyRoutes(history, lockdown) } } }
        }
        lockdown.turnOffVerified(Actor.SYSTEM)
        repeat(8) { repo.merge(MetricBucket(start + it * QUARTER_MS, 90, Stat(100.0, 120.0), Stat(6.0, 7.0), null, null, null, 1.0)) }
        test()
    }

    private suspend fun ApplicationTestBuilder.read(path: String): HttpResponse = client.get("/api$path") {
        viaTailscale()
        session(me)
    }

    @Test
    fun `history, summary and csv answer over a range`() = app {
        val range = "from=$start&to=${clock.millis()}"
        val series = read("/history?$range")
        assertEquals(HttpStatusCode.OK, series.status)
        assertContains(series.bodyAsText(), "\"pcW\":[100.0,100.0")

        val summary = read("/history/summary?$range").bodyAsText()
        assertContains(summary, "\"pc\":{\"kwh\":0.2,\"cost\":0.03,\"averageW\":100.0,\"peakW\":120.0,\"peakAt\":$start,\"hours\":2.0}")
        assertContains(summary, "\"timezone\":\"America/Edmonton\"")

        val csv = read("/history.csv?$range")
        assertEquals("text/csv; charset=UTF-8", csv.headers["Content-Type"])
        assertEquals("attachment; filename=athena-history.csv", csv.headers["Content-Disposition"])
        assertEquals(9, csv.bodyAsText().trimEnd().lines().size)
    }

    @Test
    fun `everything is refused in Lockdown although these are reads`() = app {
        lockdown.turnOn(Actor.SYSTEM, "test")
        for (path in listOf("/history", "/history/summary", "/history.csv")) {
            val response = read("$path?from=$start&to=${clock.millis()}")
            assertEquals(HttpStatusCode.Locked, response.status, path)
            assertFalse(response.bodyAsText().contains("100"))
        }
    }

    @Test
    fun `wrong ranges are refused before any work`() = app {
        for (query in listOf("", "?from=1", "?from=a&to=b", "?from=5&to=5", "?from=0&to=99999999999999999999", "?from=-9223372036854775808&to=9223372036854775807", "?from=0&to=${800 * 86_400_000L}")) {
            for (path in listOf("/history", "/history/summary", "/history.csv")) {
                assertEquals(HttpStatusCode.BadRequest, read(path + query).status, path + query)
            }
        }
    }

    @Test
    fun `a session is needed`() = app {
        val response = client.get("/api/history.csv?from=$start&to=${clock.millis()}") { viaTailscale() }
        assertEquals(HttpStatusCode.Unauthorized, response.status)
    }

    @Test
    fun `the full two years fit in one answer`() = app {
        runBlocking {
            db.tx { c ->
                c.prepareStatement("INSERT OR REPLACE INTO metric_buckets(bucket_start, samples, pi_w_avg, pi_w_max, pc_awake_ratio) VALUES (?, 90, 6, 7, 0)").use { st ->
                    for (i in 0 until 731 * 96) {
                        st.setLong(1, start - i * QUARTER_MS)
                        st.addBatch()
                    }
                    st.executeBatch()
                }
            }
        }
        val from = start - 731 * 96 * QUARTER_MS
        val response = read("/history?from=$from&to=${start + QUARTER_MS}")
        assertEquals(HttpStatusCode.OK, response.status)
        assertTrue(response.bodyAsText().length < 4_000_000)
        assertEquals(HttpStatusCode.OK, read("/history/summary?from=$from&to=${start + QUARTER_MS}").status)
        assertEquals(731 * 96 + 1, read("/history.csv?from=$from&to=${start + QUARTER_MS}").bodyAsText().trimEnd().lines().size)
    }
}
