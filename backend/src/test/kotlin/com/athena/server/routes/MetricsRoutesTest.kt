package com.athena.server.routes

import com.athena.server.config.SecretString
import com.athena.server.metrics.FakeWorld
import com.athena.server.metrics.MetricsExporter
import com.athena.server.metrics.PrometheusText
import com.athena.server.metrics.SdWearService
import com.athena.server.metrics.StorageHealth
import com.athena.server.metrics.breakTable
import com.athena.server.models.Actor
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.services.AlertLevel
import com.athena.server.services.LockdownService
import com.athena.server.services.ServiceState
import com.athena.server.testing.FakeSessions
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import com.athena.server.testing.installTestPlugins
import com.athena.server.testing.testConfig
import com.athena.server.testing.viaTailscale
import com.athena.server.testing.viaTunnel
import com.athena.server.watchdog.AlertRepository
import com.athena.server.watchdog.AlertService
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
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
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class MetricsRoutesTest {
    private val token = "0123456789abcdef0123456789abcdef"
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val settings = SettingsRepository(db, clock)
    private val lockdown = LockdownService(settings, RecordingAudit(), RecordingNotifier())
    private val world = FakeWorld(clock)
    private val storage = StorageHealth()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val sd = SdWearService(db, settings, world.pi, clock, storage)
    private val alerts = AlertService(AlertRepository(db), RecordingNotifier(), clock, storage, scope)
    private val exporter = MetricsExporter(world.monitors, sd, alerts, lockdown, clock)

    @AfterTest
    fun close() {
        scope.cancel()
        db.close()
    }

    private fun app(configured: String? = token, test: suspend ApplicationTestBuilder.() -> Unit) = testApplication {
        application {
            installTestPlugins(testConfig(), FakeSessions(clock))
            routing { metricsRoutes(exporter, configured?.let(::SecretString)) }
        }
        lockdown.turnOffVerified(Actor.SYSTEM)
        test()
    }

    private fun HttpRequestBuilder.bearer(value: String) = header("Authorization", value)

    private suspend fun ApplicationTestBuilder.scrape(): String {
        val response = client.get("/metrics") {
            viaTailscale()
            bearer("Bearer $token")
        }
        assertEquals(HttpStatusCode.OK, response.status)
        assertEquals("text/plain; version=0.0.4; charset=utf-8", response.headers["Content-Type"])
        return response.bodyAsText()
    }

    @Test
    fun `it needs the right token`() = app {
        for (value in listOf("Bearer ", "Bearer wrong", "Bearer ${token.dropLast(1)}", "Bearer $token$token", "Basic $token", token, "Bearer " + "x".repeat(5_000))) {
            val response = client.get("/metrics") {
                viaTailscale()
                bearer(value)
            }
            assertEquals(HttpStatusCode.Unauthorized, response.status, value.take(20))
            assertEquals("Bearer", response.headers["WWW-Authenticate"])
            assertFalse(response.bodyAsText().contains("athena_"))
        }
        assertEquals(HttpStatusCode.Unauthorized, client.get("/metrics") { viaTailscale() }.status)
        scrape()
    }

    @Test
    fun `it doesn't exist through the tunnel, not even with the token`() = app {
        val response = client.get("/metrics") {
            viaTunnel()
            bearer("Bearer $token")
        }
        assertEquals(HttpStatusCode.NotFound, response.status)
    }

    @Test
    fun `it doesn't exist when no token is set`() = app(configured = null) {
        for (value in listOf("Bearer ", "Bearer null", "Bearer $token")) {
            val response = client.get("/metrics") {
                viaTailscale()
                bearer(value)
            }
            assertEquals(HttpStatusCode.NotFound, response.status)
        }
    }

    @Test
    fun `the answer is valid and leaves out what isn't known`() = app {
        world.pc.awake(142.5, cpuTempC = 61.0)
        alerts.raise("a", "", AlertLevel.CRIT, "A", "")
        val text = scrape()
        assertTrue(text.endsWith("\n"))
        assertContains(text, "# HELP athena_pc_power_watts Estimated wall power of the PC.\n# TYPE athena_pc_power_watts gauge\nathena_pc_power_watts 142.5\n")
        assertContains(text, "athena_pc_state{state=\"awake\"} 1\n")
        assertContains(text, "athena_pc_state{state=\"asleep\"} 0\n")
        assertContains(text, "athena_pi_memory_used_ratio 0.4\n")
        assertContains(text, "athena_service_up{service=\"mail-mcp\"} 1\n")
        assertContains(text, "athena_connector_up{connector=\"sunshine\"} 0\n")
        assertContains(text, "athena_alerts_open{level=\"crit\"} 1\n")
        assertContains(text, "# TYPE athena_pihole_queries_24h gauge\n")
        assertFalse(text.contains("gpu_temperature"), "no graphics card reading")
        for (name in Regex("""^# TYPE (\S+)""", RegexOption.MULTILINE).findAll(text).map { it.groupValues[1] }.toList()) {
            assertEquals(1, Regex("""^# TYPE $name """, RegexOption.MULTILINE).findAll(text).count(), name)
            assertEquals(1, Regex("""^# HELP $name """, RegexOption.MULTILINE).findAll(text).count(), name)
        }
        for (line in text.trimEnd().lines().filter { !it.startsWith("#") }) {
            assertTrue(Regex("""[a-z0-9_]+(\{[a-z]+="[^"]*"})? -?\d+(\.\d+)?(E-?\d+)?""").matches(line), line)
        }

        world.pc.stale = true
        assertFalse(scrape().contains("athena_pc_"), "an old reading is not a reading")
    }

    @Test
    fun `Lockdown leaves only what the page may still show`() = app {
        world.pc.awake(142.5)
        world.otherServices = listOf(ServiceState("web", "Web", true, clock.millis()))
        alerts.raise("a", "", AlertLevel.CRIT, "A", "")
        lockdown.turnOn(Actor.SYSTEM, "test")
        val text = scrape()
        val names = text.lines().filter { it.isNotEmpty() && !it.startsWith("#") }.map { it.substringBefore(' ').substringBefore('{') }.toSet()
        assertEquals(
            setOf("athena_lockdown", "athena_pc_state", "athena_service_up", "athena_pihole_blocking", "athena_sd_writable", "athena_alerts_open"),
            names,
        )
        assertFalse(text.contains("web"))
        assertContains(text, "athena_lockdown 1\n")
        assertContains(text, "athena_alerts_open 1\n")
    }

    @Test
    fun `a failing database hides its own values only`() = app {
        db.breakTable("alerts")
        db.breakTable("sd_wear", "broken_too")
        val text = scrape()
        assertContains(text, "athena_pi_cpu_temperature_celsius 48\n")
        assertFalse(text.contains("athena_alerts_open"))
        assertFalse(text.contains("athena_sd_wear_ratio"))
    }

    @Test
    fun `labels and help are escaped`() {
        val text = PrometheusText()
        text.gauge("x", "One\\two\nthree", listOf(mapOf("a" to "q\"b\\s\nn") to 1.5))
        assertEquals("# HELP x One\\\\two\\nthree\n# TYPE x gauge\nx{a=\"q\\\"b\\\\s\\nn\"} 1.5\n", text.toString())
        assertFailsWith<IllegalArgumentException> { text.gauge("a b", "", 1.0) }
    }
}
