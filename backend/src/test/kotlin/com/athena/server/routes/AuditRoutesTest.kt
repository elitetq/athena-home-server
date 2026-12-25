package com.athena.server.routes

import com.athena.server.audit.AuditReader
import com.athena.server.audit.ChainedAuditLog
import com.athena.server.models.Actor
import com.athena.server.models.Ingress
import com.athena.server.plugins.ApiJson
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.repository.update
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
import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class AuditRoutesTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val audit = ChainedAuditLog(db, clock, RecordingNotifier())
    private val lockdown = LockdownService(SettingsRepository(db, clock), RecordingAudit(), RecordingNotifier())
    private val sessions = FakeSessions(clock)

    @AfterTest
    fun close() = db.close()

    private fun app(test: suspend (HttpClient) -> Unit) = testApplication {
        application {
            installTestPlugins(testConfig(), sessions)
            routing { route("/api") { signedIn { auditRoutes(AuditReader(db), lockdown) } } }
        }
        test(client)
    }

    private suspend fun HttpClient.audit(query: String = "") = get("/api/audit$query") { viaTailscale(); session(sessions.signIn()) }
    private suspend fun HttpClient.page(query: String = "") = ApiJson.decodeFromString<AuditListResponse>(audit(query).bodyAsText())

    @Test
    fun `pages go from the newest to the oldest entry`() = app { client ->
        lockdown.turnOffVerified(Actor.SYSTEM)
        repeat(5) { audit.record(AuditType.PC_WAKE, Actor(1, "s-1", "192.168.1.5", Ingress.PRIVATE), mapOf("n" to "$it")) }
        val first = client.page("?limit=3")
        assertEquals(listOf(5L, 4L, 3L), first.entries!!.map { it.id })
        assertEquals(AuditItem(5, clock.millis(), "PC_WAKE", 1, "s-1", "192.168.1.5", "PRIVATE", mapOf("n" to "4")), first.entries.first())
        val second = client.page("?limit=3&before=${first.nextBefore}")
        assertEquals(listOf(2L, 1L), second.entries!!.map { it.id })
        assertNull(second.nextBefore)
        assertEquals(5, client.page().entries!!.size)
    }

    @Test
    fun `in Lockdown nothing of the log is shown, not even how long it is`() = app { client ->
        audit.record(AuditType.SIGN_IN, Actor(1, "s-1", "192.168.1.5", Ingress.PRIVATE))
        assertEquals("""{"lockdown":true}""", client.audit("?limit=3&before=100").bodyAsText())
    }

    @Test
    fun `bad paging values are refused`() = app { client ->
        lockdown.turnOffVerified(Actor.SYSTEM)
        for (query in listOf("?limit=0", "?limit=101", "?limit=x", "?before=0", "?before=-1", "?before=1%20OR%201", "?before=99999999999999999999")) {
            assertEquals(HttpStatusCode.BadRequest, client.audit(query).status, query)
        }
        assertEquals(HttpStatusCode.Unauthorized, client.get("/api/audit") { viaTailscale() }.status)
    }

    @Test
    fun `an entry whose details were edited in the database is still shown`() = app { client ->
        lockdown.turnOffVerified(Actor.SYSTEM)
        audit.record(AuditType.PC_WAKE, Actor.SYSTEM)
        db.read { c -> c.update("UPDATE audit_log SET detail = ?", "not json") }
        assertEquals(mapOf("raw" to "not json"), client.page().entries!!.single().detail)
    }
}
