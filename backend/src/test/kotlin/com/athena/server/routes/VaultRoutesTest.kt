package com.athena.server.routes

import com.athena.server.crypto.Rand
import com.athena.server.models.Actor
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.repository.insert
import com.athena.server.services.LockdownService
import com.athena.server.services.VaultKeyHolder
import com.athena.server.testing.FakeSessions
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import com.athena.server.testing.installTestPlugins
import com.athena.server.testing.session
import com.athena.server.testing.signedIn
import com.athena.server.testing.testConfig
import com.athena.server.testing.viaTailscale
import com.athena.server.vault.VaultService
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.request
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpMethod
import io.ktor.http.contentType
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.runBlocking
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes

class VaultRoutesTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val audit = RecordingAudit()
    private val keys = VaultKeyHolder()
    private val lockdown = LockdownService(SettingsRepository(db, clock), audit, RecordingNotifier())
    private val vault = VaultService(db, clock, keys, audit, lockdown)
    private val sessions = FakeSessions(clock)

    @AfterTest
    fun close() = db.close()

    private fun app(test: suspend ApplicationTestBuilder.() -> Unit) = testApplication {
        runBlocking {
            db.read { c ->
                c.insert(
                    "INSERT INTO users(id, username, display_name, password_hash, master_wrap, webauthn_handle, created_at, password_changed_at) " +
                        "VALUES (1, 'owner', 'Owner', '', '', ?, 0, 0)", ByteArray(32),
                )
            }
            lockdown.turnOffVerified(Actor.SYSTEM)
        }
        keys.put(1, Rand.bytes(32))
        application {
            installTestPlugins(testConfig(), sessions)
            routing { route("/api") { signedIn { vaultRoutes(vault, lockdown, clock) } } }
        }
        test()
    }

    private suspend fun ApplicationTestBuilder.call(
        method: String, path: String, signed: FakeSessions.Signed?, body: String? = null, more: HttpRequestBuilder.() -> Unit = {},
    ): Pair<Int, String> {
        val r = client.request("/api$path") {
            this.method = HttpMethod(method)
            viaTailscale()
            if (signed != null) session(signed)
            if (body != null) {
                contentType(ContentType.Application.Json)
                setBody(body)
            }
            more()
        }
        return r.status.value to r.bodyAsText()
    }

    private val everyRoute = listOf(
        Triple("GET", "/vault", null),
        Triple("GET", "/vault/1", null),
        Triple("POST", "/vault", """{"title":"a","body":"b"}"""),
        Triple("PUT", "/vault/1", """{"title":"a","body":"b"}"""),
        Triple("DELETE", "/vault/1", null),
    )

    @Test
    fun `an item can be written, read, changed and deleted`() = app {
        val me = sessions.signIn(elevated = true)
        val (status, created) = call("POST", "/vault", me, """{"title":"Router","body":"line 1\nline 2"}""")
        assertEquals(200, status)
        assertFalse("line 1" in created)
        assertEquals(200, call("PUT", "/vault/1", me, """{"title":"Router","body":"new"}""").first)
        assertTrue("\"body\":\"new\"" in call("GET", "/vault/1", me).second)
        val list = call("GET", "/vault", me).second
        assertTrue("Router" in list && "new" !in list, "the list holds titles only")
        assertEquals(200, call("DELETE", "/vault/1", me).first)
        assertEquals(404, call("GET", "/vault/1", me).first)
    }

    @Test
    fun `every route, reads too, needs a session, a fresh second factor and Lockdown off`() = app {
        val elevated = sessions.signIn(elevated = true)
        call("POST", "/vault", elevated, """{"title":"a","body":"b"}""")
        val plain = sessions.signIn()
        for ((method, path, body) in everyRoute) {
            assertEquals(401, call(method, path, null, body).first, "$method $path signed out")
            val (status, text) = call(method, path, plain, body)
            assertEquals(403, status, "$method $path not elevated")
            assertTrue("step_up_required" in text)
        }
        lockdown.turnOn(Actor.SYSTEM, "test")
        for ((method, path, body) in everyRoute) {
            val (status, text) = call(method, path, elevated, body)
            assertEquals(423, status, "$method $path in Lockdown")
            assertTrue("\"lockdown\"" in text)
        }
    }

    @Test
    fun `an elevation that ran out no longer opens the vault`() = app {
        val me = sessions.signIn(elevated = true)
        assertEquals(200, call("GET", "/vault", me).first)
        clock.advance(5.minutes)
        assertEquals(403, call("GET", "/vault", me).first)
    }

    @Test
    fun `odd input is refused without details`() = app {
        val me = sessions.signIn(elevated = true)
        assertEquals(400, call("POST", "/vault", me, """{"title":"a","body":"b","userId":2}""").first)
        assertEquals(400, call("POST", "/vault", me, """{"title":"a"}""").first)
        assertEquals(400, call("POST", "/vault", me, """{"title":"","body":"b"}""").first)
        assertEquals(413, call("POST", "/vault", me, """{"title":"a","body":"${"x".repeat(17_000)}"}""").first)
        assertEquals(404, call("GET", "/vault/1%20OR%201=1", me).first)
    }

    @Test
    fun `reading the whole vault in a hurry is slowed down`() = app {
        val me = sessions.signIn(elevated = true)
        val answers = List(40) { call("GET", "/vault", me).first }
        assertEquals(429, answers.last())
        assertEquals(30, answers.count { it == 200 })
    }
}
