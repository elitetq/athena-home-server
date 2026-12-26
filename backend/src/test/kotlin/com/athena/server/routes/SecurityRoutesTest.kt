package com.athena.server.routes

import com.athena.server.audit.AuditCheckpointer
import com.athena.server.audit.AuditReader
import com.athena.server.audit.AuditVerifier
import com.athena.server.audit.ChainedAuditLog
import com.athena.server.auth.UserRepository
import com.athena.server.crypto.CryptoSettingsService
import com.athena.server.crypto.KeyRing
import com.athena.server.crypto.Rand
import com.athena.server.crypto.SigningKeyStore
import com.athena.server.models.Actor
import com.athena.server.models.ClientContext
import com.athena.server.models.UserPrincipal
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.services.AuditType
import com.athena.server.services.BackupStatus
import com.athena.server.services.LockdownService
import com.athena.server.services.MasterPasswordCheck
import com.athena.server.testing.FakeSessions
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAlerts
import com.athena.server.testing.RecordingNotifier
import com.athena.server.testing.installTestPlugins
import com.athena.server.testing.session
import com.athena.server.testing.signedIn
import com.athena.server.testing.testConfig
import com.athena.server.testing.viaTailscale
import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.put
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SecurityRoutesTest {
    private val clock = MutableClock()
    private val config = testConfig()
    private val db = Database.inMemory()
    private val settings = SettingsRepository(db, clock)
    private val notifier = RecordingNotifier()
    private val alerts = RecordingAlerts()
    private val audit = ChainedAuditLog(db, clock, notifier)
    private val reader = AuditReader(db)
    private val lockdown = LockdownService(settings, audit, notifier)
    private val sessions = FakeSessions(clock)
    private var masterTries = 0
    private val master = object : MasterPasswordCheck {
        override suspend fun check(user: UserPrincipal, client: ClientContext, password: String): Boolean {
            masterTries++
            return password == MASTER
        }
    }
    private val crypto = CryptoSettingsService(settings, config.crypto, master, audit, alerts, notifier)
    private val backups = object : BackupStatus {
        override val configured = true
        override suspend fun newestAt() = 1234L
    }
    private val users = UserRepository(db, clock)
    private val keys = SigningKeyStore(db, clock, KeyRing(Rand.bytes(32)).box)
    private val checkpointer =
        AuditCheckpointer(db, clock, audit, keys, AuditVerifier(db, keys), { crypto.current().signature }, alerts, notifier)

    init {
        // Made with settings of their own, which the status must show as they are.
        runBlocking { users.create("owner", "Owner", "\$argon2id\$v=19\$m=98304,t=4,p=1\$$SALT\$$HASH", null) { "v1\$65536\$5\$1\$$SALT\$$HASH" } }
    }

    @AfterTest
    fun close() = db.close()

    private fun app(test: suspend (HttpClient) -> Unit) = testApplication {
        application {
            installTestPlugins(config, sessions)
            routing {
                route("/api") {
                    signedIn {
                        // Mounted together, as in production: both use the READ rate limit under one parent.
                        auditRoutes(reader, lockdown)
                        securityRoutes(SecurityRouteDeps(clock, config, crypto, reader, backups, lockdown, users))
                    }
                }
            }
        }
        test(client)
    }

    private suspend fun HttpResponse.json(): JsonObject = Json.parseToJsonElement(bodyAsText()).jsonObject
    private suspend fun HttpResponse.error() = json()["error"]!!.jsonObject["code"]!!.jsonPrimitive.content

    private suspend fun HttpClient.change(signed: FakeSessions.Signed, body: String) = put("/api/security/crypto") {
        viaTailscale()
        session(signed)
        header("Content-Type", "application/json")
        setBody(body)
    }

    @Test
    fun `the status says what is safe and holds no secret`() = app { client ->
        lockdown.turnOffVerified(Actor.SYSTEM)
        checkpointer.checkpoint()
        val response = client.get("/api/security/status") { viaTailscale(); session(sessions.signIn()) }
        assertEquals(HttpStatusCode.OK, response.status)
        val body = response.json()
        assertEquals("x25519-mlkem768", body["crypto"]!!.jsonObject["kem"]!!.jsonPrimitive.content)
        assertEquals(
            listOf("x25519" to false, "x25519-mlkem768" to true, "x25519-mlkem1024" to true),
            body["crypto"]!!.jsonObject["kemOptions"]!!.jsonArray.map {
                it.jsonObject["id"]!!.jsonPrimitive.content to (it.jsonObject["allowed"] == JsonPrimitive(true))
            },
        )
        val uses = body["uses"]!!.jsonArray.associate {
            it.jsonObject["id"]!!.jsonPrimitive.content to it.jsonObject["quantumSafe"]!!.jsonPrimitive.content
        }
        assertEquals(
            mapOf(
                "storage" to "yes", "backups" to "yes", "audit" to "yes", "browser" to "depends",
                "tunnel" to "no", "tailscale" to "no", "passkeys" to "no", "access" to "no",
            ),
            uses,
        )
        assertEquals("passkey-outside", body["mfaPolicy"]!!.jsonPrimitive.content)
        assertEquals("""{"memoryMiB":96,"iterations":4,"parallelism":1}""", body["passwordHash"].toString())
        assertEquals("""{"memoryMiB":64,"iterations":5,"parallelism":1}""", body["vaultHash"].toString())
        assertEquals("ed25519-mldsa65", body["lastCheckpoint"]!!.jsonObject["algorithm"]!!.jsonPrimitive.content)
        assertEquals("1234", body["backup"]!!.jsonObject["newestAt"]!!.jsonPrimitive.content)
        for (hidden in listOf(config.cfAccess!!.audience, config.cfAccess.teamDomain, config.dataDir.toString())) {
            assertFalse(hidden in response.bodyAsText())
        }
    }

    @Test
    fun `in Lockdown the status only says that Lockdown is on`() = app { client ->
        val response = client.get("/api/security/status") { viaTailscale(); session(sessions.signIn()) }
        assertEquals("""{"lockdown":true}""", response.bodyAsText())
    }

    @Test
    fun `a signed-out request gets nothing`() = app { client ->
        assertEquals(HttpStatusCode.Unauthorized, client.get("/api/audit") { viaTailscale() }.status)
        assertEquals(HttpStatusCode.Unauthorized, client.get("/api/security/status") { viaTailscale() }.status)
    }

    @Test
    fun `changing the algorithms needs Lockdown off, a step-up, the CSRF token and the master password`() = app { client ->
        val body = """{"kem":"x25519-mlkem1024","masterPassword":"$MASTER"}"""
        val elevated = sessions.signIn(elevated = true)
        assertEquals("lockdown", client.change(elevated, body).error())
        lockdown.turnOffVerified(Actor.SYSTEM)
        assertEquals("step_up_required", client.change(sessions.signIn(), body).error())
        val noCsrf = elevated.copy(principal = elevated.principal.copy(csrfToken = "wrong"))
        assertEquals("bad_csrf", client.change(noCsrf, body).error())
        assertEquals(0, masterTries)
        assertEquals("sign_in_failed", client.change(elevated, body.replace(MASTER, "wrong")).error())
        assertEquals("x25519-mlkem768", crypto.current().kem.id)

        val changed = client.change(elevated, body)
        assertEquals(HttpStatusCode.OK, changed.status)
        assertEquals("x25519-mlkem1024", changed.json()["kem"]!!.jsonPrimitive.content)
        val entry = reader.page(null, 1).entries.single()
        assertEquals(AuditType.CRYPTO_CHANGED.name, entry.type)
        assertEquals("100.100.1.2", entry.ip)
        assertEquals(elevated.principal.sessionId, entry.sessionId)
        assertFalse(MASTER in changed.bodyAsText())
    }

    @Test
    fun `bad values are refused without a master password try`() = app { client ->
        lockdown.turnOffVerified(Actor.SYSTEM)
        val signed = sessions.signIn(elevated = true)
        val bad = listOf(
            """{"kem":"rot13","masterPassword":"x"}""" to "bad_request",
            """{"signature":"ED25519_MLDSA87","masterPassword":"x"}""" to "bad_request",
            """{"masterPassword":"x"}""" to "bad_request",
            """{"kem":"x25519-mlkem1024"}""" to "bad_request",
            """{"kem":"x25519-mlkem1024","masterPassword":""}""" to "bad_request",
            """{"kem":"x25519-mlkem1024","masterPassword":"${"x".repeat(257)}"}""" to "bad_request",
            """{"kem":"x25519-mlkem1024","masterPassword":"x","floor":"classic"}""" to "bad_request",
            """{"kem":"x25519","masterPassword":"$MASTER"}""" to "below_floor",
        )
        for ((body, code) in bad) assertEquals(code, client.change(signed, body).error(), body)
        assertEquals(0, masterTries)
        assertTrue(alerts.raised.isEmpty())
    }

    private companion object {
        const val SALT = "AAAAAAAAAAAAAAAAAAAAAA"
        const val HASH = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        const val MASTER = "the right master password"
    }
}
