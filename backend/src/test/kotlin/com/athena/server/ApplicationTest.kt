package com.athena.server

import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import com.athena.server.plugins.CSRF_HEADER
import com.athena.server.repository.Database
import com.athena.server.testing.MutableClock
import com.athena.server.testing.TestResolver
import com.athena.server.testing.testConfig
import com.athena.server.testing.viaTailscale
import com.athena.server.testing.viaTunnel
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.contentType
import io.ktor.http.encodedPath
import io.ktor.http.setCookie
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.slf4j.Logger
import org.slf4j.LoggerFactory
import java.nio.file.Files
import kotlin.io.path.deleteRecursively
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The whole server as [athena] wires it, with a real database file and no connectors. */
class ApplicationTest {
    private val dir = Files.createTempDirectory("athena-app")
    private val clock = MutableClock()
    private val config = testConfig(
        mapOf(
            "ATHENA_DATA_DIR" to dir.toString(), "ATHENA_RUNTIME_DIR" to dir.resolve("run").toString(),
            "ATHENA_SERVICES" to "mail-mcp:mail.service:restart:Mail MCP;other:other.service:restart:Other",
            "ATHENA_MAIL_ACCOUNTS" to "personal", "ATHENA_METRICS_TOKEN" to METRICS_TOKEN,
        ),
    )
    private val core = Core(config, Database.open(config.databasePath, create = true), clock)
    private val app = AppComponents(core)
    private var cookies = mapOf<String, String>()
    private var csrf: String? = null
    private lateinit var secret: ByteArray

    @OptIn(kotlin.io.path.ExperimentalPathApi::class)
    @AfterTest
    fun close() {
        core.close()
        dir.deleteRecursively()
    }

    private fun run(test: suspend ApplicationTestBuilder.() -> Unit) = testApplication {
        runBlocking { app.prepare() }
        application { athena(app, TestResolver(config) { !core.killSwitchFlag.engaged }) }
        val account = core.accounts.startCreate("owner", "Owner", PASSWORD, MASTER)
        secret = account.totp.secret.copyOf()
        core.accounts.finishCreate(account, code())
        test()
    }

    /** A code that wasn't used yet. */
    private fun code(): String {
        clock.set(clock.millis() + 60_000)
        return core.totp.codeAt(secret, core.totp.currentStep())
    }

    private fun HttpRequestBuilder.mine() {
        viaTailscale()
        if (cookies.isNotEmpty()) header("Cookie", cookies.entries.joinToString("; ") { "${it.key}=${it.value}" })
        csrf?.let { header(CSRF_HEADER, it) }
    }

    private suspend fun ApplicationTestBuilder.read(path: String): HttpResponse = client.get(path) { mine() }

    private suspend fun ApplicationTestBuilder.send(path: String, body: String = "{}"): HttpResponse = client.post(path) {
        mine()
        contentType(ContentType.Application.Json)
        setBody(body)
    }.also { r -> cookies = cookies + r.setCookie().associate { it.name to it.value } }

    private suspend fun HttpResponse.json(): JsonObject = Json.parseToJsonElement(bodyAsText()).jsonObject

    /** A fresh install is in Lockdown, so the first sign-in takes the master password too. */
    private suspend fun ApplicationTestBuilder.signIn() {
        assertEquals(200, send("/api/auth/login", """{"username":"owner","password":"$PASSWORD"}""").status.value)
        assertEquals("master_required", send("/api/auth/login/totp", """{"code":"${code()}"}""").json()["status"]?.jsonPrimitive?.content)
        val done = send("/api/auth/login/master", """{"masterPassword":"$MASTER"}""")
        assertEquals(200, done.status.value)
        csrf = done.json()["session"]!!.jsonObject["csrfToken"]!!.jsonPrimitive.content
    }

    @Test
    fun `every read needs a session and answers with one`() = run {
        assertEquals("""{"status":"ok"}""", client.get("/healthz") { viaTailscale() }.bodyAsText())
        READS.forEach { assertEquals(401, read(it).status.value, it) }
        signIn()
        val range = "?from=${clock.millis() - 86_400_000}&to=${clock.millis()}"
        (READS - "/api/account").forEach { assertEquals(200, read(if ("history" in it) it + range else it).status.value, it) }
        assertEquals(403, read("/api/account").status.value, "this one needs a fresh second factor as well")
        listOf("/api/state" to 200, "//api/state" to 200, "/%61pi/state" to 200, "/healthz" to 200, "/nothing" to 404).forEach { (path, status) ->
            val answer = client.get("/") {
                mine()
                url { encodedPath = path }
            }
            assertEquals(status, answer.status.value, path)
            assertEquals("no-store", answer.headers["Cache-Control"], path)
        }
        val missing = read("/api/nothing")
        assertEquals(404, missing.status.value)
        // The id in the answer is the one in the log.
        assertEquals(missing.headers["X-Request-Id"], missing.json()["error"]!!.jsonObject["requestId"]?.jsonPrimitive?.content)
        assertEquals(12, missing.headers["X-Request-Id"]?.length)
    }

    @Test
    fun `Lockdown hides everything in the state but what the design allows`() = run {
        signIn()
        val open = read("/api/state").json()
        assertEquals(setOf("mail-mcp", "other"), open.ids("services"))
        assertFalse(open["connectors"] == null || open["mailAccounts"] == null)

        assertEquals(200, send("/api/lockdown").status.value)
        val locked = read("/api/state").json()
        assertEquals(setOf("mail-mcp"), locked.ids("services"))
        assertEquals(setOf("at", "lockdown", "site", "killSwitch", "pc", "network", "system", "sd", "services", "alerts"), locked.filled())
        assertEquals(setOf("name", "theme"), locked["site"]!!.jsonObject.filled())
        assertEquals(setOf("engaged"), locked["killSwitch"]!!.jsonObject.filled())
        for (part in listOf("pc", "network", "system", "sd")) {
            val allowed = setOf("lockdown", "state", "blocking", "sdWritable", "writable")
            assertTrue(allowed.containsAll(locked[part]!!.jsonObject.filled()), "$part: ${locked[part]}")
        }
        // Actions are refused, and leaving Lockdown takes the master password.
        assertEquals(423, send("/api/services/mail-mcp/restart").status.value)
        assertEquals(401, send("/api/lockdown/off", """{"masterPassword":"not the master password"}""").status.value)
        assertEquals(200, send("/api/lockdown/off", """{"masterPassword":"$MASTER"}""").status.value)
    }

    @Test
    fun `the kill switch closes the tunnel and leaves Tailscale open`() = run {
        signIn()
        assertEquals(200, client.get("/healthz") { viaTunnel() }.status.value)
        assertEquals(200, send("/api/killswitch").status.value)
        assertEquals(503, client.get("/healthz") { viaTunnel() }.status.value)
        assertEquals(200, read("/api/state").status.value)
        assertTrue(Files.exists(dir.resolve(Core.KILL_SWITCH_FILE)))
    }

    @Test
    fun `metrics need their own token`() = run {
        assertEquals(401, client.get("/metrics") { viaTailscale() }.status.value)
        val scrape = client.get("/metrics") {
            viaTailscale()
            header("Authorization", "Bearer $METRICS_TOKEN")
        }
        assertEquals(200, scrape.status.value)
    }

    @Test
    fun `reading isn't logged, changes and refusals are`() = run {
        signIn()
        val lines = logged {
            read("/api/state?from=secret")
            client.get("/healthz") { viaTailscale() }
            read("/api/nothing?token=secret")
            send("/api/pc/nothing")
            repeat(5) { client.get("/healthz") { viaTunnel(); headers["Cf-Access-Jwt-Assertion"] = "forged" } }
        }
        val calls = lines.filter { "id=" in it }
        assertEquals(listOf("404 GET /api/nothing", "404 POST /api/pc/nothing") + List(5) { "403 GET /healthz" }, calls.map { it.substringBefore(" id=") })
        assertEquals(1, lines.count { "valid Cloudflare Access token" in it }, "$lines")
        assertTrue(lines.none { "secret" in it })
    }

    /** What the server logs while [action] runs. */
    private suspend fun logged(action: suspend () -> Unit): List<String> {
        val root = LoggerFactory.getLogger(Logger.ROOT_LOGGER_NAME) as ch.qos.logback.classic.Logger
        val seen = ListAppender<ILoggingEvent>().apply { start() }
        root.addAppender(seen)
        try {
            action()
        } finally {
            root.detachAppender(seen)
        }
        return seen.list.toList().map { it.formattedMessage }
    }

    @Test
    fun `the audit log is whole after a run`(): Unit = runBlocking {
        app.prepare()
        val report = core.verifier.verify()
        assertTrue(report.ok, report.problems.toString())
        assertEquals(1, report.entries)
    }

    @Test
    fun `startup refuses a database with more than one user account`(): Unit = runBlocking {
        core.users.create("owner", "Owner", "hash1", null) { "wrap1" }
        core.users.create("second", "Second", "hash2", null) { "wrap2" }
        val err = kotlin.test.assertFailsWith<com.athena.server.repository.StorageException> { app.prepare() }
        assertTrue("single-user" in err.message.orEmpty(), err.message)
    }

    @Test
    fun `readyz is only reachable from loopback on the private listener`() = run {
        assertEquals(404, client.get("/readyz") { viaTunnel(clientIp = "127.0.0.1") }.status.value)
        assertEquals(404, client.get("/readyz") { viaTailscale() }.status.value)
        val local = client.get("/readyz") {
            header("Host", com.athena.server.testing.TestHosts.TAILNET)
            header(TestResolver.LOCAL_PORT_HEADER, com.athena.server.testing.TestHosts.PRIVATE_PORT.toString())
            header(TestResolver.PEER_HEADER, "127.0.0.1")
        }
        assertEquals(200, local.status.value)
    }

    @Test
    fun `frontend HTML and private assets are never cached and private assets need a session`() {
        val web = dir.resolve("web").also { Files.createDirectories(it.resolve("assets")); Files.createDirectories(it.resolve("app")) }
        Files.writeString(web.resolve("index.html"), "<!doctype html><title>Athena</title>")
        Files.writeString(web.resolve("style.css"), "body{}")
        Files.writeString(web.resolve("assets/pi5-model.json"), "{}")
        Files.writeString(web.resolve("app/panel.js"), "console.log(1)")
        val webConfig = testConfig(
            mapOf(
                "ATHENA_DATA_DIR" to dir.resolve("webdata").toString(),
                "ATHENA_RUNTIME_DIR" to dir.resolve("webrun").toString(),
                "ATHENA_FRONTEND_DIR" to web.toString(),
            ),
        )
        val webCore = Core(webConfig, Database.open(webConfig.databasePath, create = true), clock)
        val webApp = AppComponents(webCore)
        try {
            testApplication {
                runBlocking { webApp.prepare() }
                application { athena(webApp, TestResolver(webConfig) { true }) }
                val account = webCore.accounts.startCreate("owner", "Owner", PASSWORD, MASTER)
                secret = account.totp.secret.copyOf()
                webCore.accounts.finishCreate(account, code())

                val index = client.get("/") { viaTailscale() }
                assertEquals(200, index.status.value)
                assertEquals("no-store", index.headers["Cache-Control"])

                val css = client.get("/style.css") { viaTailscale() }
                assertEquals(200, css.status.value)
                assertEquals("public, max-age=3600", css.headers["Cache-Control"])

                assertEquals(404, client.get("/assets/pi5-model.json") { viaTailscale() }.status.value)
                assertEquals(404, client.get("/app/panel.js") { viaTailscale() }.status.value)

                // Sign in and verify private assets are served with Cache-Control: no-store.
                signIn()
                for (p in listOf("/assets/pi5-model.json", "/app/panel.js")) {
                    val r = read(p)
                    assertEquals(200, r.status.value, p)
                    assertEquals("no-store", r.headers["Cache-Control"], p)
                }
            }
        } finally {
            webCore.close()
        }
    }

    private fun JsonObject.filled(): Set<String> = filterValues { it !is JsonNull }.keys
    private fun JsonObject.ids(list: String): Set<String> =
        (get(list) as kotlinx.serialization.json.JsonArray).map { it.jsonObject["id"]!!.jsonPrimitive.content }.toSet()

    private companion object {
        const val PASSWORD = "a long enough password"
        const val MASTER = "something else entirely"
        const val METRICS_TOKEN = "0123456789abcdef0123456789abcdef"
        val READS = listOf(
            "/api/session", "/api/state", "/api/sessions", "/api/account", "/api/security/status", "/api/audit", "/api/settings",
            "/api/pc", "/api/network", "/api/system", "/api/sd", "/api/connectors", "/api/alerts", "/api/history",
            "/api/history/summary", "/api/history.csv", "/api/remote",
        )
    }
}
