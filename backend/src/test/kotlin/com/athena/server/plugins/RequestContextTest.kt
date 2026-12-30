package com.athena.server.plugins

import com.athena.server.testing.FakeSessions
import com.athena.server.testing.TestHosts
import com.athena.server.testing.TestResolver
import com.athena.server.testing.installTestPlugins
import com.athena.server.testing.testConfig
import com.athena.server.testing.viaTailscale
import com.athena.server.testing.viaTunnel
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.content.OutgoingContent
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.writeFully
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class RequestContextTest {
    private fun app(vararg env: Pair<String, String>, tunnelOpen: () -> Boolean = { true }, test: suspend ApplicationTestBuilder.() -> Unit) =
        testApplication {
            application {
                installTestPlugins(testConfig(env.toMap()), FakeSessions(), tunnelOpen)
                routing {
                    get("/who") { call.client.let { c -> call.respondText("${c.ingress} ${c.ip} ${c.place} ${c.country} ${c.host}") } }
                    post("/echo") { call.respondText(call.receiveText()) }
                }
            }
            test()
        }

    /** The status, and the client the server saw if it let the request in. */
    private suspend fun ApplicationTestBuilder.who(build: HttpRequestBuilder.() -> Unit): Pair<Int, String> =
        client.get("/who", build).let { it.status.value to it.bodyAsText() }

    /** A request on the private listener with nothing set but the host and the peer. */
    private fun HttpRequestBuilder.private(peer: String = "127.0.0.1", host: String = TestHosts.TAILNET) {
        header("Host", host)
        header(TestResolver.PEER_HEADER, peer)
    }

    /** What cloudflared sends, without the headers a test wants to set itself. */
    private fun HttpRequestBuilder.tunnel(token: String?, peer: String = "127.0.0.1", client: String? = "203.0.113.7") {
        header("Host", TestHosts.PUBLIC)
        header(TestResolver.LOCAL_PORT_HEADER, TestHosts.TUNNEL_PORT.toString())
        header(TestResolver.PEER_HEADER, peer)
        if (client != null) header("CF-Connecting-IP", client)
        if (token != null) header("Cf-Access-Jwt-Assertion", token)
    }

    @Test
    fun `the port decides the ingress and the proxy tells the address`() = app {
        assertEquals(200 to "PRIVATE 100.100.1.2 TAILNET null ${TestHosts.TAILNET}", who { viaTailscale() })
        assertEquals(200 to "TUNNEL 203.0.113.7 OUTSIDE CA ${TestHosts.PUBLIC}", who { viaTunnel() })
        assertEquals(200 to "PRIVATE 127.0.0.1 LOCAL null ${TestHosts.TAILNET}", who { private() })
        assertEquals(200 to "PRIVATE 192.168.1.20 HOME null ${TestHosts.TAILNET}", who { viaTailscale("192.168.1.20") })
        assertEquals(404, who { private(); header(TestResolver.LOCAL_PORT_HEADER, "9999") }.first)
    }

    @Test
    fun `only the configured host names are answered`() = app {
        assertEquals(421, who { private(host = "rebind.evil.test") }.first)
        assertEquals(421, who { private(host = "127.0.0.1:881") }.first)
        assertEquals(421, who { private(host = "${TestHosts.TAILNET}.evil.test") }.first)
        assertEquals(200, who { private(host = "${TestHosts.TAILNET.uppercase()}:443") }.first)
    }

    @Test
    fun `Cloudflare headers on the private listener are refused`() = app {
        for (name in listOf("CF-Connecting-IP", "cf-ray", "Cf-Access-Jwt-Assertion", "CF-ACCESS-CLIENT-ID")) {
            assertEquals(403, who { viaTailscale(); header(name, "203.0.113.7") }.first, name)
        }
        // A country alone isn't refused, but it is never believed here.
        assertTrue(who { viaTailscale(); header("CF-IPCountry", "CA") }.second.contains(" null "))
    }

    @Test
    fun `the tunnel needs an Access token, a loopback peer and the client address`() = app {
        assertEquals(403, who { tunnel(token = null) }.first)
        assertEquals(403, who { tunnel(token = "") }.first)
        assertEquals(403, who { tunnel(token = "forged") }.first)
        assertEquals(403, who { tunnel(token = "x".repeat(9000)) }.first)
        assertEquals(403, who { tunnel(token = TestHosts.VALID_ACCESS_TOKEN, peer = "192.168.1.50") }.first)
        assertEquals(400, who { tunnel(token = TestHosts.VALID_ACCESS_TOKEN, client = null) }.first)
        assertEquals(400, who { tunnel(token = TestHosts.VALID_ACCESS_TOKEN, client = "localhost") }.first)
        assertEquals(200, who { tunnel(token = TestHosts.VALID_ACCESS_TOKEN) }.first)
    }

    @Test
    fun `X-Forwarded-For never makes a tunnel client look like the tailnet`() = app {
        val (status, seen) = who { viaTunnel(); header("X-Forwarded-For", "100.100.1.2") }
        assertEquals(200, status)
        assertTrue(seen.startsWith("TUNNEL 203.0.113.7 OUTSIDE"))
    }

    @Test
    fun `only the last forwarded address counts`() = app {
        assertEquals("PRIVATE 100.100.1.2 TAILNET null ${TestHosts.TAILNET}", who { private(); header("X-Forwarded-For", "192.168.1.9, 100.100.1.2") }.second)
        // Two headers are the same as one list, so a client can't put its own entry last.
        val two = who { private(); header("X-Forwarded-For", "192.168.1.9"); header("X-Forwarded-For", "100.100.1.2") }
        assertTrue(two.second.startsWith("PRIVATE 100.100.1.2"))
        assertEquals(403, who { private(); header("X-Forwarded-For", "100.100.1.2, 203.0.113.9") }.first, "the real client isn't allowed")
        assertEquals(400, who { private(); header("X-Forwarded-For", "100.100.1.2,") }.first)
        assertEquals(400, who { private(); header("X-Forwarded-For", "evil.test") }.first)
    }

    @Test
    fun `a peer that isn't loopback can't forward for anyone`() = app {
        assertEquals("PRIVATE 192.168.1.50 HOME null ${TestHosts.TAILNET}", who { private(peer = "192.168.1.50"); header("X-Forwarded-For", "127.0.0.1") }.second)
        assertEquals(403, who { private(peer = "203.0.113.9"); header("X-Forwarded-For", "127.0.0.1") }.first)
    }

    @Test
    fun `with an owner set, other tailnet users are refused`() = app("ATHENA_TAILSCALE_OWNER" to "owner@example.com") {
        assertEquals(403, who { viaTailscale() }.first)
        assertEquals(403, who { viaTailscale(); header("Tailscale-User-Login", "guest@example.com") }.first)
        assertEquals(200, who { viaTailscale(); header("Tailscale-User-Login", "Owner@Example.com") }.first)
    }

    @Test
    fun `the kill switch closes the tunnel and leaves the private listener open`() {
        var open = true
        app(tunnelOpen = { open }) {
            assertEquals(200, who { viaTunnel() }.first)
            open = false
            val (status, body) = who { viaTunnel() }
            assertEquals(503, status)
            assertTrue("kill_switch" in body)
            assertEquals(200, who { viaTailscale() }.first)
        }
    }

    @Test
    fun `a country is one of Cloudflare's codes or nothing`() = app {
        assertTrue(who { viaTunnel(country = "<b>") }.second.contains(" null "))
        assertTrue(who { viaTunnel(country = "ca") }.second.contains(" CA "))
        assertTrue(who { viaTunnel(country = "T1") }.second.contains(" T1 "), "Cloudflare's name for Tor")
    }

    @Test
    fun `Tailscale Funnel requests on the private listener are refused`() = app {
        assertEquals(403, who { viaTailscale(); header("Tailscale-Funnel-Request", "?1") }.first)
    }

    @Test
    fun `request framing tricks and oversized bodies are refused`() = app {
        assertEquals(413, client.post("/echo") { viaTailscale(); setBody("x".repeat(MAX_BODY_BYTES.toInt() + 1)) }.status.value)
        // Stream an oversized body without Content-Length to exercise Ktor's RequestBodyLimit directly.
        val streamed = client.post("/echo") {
            viaTailscale()
            setBody(
                object : OutgoingContent.WriteChannelContent() {
                    override val contentType: ContentType = ContentType.Text.Plain
                    override suspend fun writeTo(channel: ByteWriteChannel) {
                        channel.writeFully(ByteArray(MAX_BODY_BYTES.toInt() + 64) { 'a'.code.toByte() })
                    }
                },
            )
        }
        assertEquals(413, streamed.status.value, "streamed body without Content-Length must still hit 413")
        assertEquals(200, client.post("/echo") { viaTailscale(); setBody("ok") }.status.value)
    }

    @Test
    fun `chunked transfer encoding and GET bodies are refused over raw HTTP`() {
        val server = io.ktor.server.engine.embeddedServer(io.ktor.server.netty.Netty, host = "127.0.0.1", port = 0) {
            installTestPlugins(testConfig(), FakeSessions())
            routing {
                get("/who") { call.respondText("ok") }
                post("/echo") { call.respondText(call.receiveText()) }
            }
        }.start(wait = false)
        try {
            val port = kotlinx.coroutines.runBlocking { server.engine.resolvedConnectors().single().port }
            fun sendRaw(raw: String): String = java.net.Socket("127.0.0.1", port).use { sock ->
                sock.soTimeout = 3000
                sock.getOutputStream().write(raw.toByteArray(Charsets.US_ASCII))
                sock.getOutputStream().flush()
                sock.getInputStream().bufferedReader(Charsets.US_ASCII).readLine().orEmpty()
            }
            val baseHeaders = "Host: ${TestHosts.TAILNET}\r\n" +
                "${TestResolver.LOCAL_PORT_HEADER}: ${TestHosts.PRIVATE_PORT}\r\n" +
                "${TestResolver.PEER_HEADER}: 127.0.0.1\r\n" +
                "X-Forwarded-For: 100.100.1.2\r\n" +
                "Origin: https://${TestHosts.TAILNET}\r\n" +
                "Connection: close\r\n"

            assertTrue(
                sendRaw("POST /echo HTTP/1.1\r\n${baseHeaders}Transfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n").contains("413"),
                "chunked POST must be rejected with 413",
            )
            assertTrue(
                sendRaw("GET /who HTTP/1.1\r\n${baseHeaders}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n").contains("413"),
                "chunked GET must be rejected with 413",
            )
            assertTrue(
                sendRaw("GET /who HTTP/1.1\r\n${baseHeaders}Content-Length: 4\r\n\r\ntest").contains("413"),
                "GET with non-zero Content-Length must be rejected with 413",
            )
        } finally {
            server.stop(100, 500)
        }
    }
}
