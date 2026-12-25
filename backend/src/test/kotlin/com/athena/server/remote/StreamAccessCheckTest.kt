package com.athena.server.remote

import com.athena.server.connectors.HttpFetcher
import com.athena.server.connectors.Loopback
import com.athena.server.connectors.closedPort
import kotlinx.coroutines.runBlocking
import java.net.URI
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

class StreamAccessCheckTest {
    private val http = HttpFetcher()
    private val login = "https://example.cloudflareaccess.com/cdn-cgi/access/login/stream.example.com?kid=1"

    private suspend fun ask(status: Int, location: String?, team: String? = "example.cloudflareaccess.com"): Boolean =
        Loopback { Loopback.Answer(status, headers = listOfNotNull(location?.let { "Location" to it }).toMap()) }
            .use { StreamAccessCheck(http, team).isProtected(it.url()) }

    @Test
    fun `only a redirect to the owner's own Access sign-in page counts`(): Unit = runBlocking {
        val answers = mapOf(
            "the owner's sign-in page" to ask(302, login),
            "the stream itself" to ask(200, null),
            "Access refusing without a sign-in page" to ask(403, null),
            "a page that isn't a redirect" to ask(200, login),
            "someone else's team" to ask(302, login.replace("example.cloud", "other.cloud")),
            "a look-alike host" to ask(302, login.replace(".com/", ".com.evil.test/")),
            "plain http" to ask(302, login.replace("https", "http")),
            "another page of the team" to ask(302, "https://example.cloudflareaccess.com/"),
            "a redirect within the stream" to ask(302, "/login"),
            "no team set" to ask(302, login, team = null),
        )
        assertEquals(setOf("the owner's sign-in page"), answers.filterValues { it }.keys)
    }

    @Test
    fun `no answer is a no`(): Unit = runBlocking {
        assertFalse(StreamAccessCheck(http, "example.cloudflareaccess.com").isProtected(URI("http://127.0.0.1:${closedPort()}/")))
    }
}
