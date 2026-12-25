package com.athena.server.remote

import com.athena.server.connectors.HttpFetcher
import java.net.URI
import kotlin.time.Duration.Companion.seconds

/** Whether Cloudflare Access really stands in front of the stream. */
interface StreamAccess {
    /** Athena knows which sign-in page to expect. */
    val configured: Boolean

    /** Anything but a clear yes is a no. */
    suspend fun isProtected(stream: URI): Boolean
}

/**
 * Asks the stream's address for its page without signing in, like anyone on the internet could, and expects Cloudflare
 * Access to answer with a redirect to the owner's own sign-in page. Access answers before the tunnel is asked, so this
 * works, and is done, while the tunnel is still down.
 *
 * Athena's own Access settings say nothing about the stream: it is another host name with its own Access application,
 * and a forgotten one would put the PC's screen on the internet.
 */
class StreamAccessCheck(private val http: HttpFetcher, private val teamDomain: String?) : StreamAccess {
    override val configured: Boolean get() = teamDomain != null

    override suspend fun isProtected(stream: URI): Boolean {
        val team = teamDomain ?: return false
        val answer = http.send("GET", stream, timeout = TIMEOUT, maxBody = MAX_BODY) ?: return false
        if (answer.status !in REDIRECTS) return false
        val target = answer.location?.let { runCatching { stream.resolve(it) }.getOrNull() } ?: return false
        return target.scheme.equals("https", ignoreCase = true) && target.host.equals(team, ignoreCase = true) &&
            target.path.orEmpty().startsWith("/cdn-cgi/access/")
    }

    private companion object {
        val TIMEOUT = 8.seconds
        val REDIRECTS = setOf(302, 303, 307)
        const val MAX_BODY = 256 * 1024
    }
}
