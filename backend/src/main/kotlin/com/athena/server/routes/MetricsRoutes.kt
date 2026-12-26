package com.athena.server.routes

import com.athena.server.config.SecretString
import com.athena.server.crypto.Hashes
import com.athena.server.metrics.MetricsExporter
import com.athena.server.metrics.PrometheusText
import com.athena.server.models.Ingress
import com.athena.server.plugins.ApiException
import com.athena.server.plugins.Errors
import com.athena.server.plugins.RateLimits
import com.athena.server.plugins.client
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get

/**
 * `GET /metrics` for Prometheus, on the private listener only. Mount it at the root, outside `/api` and the session: a
 * scraper has no session, it has the token. Without a token set, and on the tunnel, the page doesn't exist.
 */
fun Route.metricsRoutes(exporter: MetricsExporter, token: SecretString?) {
    rateLimit(RateLimits.METRICS) {
        get("/metrics") {
            if (token == null || call.client.ingress != Ingress.PRIVATE) throw Errors.notFound()
            if (!call.hasToken(token)) {
                call.response.header(HttpHeaders.WWWAuthenticate, "Bearer")
                throw ApiException(HttpStatusCode.Unauthorized, "unauthorized", "Send the metrics token.")
            }
            call.response.header(HttpHeaders.CacheControl, "no-store")
            call.respondText(exporter.render(), ContentType.parse(PrometheusText.CONTENT_TYPE))
        }
    }
}

private fun ApplicationCall.hasToken(token: SecretString): Boolean {
    val header = request.headers.getAll(HttpHeaders.Authorization)?.singleOrNull()?.takeIf { it.length <= 1024 } ?: return false
    if (!header.startsWith("Bearer ", ignoreCase = true)) return false
    // Hashed first, so not even the length of the real token can be measured.
    return Hashes.equal(Hashes.sha256(header.substring(7).trim()), Hashes.sha256(token.value))
}
