package com.athena.server.routes

import com.athena.server.models.Ingress
import com.athena.server.models.Place
import com.athena.server.plugins.Errors
import com.athena.server.plugins.RateLimits
import com.athena.server.plugins.client
import com.athena.server.repository.Database
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import kotlinx.serialization.Serializable

@Serializable
data class HealthResponse(val status: String)

/**
 * `/healthz` says only that the process answers (safe for anything to probe). `/readyz` also checks the database
 * and is only answered on the private listener to the Pi itself (for systemd or a local monitor).
 */
fun Route.healthRoutes(db: Database) {
    rateLimit(RateLimits.STATIC) {
        get("/healthz") { call.respond(HealthResponse("ok")) }
        get("/readyz") {
            if (call.client.ingress != Ingress.PRIVATE || call.client.place != Place.LOCAL) throw Errors.notFound()
            db.read { c -> c.createStatement().use { it.executeQuery("SELECT 1").use { rs -> rs.next() } } }
            call.respond(HealthResponse("ready"))
        }
    }
}
