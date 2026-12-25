package com.athena.server.routes

import com.athena.server.config.ServiceVerb
import com.athena.server.connectors.ServicePoller
import com.athena.server.plugins.ApiException
import com.athena.server.plugins.Errors
import com.athena.server.plugins.RateLimits
import com.athena.server.plugins.actor
import com.athena.server.plugins.lockdownGuarded
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.LockdownService
import com.athena.server.services.ServiceState
import io.ktor.http.HttpStatusCode
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.post
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable

@Serializable
data class ServiceView(
    val id: String,
    val label: String,
    /** Null when systemd couldn't say. */
    val active: Boolean?,
    val checkedAt: Long?,
) {
    companion object {
        fun of(s: ServiceState) = ServiceView(s.id, s.label, s.active, s.checkedAt.takeIf { it > 0 })
    }
}

private val VERBS = ServiceVerb.entries.associateBy { it.name.lowercase() }

/** Starts, stops and restarts the services in the configuration. A request names an id, never a systemd unit. */
fun Route.serviceRoutes(services: ServicePoller, lockdown: LockdownService, audit: AuditLog) {
    lockdownGuarded(lockdown) {
        rateLimit(RateLimits.ACTION) {
            post("/services/{id}/{verb}") {
                val id = call.parameters["id"] ?: throw Errors.notFound()
                val verb = VERBS[call.parameters["verb"]] ?: throw Errors.notFound()
                val detail = mapOf("service" to id, "action" to verb.name.lowercase())
                // Finished and recorded even if the client hangs up half-way.
                val state = withContext(NonCancellable) {
                    val state = try {
                        services.act(id, verb)
                    } catch (e: ApiException) {
                        // Only ids from the configuration are recorded, never whatever text a request sent.
                        if (e.status != HttpStatusCode.NotFound) audit.record(AuditType.SERVICE_ACTION, call.actor(), detail + ("result" to e.code))
                        throw e
                    }
                    audit.record(AuditType.SERVICE_ACTION, call.actor(), detail + ("result" to "done"))
                    state
                }
                call.respond(ServiceView.of(state))
            }
        }
    }
}
