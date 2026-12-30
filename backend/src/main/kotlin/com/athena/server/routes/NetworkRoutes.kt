package com.athena.server.routes

import com.athena.server.connectors.PiholeClient
import com.athena.server.plugins.ApiException
import com.athena.server.plugins.Errors
import com.athena.server.plugins.RateLimits
import com.athena.server.plugins.actor
import com.athena.server.plugins.lockdownGuarded
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.LockdownService
import com.athena.server.services.PiholeMonitor
import io.ktor.http.HttpStatusCode
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.put
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable

@Serializable
data class NetworkPoint(val at: Long, val total: Long, val blocked: Long)

@Serializable
data class NetworkView(
    val lockdown: Boolean,
    /** Pi-hole is blocking. Null when it can't be read or isn't set up. The only field that stays visible in Lockdown. */
    val blocking: Boolean?,
    val configured: Boolean? = null,
    val resumesAt: Long? = null,
    val queries24h: Long? = null,
    val blocked24h: Long? = null,
    val series: List<NetworkPoint>? = null,
    val checkedAt: Long? = null,
) {
    companion object {
        /** [hide] is true while Lockdown is on. */
        fun of(pihole: PiholeMonitor, hide: Boolean): NetworkView {
            val s = pihole.current()
            if (hide) return NetworkView(true, s?.blocking)
            return NetworkView(
                lockdown = false,
                blocking = s?.blocking,
                configured = pihole.configured,
                resumesAt = s?.resumesAt,
                queries24h = s?.queries24h,
                blocked24h = s?.blocked24h,
                series = s?.series.orEmpty().map { NetworkPoint(it.at, it.total, it.blocked) },
                checkedAt = s?.checkedAt,
            )
        }
    }
}

/** [durationSeconds] pauses blocking for that long. Without it, a pause lasts until blocking is turned on again. */
@Serializable
data class BlockingRequest(val enabled: Boolean, val durationSeconds: Long? = null)

fun Route.networkRoutes(pihole: PiholeClient, lockdown: LockdownService, audit: AuditLog) {
    rateLimit(RateLimits.READ) {
        get("/network") { call.respond(NetworkView.of(pihole, lockdown.isOn())) }
    }

    lockdownGuarded(lockdown) {
        rateLimit(RateLimits.ACTION) {
            put("/pihole/blocking") {
                if (!pihole.configured) throw Errors.notConfigured("Pi-hole")
                val body = call.receive<BlockingRequest>()
                val detail = buildMap {
                    put("blocking", if (body.enabled) "on" else "off")
                    body.durationSeconds?.let { put("seconds", "$it") }
                }
                // Finished and recorded even if the client hangs up half-way.
                withContext(NonCancellable) {
                    try {
                        pihole.setBlocking(body.enabled, body.durationSeconds)
                    } catch (e: ApiException) {
                        // A request that was never valid changed nothing, so there is nothing to record.
                        if (e.status != HttpStatusCode.BadRequest) audit.record(AuditType.PIHOLE_CHANGED, call.actor(), detail + ("result" to e.code))
                        throw e
                    }
                    audit.record(AuditType.PIHOLE_CHANGED, call.actor(), detail + ("result" to "done"))
                }
                call.respond(NetworkView.of(pihole, hide = false))
            }
        }
    }
}
