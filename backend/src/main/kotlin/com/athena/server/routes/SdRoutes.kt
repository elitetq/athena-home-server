package com.athena.server.routes

import com.athena.server.metrics.EnduranceUnit
import com.athena.server.metrics.SdStatus
import com.athena.server.metrics.SdWearService
import com.athena.server.plugins.Errors
import com.athena.server.plugins.RateLimits
import com.athena.server.plugins.actor
import com.athena.server.plugins.lockdownGuarded
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.LockdownService
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.put
import io.ktor.server.routing.route
import kotlinx.serialization.Serializable

/** Only [writable] is filled in while Lockdown is on. */
@Serializable
data class SdResponse(
    val lockdown: Boolean,
    val writable: Boolean?,
    val writtenBytes: Long? = null,
    val leftBytes: Long? = null,
    val percentUsed: Double? = null,
    /** The rated endurance as typed: [rated] in [unit] (`GB` or `TB`). */
    val rated: Double? = null,
    val unit: String? = null,
    val daysLeft: Long? = null,
    /** Card errors since the Pi started. */
    val errors: Int? = null,
    val undoUntil: Long? = null,
)

@Serializable
data class EnduranceRequest(val rated: Double, val unit: String)

/** For `GET /sd`, and for the dashboard state. */
fun sdResponse(s: SdStatus, lockdown: Boolean): SdResponse = if (lockdown) {
    SdResponse(lockdown = true, writable = s.writable)
} else {
    SdResponse(
        lockdown = false,
        writable = s.writable,
        writtenBytes = s.writtenBytes,
        leftBytes = s.leftBytes,
        percentUsed = s.percentUsed,
        rated = s.endurance.rated,
        unit = s.endurance.unit.name,
        daysLeft = s.daysLeft,
        errors = s.errors,
        undoUntil = s.undoUntil,
    )
}

/** SD card wear: how much was written, the rated endurance, and starting again for a new card. */
fun Route.sdRoutes(sd: SdWearService, lockdown: LockdownService, audit: AuditLog) {
    route("/sd") {
        rateLimit(RateLimits.READ) {
            get { call.respond(sdResponse(sd.status(), lockdown.isOn())) }
        }

        lockdownGuarded(lockdown) {
            rateLimit(RateLimits.ACTION) {
                put("/endurance") {
                    val body = call.receive<EnduranceRequest>()
                    val unit = EnduranceUnit.entries.firstOrNull { it.name == body.unit } ?: throw Errors.badRequest("The unit must be GB or TB.")
                    val now = sd.setEndurance(body.rated, unit)
                    audit.record(AuditType.SD_ENDURANCE_CHANGED, call.actor(), mapOf("rated" to "${now.rated} ${now.unit}"))
                    call.respond(sdResponse(sd.status(), lockdown = false))
                }
                post("/reset") {
                    sd.reset()
                    audit.record(AuditType.SD_RESET, call.actor())
                    call.respond(sdResponse(sd.status(), lockdown = false))
                }
                post("/reset/undo") {
                    sd.undoReset()
                    audit.record(AuditType.SD_RESET_UNDONE, call.actor())
                    call.respond(sdResponse(sd.status(), lockdown = false))
                }
            }
        }
    }
}
