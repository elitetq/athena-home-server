package com.athena.server.routes

import com.athena.server.auth.SessionService
import com.athena.server.models.OkResponse
import com.athena.server.plugins.Errors
import com.athena.server.plugins.RateLimits
import com.athena.server.plugins.SESSION_COOKIE
import com.athena.server.plugins.actor
import com.athena.server.plugins.lockdownGuarded
import com.athena.server.plugins.user
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.LockdownService
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.delete
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.serialization.Serializable

@Serializable
data class SessionItem(
    val name: String,
    val place: String,
    val current: Boolean,
    /** The rest is hidden (null) while Lockdown is on. */
    val id: String? = null,
    val ip: String? = null,
    val country: String? = null,
    val createdAt: Long? = null,
    val lastSeenAt: Long? = null,
    val flagged: Boolean? = null,
)

@Serializable
data class SessionList(val lockdown: Boolean, val sessions: List<SessionItem>)

@Serializable
data class SignedOutCount(val signedOut: Int)

/** The device list. Only ever the signed-in user's own sessions. */
fun Route.sessionRoutes(sessions: SessionService, lockdown: LockdownService, audit: AuditLog) {
    rateLimit(RateLimits.READ) {
        get("/sessions") {
            val me = call.user
            val hide = lockdown.isOn()
            val items = sessions.list(me.userId).map { s ->
                val shown = SessionItem(name = s.deviceLabel, place = s.place.label, current = s.publicId == me.sessionId)
                if (hide) shown else shown.copy(
                    id = s.publicId,
                    ip = s.ip,
                    country = s.country,
                    createdAt = s.createdAt,
                    lastSeenAt = s.lastSeenAt,
                    flagged = s.flagged,
                )
            }
            call.respond(SessionList(hide, items))
        }
    }

    lockdownGuarded(lockdown) {
        rateLimit(RateLimits.ACTION) {
            delete("/sessions/{id}") {
                val me = call.user
                val id = call.parameters["id"]?.takeIf { it.length in 8..32 } ?: throw Errors.notFound()
                if (!sessions.revokeOwn(me.userId, id)) throw Errors.notFound()
                audit.record(AuditType.SESSION_REVOKED, call.actor(), mapOf("session" to id, "reason" to "signed out from the device list"))
                if (id == me.sessionId) call.expireCookie(SESSION_COOKIE)
                call.respond(OkResponse())
            }
            post("/sessions/sign-out-others") {
                val me = call.user
                call.respond(SignedOutCount(sessions.revokeAllForUser(me.userId, me.sessionId, "signed out other devices")))
            }
        }
    }
}
