package com.athena.server.routes

import com.athena.server.audit.AuditReader
import com.athena.server.plugins.Errors
import com.athena.server.plugins.RateLimits
import com.athena.server.services.LockdownService
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import kotlinx.serialization.Serializable

@Serializable
data class AuditItem(
    /** The place in the log. Always one more than the entry before it. */
    val id: Long,
    val at: Long,
    val type: String,
    val userId: Long?,
    /** The public id from the device list. */
    val sessionId: String?,
    val ip: String?,
    val ingress: String?,
    val detail: Map<String, String>,
)

/** [entries] is hidden (null) while Lockdown is on. [nextBefore] is the `before` of the next page, null on the last. */
@Serializable
data class AuditListResponse(val lockdown: Boolean, val entries: List<AuditItem>?, val nextBefore: Long?)

/** The security log, newest first: `GET /audit?before=<id>&limit=<1..100>`. */
fun Route.auditRoutes(reader: AuditReader, lockdown: LockdownService) {
    rateLimit(RateLimits.READ) {
        get("/audit") {
            val before = call.request.queryParameters["before"]?.let {
                it.toLongOrNull()?.takeIf { id -> id > 0 } ?: throw Errors.badRequest("before must be an entry number.")
            }
            val limit = call.request.queryParameters["limit"]?.let {
                it.toIntOrNull()?.takeIf { n -> n in 1..AuditReader.MAX_LIMIT } ?: throw Errors.badRequest("limit must be 1 to ${AuditReader.MAX_LIMIT}.")
            } ?: DEFAULT_LIMIT
            if (lockdown.isOn()) {
                call.respond(AuditListResponse(lockdown = true, entries = null, nextBefore = null))
                return@get
            }
            val page = reader.page(before, limit)
            call.respond(
                AuditListResponse(
                    lockdown = false,
                    entries = page.entries.map { AuditItem(it.id, it.at, it.type, it.userId, it.sessionId, it.ip, it.ingress, it.detail) },
                    nextBefore = page.nextBefore,
                ),
            )
        }
    }
}

private const val DEFAULT_LIMIT = 50
