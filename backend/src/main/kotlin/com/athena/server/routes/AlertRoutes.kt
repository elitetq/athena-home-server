package com.athena.server.routes

import com.athena.server.models.OkResponse
import com.athena.server.plugins.Errors
import com.athena.server.plugins.RateLimits
import com.athena.server.plugins.actor
import com.athena.server.plugins.lockdownGuarded
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.LockdownService
import com.athena.server.watchdog.AlertService
import com.athena.server.watchdog.DismissResult
import com.athena.server.watchdog.OpenAlert
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import kotlinx.serialization.Serializable

/** Only [title] is filled in while Lockdown is on. */
@Serializable
data class AlertItem(
    val title: String,
    val id: Long? = null,
    /** What raised it, so the page can offer the right button (`unfamiliar_sign_in`: review the devices). */
    val rule: String? = null,
    /** `crit`, `warn` or `info`. */
    val level: String? = null,
    val detail: String? = null,
    /** The part of the dashboard it belongs to: `pc`, `mcp`, `hole` or `sd`. */
    val node: String? = null,
    /** It goes away by itself when the problem does. */
    val live: Boolean? = null,
    val canDismiss: Boolean? = null,
    val at: Long? = null,
)

@Serializable
data class AlertList(val lockdown: Boolean, val alerts: List<AlertItem>)

/** For `GET /alerts`, and for the dashboard state. */
fun alertList(alerts: List<OpenAlert>, lockdown: Boolean) = AlertList(lockdown, alerts.map { a ->
    if (lockdown) {
        AlertItem(a.text.title)
    } else {
        AlertItem(
            title = a.text.title,
            id = a.id,
            rule = a.key.rule,
            level = a.text.level.name.lowercase(),
            detail = a.text.detail,
            node = a.text.node,
            live = a.live,
            canDismiss = !a.live && a.id != null,
            at = a.at,
        )
    }
})

/** Watchdog's open alerts, critical first. */
fun Route.alertRoutes(alerts: AlertService, lockdown: LockdownService, audit: AuditLog) {
    route("/alerts") {
        rateLimit(RateLimits.READ) {
            get { call.respond(alertList(alerts.open(), lockdown.isOn())) }
        }

        lockdownGuarded(lockdown) {
            rateLimit(RateLimits.ACTION) {
                post("/{id}/dismiss") {
                    val id = call.parameters["id"]?.toLongOrNull() ?: throw Errors.notFound()
                    when (alerts.dismiss(id)) {
                        DismissResult.NOT_FOUND -> throw Errors.notFound()
                        DismissResult.STILL_TRUE ->
                            throw Errors.conflict("This goes away by itself once the problem is fixed.", "alert_is_live")
                        DismissResult.DISMISSED -> audit.record(AuditType.ALERT_DISMISSED, call.actor(), mapOf("alert" to "$id"))
                    }
                    call.respond(OkResponse())
                }
            }
        }
    }
}
