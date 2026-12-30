package com.athena.server.routes

import com.athena.server.metrics.SettingsService
import com.athena.server.metrics.SiteSettings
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
import io.ktor.server.routing.patch
import io.ktor.server.routing.route
import kotlinx.serialization.Serializable

@Serializable
data class SettingsResponse(
    val siteName: String,
    val theme: String,
    /** Hidden (null) while Lockdown is on. */
    val pricePerKwh: Double?,
)

/** A setting that is left out (or null) stays as it is. */
@Serializable
data class SettingsPatch(val siteName: String? = null, val theme: String? = null, val pricePerKwh: Double? = null)

/** The dashboard name, the colour scheme and the electricity price. */
fun Route.settingsRoutes(settings: SettingsService, lockdown: LockdownService, audit: AuditLog) {
    route("/settings") {
        rateLimit(RateLimits.READ) {
            get { call.respond(settings.current().response(lockdown.isOn())) }
        }

        lockdownGuarded(lockdown) {
            rateLimit(RateLimits.ACTION) {
                patch {
                    val body = call.receive<SettingsPatch>()
                    val result = settings.update(body.siteName, body.theme, body.pricePerKwh)
                    if (result.changed.isNotEmpty()) audit.record(AuditType.SETTINGS_CHANGED, call.actor(), result.changed)
                    call.respond(result.settings.response(hide = false))
                }
            }
        }
    }
}

private fun SiteSettings.response(hide: Boolean) = SettingsResponse(siteName, theme, pricePerKwh.takeUnless { hide })
