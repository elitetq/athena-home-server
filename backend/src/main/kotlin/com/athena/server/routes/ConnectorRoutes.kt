package com.athena.server.routes

import com.athena.server.plugins.RateLimits
import com.athena.server.services.ConnectorStatusSource
import com.athena.server.services.LockdownService
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import kotlinx.serialization.Serializable

@Serializable
data class ConnectorView(
    val id: String,
    val label: String,
    /** `ok`, `degraded`, `down`, `disabled` or `auth_failed`. */
    val health: String? = null,
    val detail: String? = null,
    val checkedAt: Long? = null,
)

@Serializable
data class ConnectorsView(val lockdown: Boolean, val connectors: List<ConnectorView>)

/** The status of every connector. In Lockdown only the names are left, which are the same on every Athena. */
fun Route.connectorRoutes(connectors: ConnectorStatusSource, lockdown: LockdownService) {
    rateLimit(RateLimits.READ) {
        get("/connectors") {
            val hide = lockdown.isOn()
            call.respond(ConnectorsView(hide, connectorViews(connectors, hide)))
        }
    }
}

/** For `GET /connectors`, and for the dashboard state. */
fun connectorViews(connectors: ConnectorStatusSource, hide: Boolean): List<ConnectorView> = connectors.statuses().map { s ->
    if (hide) ConnectorView(s.id, s.label)
    else ConnectorView(s.id, s.label, s.health.name.lowercase(), s.detail, s.checkedAt)
}
