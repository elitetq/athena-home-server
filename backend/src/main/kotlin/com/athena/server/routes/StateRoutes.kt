package com.athena.server.routes

import com.athena.server.connectors.ServicePoller
import com.athena.server.metrics.HistoryService
import com.athena.server.metrics.SdWearService
import com.athena.server.metrics.SettingsService
import com.athena.server.plugins.RateLimits
import com.athena.server.remote.RemoteDesktopService
import com.athena.server.services.ConnectorStatusSource
import com.athena.server.services.KillSwitchStatus
import com.athena.server.services.LockdownService
import com.athena.server.services.PcMonitor
import com.athena.server.services.PiMonitor
import com.athena.server.services.PiholeMonitor
import com.athena.server.watchdog.AlertService
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import kotlinx.serialization.Serializable
import java.time.Clock

@Serializable
data class SiteView(val name: String, val theme: String, val pricePerKwh: Double?)

@Serializable
data class KillSwitchView(
    val engaged: Boolean,
    /** Engaged, but a tunnel service was still running at the last check. */
    val tunnelStillUp: Boolean?,
)

@Serializable
data class RemoteView(val enabled: Boolean, val open: Boolean, val closesAt: Long?, val streaming: Boolean?)

/**
 * What the dashboard polls. While Lockdown is on, only what the design allows is filled in (DESIGN.md §5): the site's
 * name and theme, the PC's state, the mail service, Pi-hole on or off, whether the SD card can be written, and the
 * titles of alerts. Everything else is null.
 */
@Serializable
data class StateResponse(
    val at: Long,
    val lockdown: Boolean,
    val site: SiteView,
    val killSwitch: KillSwitchView,
    val pc: PcView,
    val network: NetworkView,
    val system: SystemView,
    val sd: SdResponse,
    val services: List<ServiceView>,
    val alerts: List<AlertItem>,
    val connectors: List<ConnectorView>?,
    val remote: RemoteView?,
    /** Labels only, never addresses. */
    val mailAccounts: List<String>?,
    /** Energy since midnight. */
    val todayKwh: Double?,
)

class StateRouteDeps(
    val clock: Clock,
    val lockdown: LockdownService,
    val killSwitch: KillSwitchStatus,
    val settings: SettingsService,
    val pc: PcMonitor,
    val pcAddress: String?,
    val pihole: PiholeMonitor,
    val pi: PiMonitor,
    val networkWatts: Double?,
    val sd: SdWearService,
    val services: ServicePoller,
    val alerts: AlertService,
    val connectors: ConnectorStatusSource,
    val remote: RemoteDesktopService,
    val remoteEnabled: Boolean,
    val mailAccounts: List<String>,
    val history: HistoryService,
)

/** The service that stays visible in Lockdown. The same id as in `ATHENA_SERVICES`. */
private const val MAIL_SERVICE = "mail-mcp"

/** `GET /state`. Answers from what the pollers last read, so it never waits for the network. */
fun Route.stateRoutes(d: StateRouteDeps) {
    rateLimit(RateLimits.READ) {
        get("/state") { call.respond(state(d)) }
    }
}

private suspend fun state(d: StateRouteDeps): StateResponse {
    // Read once, so one answer is never half hidden.
    val hide = d.lockdown.isOn()
    val site = d.settings.current()
    return StateResponse(
        at = d.clock.millis(),
        lockdown = hide,
        site = SiteView(site.siteName, site.theme, site.pricePerKwh.takeUnless { hide }),
        killSwitch = KillSwitchView(d.killSwitch.engaged, d.killSwitch.tunnelStillUp.takeUnless { hide }),
        pc = PcView.of(d.pc, d.pcAddress, hide),
        network = NetworkView.of(d.pihole, hide),
        system = SystemView.of(d.pi, d.networkWatts, hide),
        sd = sdResponse(d.sd.status(), hide),
        services = d.services.current().filter { !hide || it.id == MAIL_SERVICE }
            .map { s -> ServiceView.of(s).let { if (hide) it.copy(checkedAt = null) else it } },
        alerts = alertList(d.alerts.open(), hide).alerts,
        connectors = if (hide) null else connectorViews(d.connectors, hide = false),
        remote = if (hide) null else remoteView(d),
        mailAccounts = d.mailAccounts.takeUnless { hide },
        todayKwh = if (hide) null else d.history.todayKwh(),
    )
}

private fun remoteView(d: StateRouteDeps): RemoteView {
    val open = d.remote.open()
    return RemoteView(d.remoteEnabled, open != null, open?.closesAt, d.remote.streaming())
}
