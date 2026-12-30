package com.athena.server.routes

import com.athena.server.killswitch.UnitState
import com.athena.server.plugins.RateLimits
import com.athena.server.plugins.actor
import com.athena.server.plugins.client
import com.athena.server.plugins.lockdownGuarded
import com.athena.server.plugins.requireElevated
import com.athena.server.plugins.user
import com.athena.server.remote.RemoteDesktopService
import com.athena.server.services.LockdownService
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import kotlinx.serialization.Serializable
import java.time.Clock

@Serializable
data class RemoteGateItem(val id: String, val label: String, val ok: Boolean, val reason: String? = null)

/** While Lockdown is on only [lockdown] and [ready] are set; everything else is null. */
@Serializable
data class RemoteResponse(
    val lockdown: Boolean,
    /** A launch from this session would be allowed now. */
    val ready: Boolean,
    val gates: List<RemoteGateItem>? = null,
    val open: Boolean? = null,
    val openedAt: Long? = null,
    /** When the stream's tunnel closes if no stream runs until then. */
    val closesAt: Long? = null,
    /** Null when it can't be told. */
    val streaming: Boolean? = null,
    /** `stopped`, `running`, `unknown` or `not_set_up`. */
    val tunnel: String? = null,
    val note: String? = null,
)

@Serializable
data class RemoteLaunchResponse(val url: String, val pcWaking: Boolean, val idleMinutes: Int)

@Serializable
data class RemoteStopResponse(val tunnel: String, val problem: String? = null)

private const val TAILSCALE_NOTE = "Over Tailscale the stream can be opened without Athena. Tailscale's access rules decide who can reach it."

/** The remote desktop gate (DESIGN.md §11). Starting it needs a fresh second factor, stopping it doesn't. */
fun Route.remoteRoutes(remote: RemoteDesktopService, lockdown: LockdownService, clock: Clock) {
    rateLimit(RateLimits.READ) {
        get("/remote") {
            if (lockdown.isOn()) return@get call.respond(RemoteResponse(lockdown = true, ready = false))
            val gates = remote.gates(call.user)
            val open = remote.open()
            call.respond(
                RemoteResponse(
                    lockdown = false,
                    ready = gates.all { it.ok },
                    gates = gates.map { RemoteGateItem(it.id, it.label, it.ok, it.reason) },
                    open = open != null,
                    openedAt = open?.startedAt,
                    closesAt = open?.closesAt,
                    streaming = remote.streaming(),
                    tunnel = remote.tunnelState.wire,
                    note = TAILSCALE_NOTE,
                ),
            )
        }
    }

    // Stopping is always safe, even if Lockdown is on and the tunnel failed to close automatically.
    rateLimit(RateLimits.ACTION) {
        post("/remote/stop") {
            val state = remote.stop(call.actor())
            val problem = when (state) {
                UnitState.RUNNING -> "The stream's tunnel is still running. Athena keeps trying to stop it."
                UnitState.UNKNOWN -> "The stream's tunnel is still closing."
                else -> null
            }
            call.respond(RemoteStopResponse(state.wire, problem))
        }
    }

    lockdownGuarded(lockdown) {
        rateLimit(RateLimits.WAKE) {
            route("/remote") {
                post("/launch") {
                    call.requireElevated(clock)
                    val launched = remote.launch(call.user, call.client)
                    call.respond(RemoteLaunchResponse(launched.url, launched.pcWaking, launched.idleMinutes))
                }
            }
        }
    }
}
