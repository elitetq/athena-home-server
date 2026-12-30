package com.athena.server.routes

import com.athena.server.crypto.MasterKey
import com.athena.server.killswitch.KillSwitchService
import com.athena.server.plugins.Errors
import com.athena.server.plugins.RateLimits
import com.athena.server.plugins.actor
import com.athena.server.plugins.client
import com.athena.server.plugins.requireElevated
import com.athena.server.plugins.requirePrivateIngress
import com.athena.server.plugins.user
import com.athena.server.services.LockdownService
import com.athena.server.services.MasterPasswordCheck
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.post
import kotlinx.serialization.Serializable
import java.time.Clock

/** [tunnel] and [stream] are `stopped`, `running`, `unknown` or `not_set_up`. [problems] can be shown as they are. */
@Serializable
data class KillSwitchResponse(
    val engaged: Boolean,
    val lockdown: Boolean,
    val tunnel: String,
    val stream: String? = null,
    val problems: List<String> = emptyList(),
)

/**
 * Engaging is an emergency: any signed-in session can do it, also in Lockdown, with no step-up and no rate limit that
 * earlier requests could have used up (presses at the same moment share one run). Releasing needs everything:
 * Tailscale or the Pi itself, a fresh second factor and the master password.
 */
fun Route.killSwitchRoutes(killSwitch: KillSwitchService, lockdown: LockdownService, master: MasterPasswordCheck, clock: Clock) {
    rateLimit(RateLimits.EMERGENCY) {
        post("/killswitch") {
            val done = killSwitch.engage(call.actor(), "button")
            call.respond(KillSwitchResponse(true, done.lockdown, done.tunnel.wire, done.stream.wire, done.problems))
        }
    }

    rateLimit(RateLimits.SECOND_FACTOR) {
        post("/killswitch/release") {
            call.requirePrivateIngress()
            call.requireElevated(clock)
            val body = call.receive<MasterRequest>()
            if (body.masterPassword.length !in 1..MasterKey.MAX_LENGTH) throw Errors.badRequest()
            if (!killSwitch.engaged) throw Errors.conflict("The kill switch isn't on.", "not_engaged")
            // Before the password check, which takes a second or more: a press in that time must win.
            val asOf = killSwitch.presses()
            if (!master.check(call.user, call.client, body.masterPassword)) throw Errors.signInFailed()
            val released = killSwitch.release(call.actor(), asOf)
            call.respond(KillSwitchResponse(false, lockdown.isOn(), released.tunnel.wire))
        }
    }
}
