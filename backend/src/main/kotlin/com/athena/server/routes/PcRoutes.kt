package com.athena.server.routes

import com.athena.server.plugins.ApiException
import com.athena.server.plugins.Errors
import com.athena.server.plugins.RateLimits
import com.athena.server.plugins.actor
import com.athena.server.plugins.lockdownGuarded
import com.athena.server.services.AtMostEvery
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.LockdownService
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import com.athena.server.services.PcMonitor
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import java.time.Clock
import kotlin.math.round
import kotlin.time.Duration.Companion.minutes

@Serializable
data class PcView(
    val lockdown: Boolean,
    /** `asleep`, `waking` or `awake`. Null when no PC is set up. The only field that stays visible in Lockdown. */
    val state: String?,
    val stateSince: Long? = null,
    /** Null when unknown, which is not the same as 0. */
    val watts: Double? = null,
    val wattsEstimated: Boolean? = null,
    val cpuWatts: Double? = null,
    val gpuWatts: Double? = null,
    val cpuTempC: Double? = null,
    val gpuTempC: Double? = null,
    val sunshineUp: Boolean? = null,
    val lhmUp: Boolean? = null,
    val streaming: Boolean? = null,
    val address: String? = null,
    val checkedAt: Long? = null,
) {
    companion object {
        /** [hide] is true while Lockdown is on. */
        fun of(pc: PcMonitor, address: String?, hide: Boolean): PcView {
            if (!pc.configured) return PcView(hide, null)
            val s = pc.current()
            val state = s.state.name.lowercase()
            if (hide) return PcView(true, state)
            return PcView(
                lockdown = false,
                state = state,
                stateSince = s.stateSince,
                watts = s.watts.rounded(),
                wattsEstimated = s.wattsEstimated,
                cpuWatts = s.cpuWatts.rounded(),
                gpuWatts = s.gpuWatts.rounded(),
                cpuTempC = s.cpuTempC.rounded(),
                gpuTempC = s.gpuTempC.rounded(),
                sunshineUp = s.sunshineUp,
                lhmUp = s.lhmUp,
                streaming = s.streaming,
                address = address,
                checkedAt = s.checkedAt.takeIf { it > 0 },
            )
        }
    }
}

private fun Double?.rounded(): Double? = this?.let { round(it * 10) / 10 }

/** The Windows PC. [address] is its LAN address from the configuration, shown for reference only. */
fun Route.pcRoutes(pc: PcMonitor, address: String?, lockdown: LockdownService, audit: AuditLog, notifier: Notifier, clock: Clock) {
    val wakeNotice = AtMostEvery(10.minutes, clock)

    rateLimit(RateLimits.READ) {
        get("/pc") { call.respond(PcView.of(pc, address, lockdown.isOn())) }
    }

    lockdownGuarded(lockdown) {
        rateLimit(RateLimits.WAKE) {
            post("/pc/wake") {
                if (!pc.configured) throw Errors.notConfigured("Wake-on-LAN")
                val actor = call.actor()
                // Finished and recorded even if the client hangs up half-way.
                withContext(NonCancellable) {
                    try {
                        pc.wake(actor)
                    } catch (e: ApiException) {
                        audit.record(AuditType.PC_WAKE, actor, mapOf("result" to e.code))
                        throw e
                    }
                    // Every wake is in the audit log. The phone needs no more than this, or its service would stop taking alerts.
                    if (wakeNotice.take()) {
                        notifier.send(Notification("PC wake", "Athena sent a wake packet to your PC.", tags = listOf("computer")))
                    }
                    audit.record(AuditType.PC_WAKE, actor, mapOf("result" to "sent"))
                }
                call.respond(PcView.of(pc, address, hide = false))
            }
        }
    }
}
