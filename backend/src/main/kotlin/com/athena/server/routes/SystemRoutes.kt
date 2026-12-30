package com.athena.server.routes

import com.athena.server.plugins.RateLimits
import com.athena.server.services.LockdownService
import com.athena.server.services.PiMonitor
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import kotlinx.serialization.Serializable
import kotlin.math.round

@Serializable
data class SystemView(
    val lockdown: Boolean,
    /** False when the root filesystem went read-only. The only field that stays visible in Lockdown. */
    val sdWritable: Boolean?,
    val cpuTempC: Double? = null,
    val load1: Double? = null,
    val memUsedPercent: Double? = null,
    val diskUsedPercent: Double? = null,
    val throttled: Boolean? = null,
    val underVoltage: Boolean? = null,
    val underVoltageSinceBoot: Boolean? = null,
    val watts: Double? = null,
    /** The router and switches, if the owner set it. */
    val networkWatts: Double? = null,
    val clockSynced: Boolean? = null,
    val checkedAt: Long? = null,
) {
    companion object {
        /** [hide] is true while Lockdown is on. */
        fun of(pi: PiMonitor, networkWatts: Double?, hide: Boolean): SystemView {
            val s = pi.current()
            if (hide || s == null) return SystemView(hide, s?.sd?.writable, networkWatts = networkWatts.takeUnless { hide })
            return SystemView(
                lockdown = false,
                sdWritable = s.sd?.writable,
                cpuTempC = s.cpuTempC.rounded(),
                load1 = s.load1,
                memUsedPercent = s.memUsedPercent.rounded(),
                diskUsedPercent = s.diskUsedPercent.rounded(),
                throttled = s.throttledNow,
                underVoltage = s.underVoltageNow,
                underVoltageSinceBoot = s.underVoltageSinceBoot,
                watts = s.watts.rounded(),
                networkWatts = networkWatts,
                clockSynced = s.clockSynced,
                checkedAt = s.checkedAt,
            )
        }
    }
}

private fun Double?.rounded(): Double? = this?.let { round(it * 10) / 10 }

/** The Pi's own health. */
fun Route.systemRoutes(pi: PiMonitor, networkWatts: Double?, lockdown: LockdownService) {
    rateLimit(RateLimits.READ) {
        get("/system") { call.respond(SystemView.of(pi, networkWatts, lockdown.isOn())) }
    }
}
