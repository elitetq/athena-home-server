package com.athena.server.connectors

import com.athena.server.services.ConnectorHealth
import com.athena.server.services.ConnectorStatus
import com.athena.server.services.ConnectorStatusSource
import java.time.Clock
import kotlin.time.Duration.Companion.minutes

/**
 * Every connector in one list, in the order of DESIGN.md §8. Each part of the server reports its own connectors; this
 * puts them together and catches a poller that stopped: a status that hasn't been renewed can't be trusted.
 */
class ConnectorRegistry(private val sources: List<ConnectorStatusSource>, private val clock: Clock) : ConnectorStatusSource {
    override fun statuses(): List<ConnectorStatus> {
        val now = clock.millis()
        return sources.flatMap { it.statuses() }
            .map { s -> if (isStale(s, now)) s.copy(health = ConnectorHealth.DEGRADED, detail = "Not checked for a while.") else s }
            .sortedBy { s -> ORDER.indexOf(s.id).let { if (it < 0) ORDER.size else it } }
    }

    private fun isStale(s: ConnectorStatus, now: Long): Boolean =
        s.health == ConnectorHealth.OK && s.id !in NOT_POLLED && s.checkedAt != null && now - s.checkedAt > STALE_AFTER_MS

    private companion object {
        val ORDER = listOf("wol", "lhm", "sunshine", "moonlight-web", "pihole", "ntfy", "services", "system", "heartbeat")

        /** Only checked when they are used, so an old check is normal. */
        val NOT_POLLED = setOf("wol", "ntfy")
        val STALE_AFTER_MS = 12.minutes.inWholeMilliseconds
    }
}
