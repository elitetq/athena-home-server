package com.athena.server.connectors

import com.athena.server.services.ConnectorHealth
import com.athena.server.services.ConnectorStatus
import com.athena.server.services.ConnectorStatusSource
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeoutOrNull
import java.net.URI
import java.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * A dead-man switch (for example healthchecks.io): it is pinged every 5 minutes, and tells the owner when the pings
 * stop. So a ping is only sent while [healthy] says so: a Pi that is up but can't work must go quiet too. The URL
 * holds a secret id, so it is never logged or shown.
 */
class Heartbeat(
    private val url: URI?,
    private val http: HttpFetcher,
    private val clock: Clock,
    private val healthy: suspend () -> Boolean,
) : ConnectorStatusSource {
    private val poller = Poller("Heartbeat", { if (status.health == ConnectorHealth.OK) 5.minutes else 1.minutes }, ::beat)

    @Volatile private var status = if (url == null) {
        ConnectorStatus(ID, LABEL, ConnectorHealth.DISABLED, null, null)
    } else {
        ConnectorStatus(ID, LABEL, ConnectorHealth.DEGRADED, "Not sent yet.", null)
    }

    override fun statuses(): List<ConnectorStatus> = listOf(status)

    fun start(scope: CoroutineScope) {
        if (url != null) poller.start(scope)
    }

    internal suspend fun beat() {
        val target = url ?: return
        // Anything but a clear yes, in time, counts as unhealthy.
        val well = try {
            withTimeoutOrNull(10.seconds) { healthy() } ?: false
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            false
        }
        val (health, detail) = when {
            !well -> ConnectorHealth.DOWN to "Not sent, because the server isn't healthy."
            http.get(target, maxBody = 64 * 1024)?.ok == true -> ConnectorHealth.OK to null
            else -> ConnectorHealth.DOWN to "The heartbeat service didn't accept the ping."
        }
        status = ConnectorStatus(ID, LABEL, health, detail, clock.millis())
    }

    private companion object {
        const val ID = "heartbeat"
        const val LABEL = "Heartbeat"
    }
}
