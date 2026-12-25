package com.athena.server.connectors

import com.athena.server.config.ManagedService
import com.athena.server.config.ServiceVerb
import com.athena.server.plugins.Errors
import com.athena.server.services.ConnectorHealth
import com.athena.server.services.ConnectorStatus
import com.athena.server.services.ConnectorStatusSource
import com.athena.server.services.ServiceControl
import com.athena.server.services.ServiceMonitor
import com.athena.server.services.ServiceState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.sync.Mutex
import java.time.Clock
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Duration.Companion.seconds

/**
 * The systemd units in `ATHENA_SERVICES` (for example the Mail MCP). A request only ever names an id; the unit and
 * the actions allowed on it come from the configuration.
 */
class ServicePoller(
    services: List<ManagedService>,
    private val control: ServiceControl,
    private val clock: Clock,
) : ServiceMonitor, ConnectorStatusSource {
    private class Entry(val service: ManagedService) {
        val busy = Mutex()
    }

    private val entries = services.associate { it.id to Entry(it) }
    private val states = ConcurrentHashMap(services.associate { it.id to ServiceState(it.id, it.label, null, 0) })
    private val poller = Poller("Services", { 30.seconds }, ::poll)

    /** In the order they are configured. [ServiceState.checkedAt] is 0 before the first check. */
    override fun current(): List<ServiceState> = entries.keys.mapNotNull(states::get)

    fun start(scope: CoroutineScope) {
        if (entries.isNotEmpty()) poller.start(scope)
    }

    internal suspend fun poll() {
        entries.values.forEach { read(it.service) }
    }

    /**
     * Runs [verb] on the service called [id] and returns its new state. One action at a time per service, so repeated
     * presses can't pile up child processes.
     */
    suspend fun act(id: String, verb: ServiceVerb): ServiceState {
        val entry = entries[id] ?: throw Errors.notFound()
        val service = entry.service
        if (verb !in service.verbs) throw Errors.forbidden("That action isn't turned on for ${service.label}.")
        if (!entry.busy.tryLock()) throw Errors.conflict("${service.label} is still busy with the last action.", "service_busy")
        try {
            val ok = when (verb) {
                ServiceVerb.START -> control.start(service.unit)
                ServiceVerb.STOP -> control.stop(service.unit)
                ServiceVerb.RESTART -> control.restart(service.unit)
            }
            val state = read(service)
            if (!ok) throw Errors.upstream("${service.label} didn't ${verb.name.lowercase()}.")
            return state
        } finally {
            entry.busy.unlock()
        }
    }

    override fun statuses(): List<ConnectorStatus> {
        if (entries.isEmpty()) return listOf(ConnectorStatus(ID, LABEL, ConnectorHealth.DISABLED, null, null))
        val now = current()
        val oldest = now.minOf { it.checkedAt }
        val unknown = now.filter { it.active == null }.map { it.label }
        val (health, detail) = when {
            oldest == 0L -> ConnectorHealth.DEGRADED to "Not checked yet."
            unknown.size == now.size -> ConnectorHealth.DOWN to "systemd doesn't answer."
            unknown.isNotEmpty() -> ConnectorHealth.DEGRADED to "Can't read: ${unknown.joinToString()}."
            else -> ConnectorHealth.OK to null
        }
        return listOf(ConnectorStatus(ID, LABEL, health, detail, oldest.takeIf { it > 0 }))
    }

    private suspend fun read(service: ManagedService): ServiceState =
        ServiceState(service.id, service.label, control.isActive(service.unit), clock.millis()).also { states[service.id] = it }

    private companion object {
        const val ID = "services"
        const val LABEL = "Services"
    }
}
