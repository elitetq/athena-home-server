package com.athena.server.metrics

import com.athena.server.connectors.HostProtection
import com.athena.server.models.Actor
import com.athena.server.repository.Database
import com.athena.server.repository.update
import com.athena.server.services.BackupStatus
import com.athena.server.services.ConnectorHealth
import com.athena.server.services.ConnectorStatus
import com.athena.server.services.ConnectorStatusSource
import com.athena.server.services.KillSwitchStatus
import com.athena.server.services.PcMonitor
import com.athena.server.services.PcPowerState
import com.athena.server.services.PcSnapshot
import com.athena.server.services.PiMonitor
import com.athena.server.services.PiSnapshot
import com.athena.server.services.PiholeMonitor
import com.athena.server.services.PiholeSnapshot
import com.athena.server.services.SdRaw
import com.athena.server.services.ServiceMonitor
import com.athena.server.services.ServiceState
import java.time.Clock

/** A PC whose readings a test sets by hand. Always just checked, unless [stale]. */
class FakePc(private val clock: Clock) : PcMonitor {
    override var configured = true
    var stale = false
    var state = PcPowerState.ASLEEP
    var watts: Double? = 0.0
    var cpuTempC: Double? = null
    var gpuTempC: Double? = null
    var sunshineUp = false
    var lhmUp = false

    fun awake(watts: Double?, cpuTempC: Double? = null, gpuTempC: Double? = null) {
        state = PcPowerState.AWAKE
        this.watts = watts
        this.cpuTempC = cpuTempC
        this.gpuTempC = gpuTempC
        sunshineUp = true
        lhmUp = watts != null
    }

    fun asleep(watts: Double? = 0.0) {
        state = PcPowerState.ASLEEP
        this.watts = watts
        cpuTempC = null
        gpuTempC = null
        sunshineUp = false
        lhmUp = false
    }

    override fun current() = PcSnapshot(
        state, watts, state == PcPowerState.AWAKE && watts != null, null, null, cpuTempC, gpuTempC, sunshineUp, lhmUp,
        streaming = false, stateSince = 0, checkedAt = if (stale) clock.millis() - 3_600_000 else clock.millis(),
    )

    override suspend fun wake(actor: Actor) = current()
}

class FakePi(private val clock: Clock) : PiMonitor {
    var reading: PiSnapshot? = PiSnapshot(
        cpuTempC = 48.0, load1 = 0.3, memUsedPercent = 40.0, diskUsedPercent = 30.0, throttledNow = false, underVoltageNow = false,
        underVoltageSinceBoot = false, watts = 6.0, clockSynced = true, sd = SdRaw(1_000, "boot-1", 0, true), checkedAt = 0,
    )

    fun set(change: PiSnapshot.() -> PiSnapshot) {
        reading = reading?.change()
    }

    fun sectors(sectors: Long, bootId: String = "boot-1") = set { copy(sd = SdRaw(sectors, bootId, 0, true)) }

    override fun current(): PiSnapshot? = reading?.copy(checkedAt = clock.millis())
}

class FakePihole(private val clock: Clock) : PiholeMonitor {
    override var configured = true
    var blocking: Boolean? = true
    override fun current() = PiholeSnapshot(blocking, null, 1_000, 200, emptyList(), clock.millis())
}

class FakeWorld(clock: Clock) {
    val pc = FakePc(clock)
    val pi = FakePi(clock)
    val pihole = FakePihole(clock)
    var mailRuns: Boolean? = true
    var otherServices = emptyList<ServiceState>()
    var connectors = listOf(status("lhm", ConnectorHealth.OK), status("pihole", ConnectorHealth.OK), status("sunshine", ConnectorHealth.DOWN))
    var backupConfigured = false
    var newestBackup: Long? = null
    var failBackup = false
    var killSwitch = false
    var tunnelUp = false
    var portsOpen: Boolean? = false
    var swaps: Boolean? = false

    val monitors = Monitors(
        pc, pi, pihole,
        services = object : ServiceMonitor {
            override fun current() = listOf(ServiceState("mail-mcp", "Mail MCP", mailRuns, clock.millis())) + otherServices
        },
        connectors = object : ConnectorStatusSource {
            override fun statuses() = connectors
        },
        backup = object : BackupStatus {
            override val configured get() = backupConfigured
            override suspend fun newestAt() = if (failBackup) error("no") else newestBackup
        },
        killSwitch = object : KillSwitchStatus {
            override val engaged get() = killSwitch
            override val tunnelStillUp get() = tunnelUp
        },
        host = object : HostProtection {
            override suspend fun portsOpen() = portsOpen
            override suspend fun swapsToDisk() = swaps
        },
    )

    companion object {
        fun status(id: String, health: ConnectorHealth, label: String = id.replaceFirstChar(Char::uppercase)) =
            ConnectorStatus(id, label, health, null, null)
    }
}

/** Makes every call that touches [table] fail until [repair], as a broken database would. */
suspend fun Database.breakTable(table: String, newName: String = "broken") = read { it.update("ALTER TABLE $table RENAME TO $newName") }

suspend fun Database.repair(table: String) = read { it.update("ALTER TABLE broken RENAME TO $table") }
