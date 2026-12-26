package com.athena.server.watchdog

import com.athena.server.metrics.Bounded
import com.athena.server.metrics.Monitors
import com.athena.server.metrics.SdWearService
import com.athena.server.metrics.StorageHealth
import com.athena.server.repository.Database
import com.athena.server.repository.query
import com.athena.server.services.AlertLevel
import com.athena.server.services.ConnectorHealth
import com.athena.server.services.PcPowerState
import com.athena.server.services.PiSnapshot
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes

/** What a rule found for one subject. */
internal sealed interface Finding {
    data object Fine : Finding

    /** It can't be told right now. An alert that is open stays open, and none is opened. */
    data object Unknown : Finding

    data class Bad(val text: AlertText) : Finding
}

/**
 * One live condition. [check] returns a finding per subject (most rules have only the subject ""); a subject it no longer
 * mentions counts as fine. It is told which subjects have an open alert, so a value at the limit doesn't flap.
 */
internal class WatchRule(val id: String, val check: suspend (isOpen: (String) -> Boolean) -> Map<String, Finding>)

/**
 * The live conditions of DESIGN.md section 10. The texts never contain a changing number: a new text is a write to the
 * SD card. They are short and general, because the critical ones also go to the phone.
 */
internal class WatchRules(
    private val monitors: Monitors,
    private val sd: SdWearService,
    private val storage: StorageHealth,
    private val db: Database,
    private val bounded: Bounded,
    private val clock: Clock,
    private val checkTimeout: Duration,
) {
    val all: List<WatchRule> = listOf(
        rule("storage") { storage() },
        rule("kill_switch") { killSwitch() },
        rule("ports_open") { portsOpen() },
        rule("keys_in_swap") { keysInSwap() },
        rule("sd_read_only") { sdReadOnly() },
        rule("disk_full") { open -> diskFull(open) },
        rule("sd_worn") { sdWorn() },
        rule("pi_hot") { open -> piHot(open) },
        rule("pi_throttled") { piThrottled() },
        rule("pi_under_voltage") { piUnderVoltage() },
        rule("clock_unsynced") { clockUnsynced() },
        rule("pihole_paused") { piholePaused() },
        rule("pihole_down") { piholeDown() },
        WatchRule("service_stopped") { servicesStopped() },
        rule("pc_unwatched") { pcUnwatched() },
        rule("lhm_down") { lhmDown() },
        WatchRule("connector_down") { connectorsDown() },
        rule("backup_old") { backupOld() },
    )

    private val startedAt = clock.millis()

    private fun rule(id: String, check: suspend (isOpen: Boolean) -> Finding) =
        WatchRule(id) { isOpen -> mapOf("" to check(isOpen(""))) }

    private suspend fun storage(): Finding {
        val answers = storage.ok && try {
            bounded.run("database check", checkTimeout) { db.read { c -> c.query("SELECT count(*) FROM settings") { it.getInt(1) } } }
            true
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            false
        }
        return if (answers) Finding.Fine else bad(
            AlertLevel.CRIT, "Athena can't use its storage",
            "Its database can't be read or written. The SD card may be full, read-only or failing. Back up what you can and check it.", SD,
        )
    }

    private fun killSwitch(): Finding = when {
        !monitors.killSwitch.engaged || !monitors.killSwitch.tunnelStillUp -> Finding.Fine
        else -> bad(
            AlertLevel.CRIT, "The tunnel is still up",
            "The kill switch is on, but the tunnel didn't stop. Athena refuses everything that comes through it. Stop cloudflared on the Pi.",
        )
    }

    private suspend fun portsOpen(): Finding = when (monitors.host.let { if (it == null) false else it.portsOpen() }) {
        null -> Finding.Unknown
        false -> Finding.Fine
        true -> bad(
            AlertLevel.CRIT, "Athena's firewall rules are gone",
            "Any program on the Pi can pose as one of your devices now, but it still needs your passwords. Restart Athena on the Pi to load the rules again.",
        )
    }

    private suspend fun keysInSwap(): Finding = when (monitors.host.let { if (it == null) false else it.swapsToDisk() }) {
        null -> Finding.Unknown
        false -> Finding.Fine
        true -> bad(
            AlertLevel.WARN, "Keys could be written to the SD card",
            "The Pi may move Athena's memory to swap. Add cgroup_enable=memory to the end of the line in /boot/firmware/cmdline.txt and restart the Pi, or turn swap off.", SD,
        )
    }

    private fun sdReadOnly(): Finding = when (pi()?.sd?.writable) {
        null -> Finding.Unknown
        true -> Finding.Fine
        false -> bad(
            AlertLevel.CRIT, "The SD card is read-only",
            "Nothing can be saved. A worn-out card often does this. Back up what you can and replace it.", SD,
        )
    }

    private fun diskFull(open: Boolean): Finding {
        val used = pi()?.diskUsedPercent ?: return Finding.Unknown
        return when {
            used >= 95 -> bad(
                AlertLevel.CRIT, "The SD card is full",
                "Over 95% is used. Athena can't save anything once it is full. Free some space on the Pi.", SD,
            )
            used >= if (open) 83 else 85 -> bad(
                AlertLevel.WARN, "The SD card is almost full",
                "Over 85% is used. Free some space on the Pi before it runs out.", SD,
            )
            else -> Finding.Fine
        }
    }

    private suspend fun sdWorn(): Finding {
        val used = sd.status().percentUsed ?: return Finding.Unknown
        return when {
            used >= 100 -> bad(
                AlertLevel.CRIT, "Time to replace the SD card",
                "It has written more than it is rated for and can fail at any time. Make a backup and swap it.", SD,
            )
            used >= 80 -> bad(
                AlertLevel.WARN, "Time to replace the SD card",
                "Over 80% of its rated write life is used. Make a backup and swap it soon.", SD,
            )
            else -> Finding.Fine
        }
    }

    private fun piHot(open: Boolean): Finding {
        val celsius = pi()?.cpuTempC ?: return Finding.Unknown
        return when {
            celsius >= 85 -> bad(
                AlertLevel.CRIT, "The Pi is too hot",
                "Its processor is over 85 °C, where it is slowed down hard. Check the fan and give it air.",
            )
            celsius >= if (open) 77 else 80 -> bad(
                AlertLevel.WARN, "The Pi is running hot",
                "Its processor is around 80 °C, where it starts to slow itself down. Check the fan and give it air.",
            )
            else -> Finding.Fine
        }
    }

    private fun piThrottled(): Finding = when (pi()?.throttledNow) {
        null -> Finding.Unknown
        false -> Finding.Fine
        true -> bad(
            AlertLevel.WARN, "The Pi is slowing itself down",
            "It does that when it is too hot or its power is too low. Check the fan and the power supply.",
        )
    }

    /**
     * Drops are too short to be seen twice in a row, so one since the Pi started counts. The cure is a better power
     * supply, and plugging that in restarts the Pi, which clears the alert.
     */
    private fun piUnderVoltage(): Finding {
        val now = pi() ?: return Finding.Unknown
        return when {
            now.underVoltageNow == true || now.underVoltageSinceBoot == true -> bad(
                AlertLevel.WARN, "The Pi's power is too low",
                "Its supply voltage has dropped since it started, which can damage the SD card. Use the official 27 W power supply.",
            )
            now.underVoltageNow == null && now.underVoltageSinceBoot == null -> Finding.Unknown
            else -> Finding.Fine
        }
    }

    private fun clockUnsynced(): Finding = when (pi()?.clockSynced) {
        null -> Finding.Unknown
        true -> Finding.Fine
        false -> bad(
            AlertLevel.WARN, "The Pi's clock isn't set",
            "It hasn't reached a time server. History isn't saved until it does, and sign-in codes may not work.",
        )
    }

    private fun piholePaused(): Finding {
        if (!monitors.pihole.configured) return Finding.Fine
        val now = monitors.pihole.current()?.takeIf { fresh(it.checkedAt) } ?: return Finding.Unknown
        return when (now.blocking) {
            null -> Finding.Unknown
            true -> Finding.Fine
            false -> bad(AlertLevel.WARN, "Pi-hole is paused", "Ads and trackers are getting through.", HOLE)
        }
    }

    private fun piholeDown(): Finding {
        if (!monitors.pihole.configured) return Finding.Fine
        val now = monitors.pihole.current()
        val health = health(PIHOLE)
        return when {
            health == ConnectorHealth.AUTH_FAILED -> bad(
                AlertLevel.WARN, "Pi-hole refused Athena's password",
                "Athena can't see or change whether it blocks ads. Check the Pi-hole password in Athena's settings file on the Pi.", HOLE,
            )
            health == ConnectorHealth.DOWN || (now != null && (now.blocking == null || !fresh(now.checkedAt))) -> bad(
                AlertLevel.WARN, "Pi-hole isn't answering",
                "Athena can't tell whether it is blocking ads. Check that it is running.", HOLE,
            )
            now == null -> Finding.Unknown
            else -> Finding.Fine
        }
    }

    private fun servicesStopped(): Map<String, Finding> = monitors.services.current().associate { s ->
        s.id to when {
            s.active == null || !fresh(s.checkedAt) -> Finding.Unknown
            s.active -> Finding.Fine
            s.id == MAIL_MCP -> bad(AlertLevel.WARN, "${s.label} is stopped", "Your mail can't be reached until it runs again.", MCP)
            else -> bad(AlertLevel.WARN, "${s.label} is stopped", "Start it again from the dashboard or on the Pi.")
        }
    }

    /** The check of the PC itself hangs, so nobody would notice a stream either. A PC that is off is checked all the same. */
    private fun pcUnwatched(): Finding = when {
        !monitors.pc.configured || clock.millis() - maxOf(monitors.pc.current().checkedAt, startedAt) < STALE_MS -> Finding.Fine
        else -> bad(
            AlertLevel.WARN, "Athena lost track of the PC",
            "It hasn't been checked for five minutes, so Athena wouldn't notice a remote desktop stream. Restart Athena if this stays.", PC,
        )
    }

    private fun lhmDown(): Finding {
        val pc = monitors.pc.current()
        val health = health(LHM)
        return when {
            !monitors.pc.configured || health == ConnectorHealth.DISABLED -> Finding.Fine
            !fresh(pc.checkedAt) -> Finding.Unknown
            pc.state != PcPowerState.AWAKE || pc.lhmUp -> Finding.Fine
            health == ConnectorHealth.AUTH_FAILED -> bad(
                AlertLevel.WARN, "LibreHardwareMonitor refused Athena's password",
                "The PC's power and temperatures can't be read. Check its user name and password in Athena's settings file on the Pi.", PC,
            )
            // Nothing on the PC answers: it is probably going to sleep.
            !pc.sunshineUp && health != ConnectorHealth.DOWN -> Finding.Unknown
            else -> bad(
                AlertLevel.WARN, "LibreHardwareMonitor isn't answering",
                "The PC is on, but its power and temperatures can't be read. Start LibreHardwareMonitor on the PC, with its web server on.", PC,
            )
        }
    }

    private fun connectorsDown(): Map<String, Finding> {
        val pc = monitors.pc.current()
        val pcAwake = pc.state == PcPowerState.AWAKE && fresh(pc.checkedAt)
        return monitors.connectors.statuses().filter { it.id !in OWN_RULE }.associate { c ->
            c.id to when (c.health) {
                ConnectorHealth.OK, ConnectorHealth.DEGRADED, ConnectorHealth.DISABLED -> Finding.Fine
                // What runs on the PC is meant to be down while the PC sleeps.
                ConnectorHealth.DOWN -> if (c.id in ON_THE_PC && !pcAwake) Finding.Fine else bad(
                    AlertLevel.WARN, "${c.label} isn't answering", "Athena can't reach it. Check that it is running.", if (c.id in ON_THE_PC) PC else null,
                )
                ConnectorHealth.AUTH_FAILED -> bad(
                    AlertLevel.WARN, "${c.label} refused Athena's password", "Check its password in Athena's settings file on the Pi.",
                )
            }
        }
    }

    private suspend fun backupOld(): Finding {
        if (!monitors.backup.configured) return Finding.Fine
        // Without the right time, no backup is old or new.
        if (pi()?.clockSynced != true) return Finding.Unknown
        val newest = monitors.backup.newestAt()
        return when {
            newest == null -> bad(AlertLevel.WARN, "There is no backup yet", "Backups are set up, but none was finished. Check athena-backup.timer on the Pi.")
            clock.millis() - newest > MAX_BACKUP_AGE_MS -> bad(
                AlertLevel.WARN, "The last backup is over 2 days old", "The daily backup didn't finish. Check athena-backup.timer on the Pi.",
            )
            else -> Finding.Fine
        }
    }

    private fun pi(): PiSnapshot? = monitors.pi.current()?.takeIf { fresh(it.checkedAt) }

    private fun health(connector: String): ConnectorHealth? = monitors.connectors.statuses().firstOrNull { it.id == connector }?.health

    private fun fresh(checkedAt: Long) = checkedAt > 0 && clock.millis() - checkedAt < STALE_MS

    private fun bad(level: AlertLevel, title: String, detail: String, node: String? = null) = Finding.Bad(AlertText(level, title, detail, node))

    companion object {
        /** The id of the Mail MCP in `ATHENA_SERVICES`. */
        const val MAIL_MCP = "mail-mcp"

        const val PIHOLE = "pihole"
        const val LHM = "lhm"
        val ON_THE_PC = setOf("sunshine", "moonlight-web")

        /**
         * Pi-hole and LibreHardwareMonitor have rules that know more. Wake-on-LAN only says how the last wake went, so an
         * alert would stay until the next one, long after the owner was told.
         */
        val OWN_RULE = setOf(PIHOLE, LHM, "wol")
        private val MAX_BACKUP_AGE_MS = 48.hours.inWholeMilliseconds

        /** A reading older than this says nothing about now: its poller is stuck. */
        val STALE_MS = 5.minutes.inWholeMilliseconds

        // The parts of the dashboard, as the page names them.
        private const val PC = "pc"
        private const val MCP = "mcp"
        private const val HOLE = "hole"
        private const val SD = "sd"
    }
}
