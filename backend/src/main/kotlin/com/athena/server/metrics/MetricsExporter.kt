package com.athena.server.metrics

import com.athena.server.services.AlertLevel
import com.athena.server.services.ConnectorHealth
import com.athena.server.services.LockdownService
import com.athena.server.services.PcPowerState
import com.athena.server.watchdog.AlertService
import com.athena.server.watchdog.WatchRules
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withTimeoutOrNull
import java.time.Clock
import kotlin.math.abs
import kotlin.time.Duration.Companion.seconds

/**
 * The Prometheus text format, version 0.0.4. A value that isn't known is left out, never sent as 0, and a metric with no
 * values at all is left out with its `HELP` and `TYPE`.
 */
internal class PrometheusText {
    private val out = StringBuilder()

    fun gauge(name: String, help: String, value: Double?) = write(name, "gauge", help, listOf(emptyMap<String, String>() to value))
    fun gauge(name: String, help: String, value: Boolean?) = gauge(name, help, value?.let(::flag))
    fun gauge(name: String, help: String, values: List<Pair<Map<String, String>, Double?>>) = write(name, "gauge", help, values)
    fun counter(name: String, help: String, value: Double?) = write(name, "counter", help, listOf(emptyMap<String, String>() to value))

    private fun write(name: String, type: String, help: String, values: List<Pair<Map<String, String>, Double?>>) {
        require(NAME.matches(name)) { "Not a metric name" }
        val known = values.filter { it.second != null }
        if (known.isEmpty()) return
        out.append("# HELP ").append(name).append(' ').append(help.replace("\\", "\\\\").replace("\n", "\\n")).append('\n')
        out.append("# TYPE ").append(name).append(' ').append(type).append('\n')
        for ((labels, value) in known) {
            out.append(name)
            if (labels.isNotEmpty()) {
                labels.entries.joinTo(out, ",", "{", "}") { (label, text) ->
                    require(LABEL.matches(label)) { "Not a label name" }
                    "$label=\"${escape(text)}\""
                }
            }
            out.append(' ').append(number(value!!)).append('\n')
        }
    }

    override fun toString(): String = out.toString()

    companion object {
        const val CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
        private val NAME = Regex("[a-zA-Z_:][a-zA-Z0-9_:]*")
        private val LABEL = Regex("[a-zA-Z_][a-zA-Z0-9_]*")

        fun flag(on: Boolean): Double = if (on) 1.0 else 0.0

        private fun escape(text: String) = text.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")

        private fun number(value: Double): String = when {
            value.isNaN() -> "NaN"
            value.isInfinite() -> if (value > 0) "+Inf" else "-Inf"
            value == Math.rint(value) && abs(value) < 1e15 -> value.toLong().toString()
            else -> value.toString()
        }
    }
}

/**
 * The current readings for `GET /metrics`. While Lockdown is on it says only what the page may still show: the PC's state,
 * whether the Mail MCP runs and Pi-hole blocks, whether the SD card can be written, and how many alerts are open.
 */
class MetricsExporter(
    private val monitors: Monitors,
    private val sd: SdWearService,
    private val alerts: AlertService,
    private val lockdown: LockdownService,
    private val clock: Clock,
) {
    suspend fun render(): String {
        val locked = lockdown.isOn()
        val text = PrometheusText()
        text.gauge("athena_lockdown", "1 while Lockdown is on.", locked)
        if (locked) allowedInLockdown(text) else everything(text)
        return text.toString()
    }

    private suspend fun allowedInLockdown(text: PrometheusText) {
        pcState(text)
        services(text, monitors.services.current().filter { it.id == WatchRules.MAIL_MCP }.map { it.id to it.active })
        text.gauge("athena_pihole_blocking", PIHOLE_HELP, pihole()?.blocking)
        text.gauge("athena_sd_writable", SD_HELP, pi()?.sd?.writable)
        text.gauge("athena_alerts_open", ALERTS_HELP, orNull { alerts.open().size.toDouble() })
    }

    private suspend fun everything(text: PrometheusText) {
        pcState(text)
        val pc = pc()
        text.gauge("athena_pc_power_watts", "Estimated wall power of the PC.", pc?.watts)
        text.gauge("athena_pc_cpu_power_watts", "Package power of the PC's processor.", pc?.cpuWatts)
        text.gauge("athena_pc_gpu_power_watts", "Power of the PC's graphics card.", pc?.gpuWatts)
        text.gauge("athena_pc_cpu_temperature_celsius", "Temperature of the PC's processor.", pc?.cpuTempC)
        text.gauge("athena_pc_gpu_temperature_celsius", "Temperature of the PC's graphics card.", pc?.gpuTempC)
        text.gauge("athena_pc_streaming", "1 while a remote desktop stream runs.", pc?.streaming)

        val pi = pi()
        text.gauge("athena_pi_power_watts", "Estimated power of the Pi.", pi?.watts)
        text.gauge("athena_pi_cpu_temperature_celsius", "Temperature of the Pi's processor.", pi?.cpuTempC)
        text.gauge("athena_pi_load1", "Load average of the Pi over 1 minute.", pi?.load1)
        text.gauge("athena_pi_memory_used_ratio", "Share of the Pi's memory in use, 0 to 1.", pi?.memUsedPercent?.div(100))
        text.gauge("athena_pi_disk_used_ratio", "Share of the Pi's disk in use, 0 to 1.", pi?.diskUsedPercent?.div(100))
        text.gauge("athena_pi_throttled", "1 while the Pi slows itself down.", pi?.throttledNow)
        text.gauge("athena_pi_under_voltage", "1 while the Pi's supply voltage is too low.", pi?.underVoltageNow)
        text.gauge("athena_pi_clock_synced", "1 when a time server has set the Pi's clock.", pi?.clockSynced)

        val wear = orNull { sd.status() }
        text.counter("athena_sd_written_bytes_total", "Bytes written to the SD card since tracking first started.", wear?.lifetimeBytes?.toDouble())
        text.gauge("athena_sd_wear_ratio", "Share of the SD card's rated write life used since the last reset.", wear?.percentUsed?.div(100))
        text.gauge("athena_sd_errors", "SD card errors since the Pi started.", pi?.sd?.errors?.toDouble())
        text.gauge("athena_sd_writable", SD_HELP, pi?.sd?.writable)

        val pihole = pihole()
        text.gauge("athena_pihole_blocking", PIHOLE_HELP, pihole?.blocking)
        text.gauge("athena_pihole_queries_24h", "DNS lookups in the last 24 hours.", pihole?.queries24h?.toDouble())
        text.gauge("athena_pihole_blocked_24h", "Blocked DNS lookups in the last 24 hours.", pihole?.blocked24h?.toDouble())

        services(text, monitors.services.current().map { it.id to it.active })
        text.gauge(
            "athena_connector_up", "1 when Athena can reach this integration. Integrations that are off are left out.",
            monitors.connectors.statuses().filter { it.health != ConnectorHealth.DISABLED }.map {
                mapOf("connector" to it.id) to PrometheusText.flag(it.health == ConnectorHealth.OK || it.health == ConnectorHealth.DEGRADED)
            },
        )
        val open = orNull { alerts.open() }
        text.gauge(
            "athena_alerts_open", ALERTS_HELP,
            AlertLevel.entries.map { level -> mapOf("level" to level.name.lowercase()) to open?.count { it.text.level == level }?.toDouble() },
        )
        if (monitors.backup.configured) {
            val newest = orNull { withTimeoutOrNull(2.seconds) { monitors.backup.newestAt() } }
            text.gauge("athena_backup_newest_timestamp_seconds", "When the newest backup was made, in Unix time.", newest?.div(1000.0))
        }
        text.gauge("athena_kill_switch_engaged", "1 while the kill switch is on.", monitors.killSwitch.engaged)
    }

    private fun pcState(text: PrometheusText) {
        val pc = pc() ?: return
        text.gauge(
            "athena_pc_state", "1 for the state the PC is in.",
            PcPowerState.entries.map { mapOf("state" to it.name.lowercase()) to PrometheusText.flag(it == pc.state) },
        )
    }

    private fun services(text: PrometheusText, services: List<Pair<String, Boolean?>>) = text.gauge(
        "athena_service_up", "1 when the systemd service runs.",
        services.map { (id, active) -> mapOf("service" to id) to active?.let(PrometheusText::flag) },
    )

    private fun pc() = monitors.pc.current().takeIf { monitors.pc.configured && fresh(it.checkedAt) }
    private fun pi() = monitors.pi.current()?.takeIf { fresh(it.checkedAt) }
    private fun pihole() = monitors.pihole.current()?.takeIf { monitors.pihole.configured && fresh(it.checkedAt) }
    private fun fresh(checkedAt: Long) = checkedAt > 0 && clock.millis() - checkedAt < WatchRules.STALE_MS

    /** A database that doesn't answer hides its own values, not the rest. */
    private suspend fun <T> orNull(block: suspend () -> T): T? = try {
        block()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        null
    }

    private companion object {
        const val PIHOLE_HELP = "1 while Pi-hole blocks ads."
        const val SD_HELP = "0 when the SD card has turned read-only."
        const val ALERTS_HELP = "Open Watchdog alerts."
    }
}
