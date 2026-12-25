package com.athena.server.connectors

import com.athena.server.config.SystemConfig
import com.athena.server.services.ConnectorHealth
import com.athena.server.services.ConnectorStatus
import com.athena.server.services.ConnectorStatusSource
import com.athena.server.services.PiMonitor
import com.athena.server.services.PiSnapshot
import com.athena.server.services.SdRaw
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/** The bits of `vcgencmd get_throttled` that Athena shows. */
data class ThrottleBits(val throttledNow: Boolean, val underVoltageNow: Boolean, val underVoltageSinceBoot: Boolean)

/**
 * The Pi's own health, from `/proc`, `/sys`, `vcgencmd` and (if turned on) the kernel log. Every reading is optional:
 * a missing file, tool or permission makes that one null and leaves the rest alone.
 */
class PiSystemMonitor(
    private val config: SystemConfig,
    private val runner: ProcessRunner,
    private val clock: Clock,
    /** Any path on the filesystem whose free space matters. */
    private val diskPath: Path = Path.of("/"),
) : PiMonitor, ConnectorStatusSource {
    private val poller = Poller("System", { 10.seconds }, ::poll)

    @Volatile private var snapshot: PiSnapshot? = null

    // Only touched by poll(), which never runs twice at once.
    private var errors: Int? = null
    private var errorsReadAt: Long? = null

    override fun current(): PiSnapshot? = snapshot

    fun start(scope: CoroutineScope) {
        poller.start(scope)
    }

    internal suspend fun poll() {
        val throttle = vcgencmd("get_throttled")?.let(::parseThrottled)
        val watts = vcgencmd("pmic_read_adc")?.let(::parsePmicWatts)
        refreshErrors()
        snapshot = withContext(Dispatchers.IO) {
            PiSnapshot(
                cpuTempC = read(config.thermalZone)?.trim()?.toDoubleOrNull()?.div(1000)?.takeIf { it in -40.0..150.0 },
                load1 = read(config.procRoot.resolve("loadavg"))?.substringBefore(' ')?.toDoubleOrNull(),
                memUsedPercent = read(config.procRoot.resolve("meminfo"))?.let(::parseMemUsed),
                diskUsedPercent = diskUsed(),
                throttledNow = throttle?.throttledNow,
                underVoltageNow = throttle?.underVoltageNow,
                underVoltageSinceBoot = throttle?.underVoltageSinceBoot,
                watts = watts,
                clockSynced = Files.exists(config.timeSyncFlag),
                sd = readSd(),
                checkedAt = clock.millis(),
            )
        }
    }

    override fun statuses(): List<ConnectorStatus> {
        val s = snapshot ?: return listOf(ConnectorStatus(ID, LABEL, ConnectorHealth.DEGRADED, "Not checked yet.", null))
        val missing = listOf(
            "temperature" to s.cpuTempC, "load" to s.load1, "memory" to s.memUsedPercent, "disk" to s.diskUsedPercent,
            "power supply" to s.throttledNow, "SD card" to s.sd,
        ).filter { it.second == null }.map { it.first }
        return listOf(
            if (missing.isEmpty()) ConnectorStatus(ID, LABEL, ConnectorHealth.OK, null, s.checkedAt)
            else ConnectorStatus(ID, LABEL, ConnectorHealth.DEGRADED, "Can't read: ${missing.joinToString()}.", s.checkedAt),
        )
    }

    private suspend fun vcgencmd(command: String): String? {
        val tool = config.vcgencmd ?: return null
        return runner.run(listOf(tool.toString(), command), 5.seconds)?.takeIf { it.exitCode == 0 }?.stdout
    }

    private fun readSd(): SdRaw? {
        val stat = read(config.sysRoot.resolve("block").resolve(config.sdBlockDevice).resolve("stat")) ?: return null
        val bootId = read(config.procRoot.resolve("sys/kernel/random/boot_id"))?.trim()?.takeIf(BOOT_ID::matches) ?: return null
        val writable = read(config.procRoot.resolve("self/mountinfo"))?.let(::rootWritable) ?: return null
        return SdRaw(parseSectorsWritten(stat) ?: return null, bootId, errors, writable)
    }

    /**
     * Kernel I/O errors for the card since boot. The log is only read every [ERRORS_EVERY], and only its last
     * [MAX_ERROR_LINES] error lines, so the count stops there: by then the card is long past saving.
     */
    private suspend fun refreshErrors() {
        val journalctl = config.journalctl ?: return
        val now = clock.millis()
        errorsReadAt?.let { if (now - it in 0 until ERRORS_EVERY.inWholeMilliseconds) return }
        errorsReadAt = now
        val argv = listOf(
            journalctl.toString(), "--dmesg", "--boot=0", "--priority=err", "--output=cat", "--no-pager", "--lines=$MAX_ERROR_LINES",
        )
        errors = runner.run(argv, 15.seconds)?.takeIf { it.exitCode == 0 }?.let { countErrors(it.stdout, config.sdBlockDevice) }
    }

    /** Used space the way `df` counts it: blocks kept for root are neither used nor free. */
    private fun diskUsed(): Double? = try {
        val store = Files.getFileStore(diskPath)
        val used = store.totalSpace - store.unallocatedSpace
        val total = used + store.usableSpace
        if (total <= 0) null else (100.0 * used / total).coerceIn(0.0, 100.0)
    } catch (e: IOException) {
        null
    }

    private fun read(path: Path): String? = try {
        Files.newInputStream(path).use { it.readNBytes(MAX_FILE).toString(Charsets.UTF_8) }
    } catch (e: IOException) {
        null
    }

    companion object {
        private const val ID = "system"
        private const val LABEL = "Raspberry Pi"
        private const val MAX_FILE = 256 * 1024
        private const val MAX_ERROR_LINES = 500
        private val ERRORS_EVERY = 10.minutes
        private val BOOT_ID = Regex("^[0-9a-f-]{32,36}$")

        private val THROTTLED = Regex("""throttled=0x([0-9a-fA-F]{1,8})\b""")

        /**
         * `throttled=0x50005`. Bit 0: under-voltage now; 1: the CPU speed is capped; 2: throttled; 3: the soft
         * temperature limit is active; 16: under-voltage since boot. Bits 1 to 3 all mean the Pi is running slower
         * than it should, so they count as throttled.
         */
        fun parseThrottled(output: String): ThrottleBits? {
            val bits = THROTTLED.find(output)?.groupValues?.get(1)?.toLong(16) ?: return null
            return ThrottleBits(
                throttledNow = bits and 0b1110L != 0L,
                underVoltageNow = bits and 1L != 0L,
                underVoltageSinceBoot = bits and (1L shl 16) != 0L,
            )
        }

        private val RAIL = Regex("""^\s*(\S+)_([AV])\s+(?:current|volt)\(\d+\)=(\d{1,3}(?:\.\d{1,12})?)[AV]\s*$""")

        /**
         * `vcgencmd pmic_read_adc` on a Pi 5: the current and the voltage of each rail the power chip makes. The sum
         * of volts times amps is what the processor, memory and on-board chips use.
         *
         * It reads lower than a meter at the wall. It leaves out everything fed straight from the 5 V input, which
         * has no current sensor (USB devices, HATs, the fan), the power chip's own losses, and the power supply's.
         */
        fun parsePmicWatts(output: String): Double? {
            val amps = HashMap<String, Double>()
            val volts = HashMap<String, Double>()
            output.lineSequence().mapNotNull(RAIL::matchEntire).forEach { m ->
                val (rail, unit, value) = m.destructured
                (if (unit == "A") amps else volts)[rail] = value.toDouble()
            }
            val rails = amps.keys intersect volts.keys
            if (rails.isEmpty()) return null
            return rails.sumOf { amps.getValue(it) * volts.getValue(it) }.takeIf { it in 0.0..100.0 }
        }

        /** Used memory in percent. `MemAvailable` counts cache that can be freed as free, like `free` does. */
        fun parseMemUsed(meminfo: String): Double? {
            fun kib(name: String) = meminfo.lineSequence().firstOrNull { it.startsWith("$name:") }
                ?.substringAfter(':')?.trim()?.substringBefore(' ')?.toLongOrNull()
            val total = kib("MemTotal")?.takeIf { it > 0 } ?: return null
            val available = kib("MemAvailable") ?: return null
            return (100.0 * (total - available) / total).takeIf { it in 0.0..100.0 }
        }

        /** The 7th field of `/sys/block/<dev>/stat`: sectors of 512 bytes, whatever the card's real block size is. */
        fun parseSectorsWritten(stat: String): Long? = stat.trim().split(WHITESPACE).getOrNull(6)?.toLongOrNull()?.takeIf { it >= 0 }

        private val WHITESPACE = Regex("\\s+")
        private val READ_ONLY = setOf("ro", "emergency_ro", "shutdown")

        /**
         * Whether the root filesystem takes writes, from `/proc/self/mountinfo`. This reads the filesystem's own
         * options (after the ` - `), not the mount's: systemd's `ProtectSystem=strict` mounts `/` read-only for
         * Athena, which would look like a dead card. A failing ext4 shows `ro`, or `emergency_ro` on newer kernels.
         */
        fun rootWritable(mountinfo: String): Boolean? {
            // The last mount on a path is the one in use.
            val line = mountinfo.lineSequence().lastOrNull { it.split(' ').getOrNull(4) == "/" } ?: return null
            val options = line.substringAfter(" - ", "").split(' ').getOrNull(2) ?: return null
            return options.split(',').none { it in READ_ONLY }
        }

        /** Counts log lines that report an error on [device] or one of its partitions (`mmcblk0p2`). */
        fun countErrors(log: String, device: String): Int {
            val ours = Regex("""\b${Regex.escape(device)}(p\d+)?\b""")
            return log.lineSequence().count { it.contains("error", ignoreCase = true) && ours.containsMatchIn(it) }
        }
    }
}
