package com.athena.server.connectors

import com.athena.server.config.SystemConfig
import com.athena.server.services.ConnectorHealth
import com.athena.server.testing.MutableClock
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes

class PiSystemMonitorTest {
    @TempDir
    lateinit var dir: Path

    private val clock = MutableClock()

    private fun write(path: String, text: String): Path =
        dir.resolve(path).also { Files.createDirectories(it.parent); Files.writeString(it, text) }

    private fun config(vcgencmd: Path? = null, journalctl: Path? = null) = SystemConfig(
        sdBlockDevice = "mmcblk0", vcgencmd = vcgencmd, journalctl = journalctl, systemctl = Path.of("/bin/false"),
        thermalZone = dir.resolve("temp"), procRoot = dir.resolve("proc"), sysRoot = dir.resolve("sys"),
        timeSyncFlag = dir.resolve("synchronized"), networkWatts = null,
    )

    private fun monitor(config: SystemConfig = config()) = PiSystemMonitor(config, ProcessRunner(), clock, dir)

    private fun healthyFiles() {
        write("temp", "48850\n")
        write("proc/loadavg", "0.42 0.31 0.25 1/234 5678\n")
        write("proc/meminfo", "MemTotal:        4000000 kB\nMemFree:          200000 kB\nMemAvailable:    3000000 kB\nBuffers: 1 kB\n")
        write("proc/sys/kernel/random/boot_id", "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\n")
        write("proc/self/mountinfo", mount("rw,noatime"))
        write("sys/block/mmcblk0/stat", "   12345      100   400000    5000    6789      200   987654   20000        0    15000    25000        0        0        0        0\n")
        write("synchronized", "")
    }

    private fun mount(options: String, perMount: String = "rw,noatime") = """
        |22 27 0:20 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
        |27 1 179:2 / / $perMount shared:1 - ext4 /dev/mmcblk0p2 $options
        |30 27 179:1 / /boot/firmware rw,relatime shared:3 - vfat /dev/mmcblk0p1 rw,fmask=0022
        |""".trimMargin()

    @Test
    fun `reads everything from the files and tools it is given`() = runBlocking {
        healthyFiles()
        val tool = script(dir, "vcgencmd", "case \"\$1\" in\nget_throttled) echo 'throttled=0x50000';;\npmic_read_adc) cat <<'E'\n$PMIC\nE\n;;\nesac")
        val journal = script(dir, "journalctl", "echo 'I/O error, dev mmcblk0, sector 8 op 0x1:(WRITE)'")
        val m = monitor(config(tool, journal))
        m.poll()
        val s = assertNotNull(m.current())
        assertEquals(48.85, s.cpuTempC)
        assertEquals(0.42, s.load1)
        assertEquals(25.0, s.memUsedPercent)
        assertTrue(assertNotNull(s.diskUsedPercent) in 0.0..100.0)
        assertEquals(false, s.throttledNow)
        assertEquals(false, s.underVoltageNow)
        assertEquals(true, s.underVoltageSinceBoot)
        assertEquals(2.5, assertNotNull(s.watts), 0.0001)
        assertTrue(s.clockSynced)
        val sd = assertNotNull(s.sd)
        assertEquals(987654, sd.sectorsWritten)
        assertEquals("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", sd.bootId)
        assertEquals(1, sd.errors)
        assertTrue(sd.writable)
        assertEquals(clock.millis(), s.checkedAt)
        assertEquals(ConnectorHealth.OK, m.statuses().single().health)
    }

    @Test
    fun `nothing there gives nulls, never an exception`() = runBlocking {
        val m = PiSystemMonitor(config(dir.resolve("no-vcgencmd"), dir.resolve("no-journalctl")), ProcessRunner(), clock, dir.resolve("gone"))
        m.poll()
        val s = assertNotNull(m.current())
        assertEquals(listOf(null, null, null, null, null, null, null), listOf(s.cpuTempC, s.load1, s.memUsedPercent, s.diskUsedPercent, s.throttledNow, s.watts, s.sd))
        assertEquals(false, s.clockSynced)
        assertEquals(ConnectorHealth.DEGRADED, m.statuses().single().health)
    }

    @Test
    fun `garbage in the files and a failing tool give nulls`() = runBlocking {
        healthyFiles()
        write("temp", "not a number")
        write("proc/loadavg", "")
        write("proc/meminfo", "MemTotal: 0 kB\nMemAvailable: x kB\n")
        write("sys/block/mmcblk0/stat", "1 2 3")
        val tool = script(dir, "vcgencmd", "echo 'Can not open device file: /dev/vcio'; exit 255")
        val m = monitor(config(tool, script(dir, "journalctl", "echo 'No journal files were opened due to insufficient permissions.' >&2; exit 1")))
        m.poll()
        val s = assertNotNull(m.current())
        assertEquals(listOf(null, null, null, null, null, null), listOf(s.cpuTempC, s.load1, s.memUsedPercent, s.throttledNow, s.watts, s.sd))
    }

    @Test
    fun `errors are null, not zero, when the kernel log can't be read or isn't turned on`() = runBlocking {
        healthyFiles()
        val off = monitor()
        off.poll()
        assertNull(assertNotNull(off.current()?.sd).errors)
        val refused = monitor(config(journalctl = script(dir, "journalctl", "exit 1")))
        refused.poll()
        assertNull(assertNotNull(refused.current()?.sd).errors)
    }

    @Test
    fun `the kernel log is read every ten minutes, not every poll`() = runBlocking {
        healthyFiles()
        val m = monitor(config(journalctl = script(dir, "journalctl", "echo \"\$*\" >> '$dir/runs'")))
        repeat(3) { m.poll() }
        assertEquals(1, Files.readAllLines(dir.resolve("runs")).size)
        clock.advance(10.minutes)
        m.poll()
        assertEquals(2, Files.readAllLines(dir.resolve("runs")).size)
    }

    @Test
    fun `throttling bits`() {
        assertEquals(ThrottleBits(false, false, false), PiSystemMonitor.parseThrottled("throttled=0x0\n"))
        assertEquals(ThrottleBits(true, true, true), PiSystemMonitor.parseThrottled("throttled=0x50005"))
        assertEquals(ThrottleBits(true, false, false), PiSystemMonitor.parseThrottled("throttled=0x8"), "the soft temperature limit")
        assertEquals(ThrottleBits(false, false, false), PiSystemMonitor.parseThrottled("throttled=0xe0000"), "slowed down earlier, not now")
        assertNull(PiSystemMonitor.parseThrottled("error=1 error_msg=\"Command not registered\""))
    }

    @Test
    fun `power is the sum over rails that have both a current and a voltage`() {
        // 0.5 A x 1 V + 1 A x 2 V. The 5 V input has no current sensor and is left out.
        assertEquals(2.5, assertNotNull(PiSystemMonitor.parsePmicWatts(PMIC)), 0.0001)
        assertNull(PiSystemMonitor.parsePmicWatts("EXT5V_V volt(24)=5.15000000V"))
        assertNull(PiSystemMonitor.parsePmicWatts("error=1 error_msg=\"Command not registered\""), "a Pi 4")
    }

    @Test
    fun `a read-only card is told apart from systemd's own read-only mount`() {
        assertEquals(true, PiSystemMonitor.rootWritable(mount("rw,errors=remount-ro")))
        assertEquals(true, PiSystemMonitor.rootWritable(mount("rw", perMount = "ro,relatime")), "ProtectSystem=strict")
        assertEquals(false, PiSystemMonitor.rootWritable(mount("ro,errors=remount-ro")))
        assertEquals(false, PiSystemMonitor.rootWritable(mount("rw,emergency_ro")))
        assertNull(PiSystemMonitor.rootWritable("22 27 0:20 / /sys rw - sysfs sysfs rw\n"))
        assertNull(PiSystemMonitor.rootWritable(""))
    }

    @Test
    fun `only errors on this card and its partitions count`() {
        val log = """
            mmc0: new ultra high speed SDR104 SDXC card at address aaaa
            I/O error, dev mmcblk0, sector 1234 op 0x1:(WRITE) flags 0x800
            Buffer I/O error on dev mmcblk0p2, logical block 77, lost async page write
            EXT4-fs error (device mmcblk0p2): ext4_find_entry:1455: inode #2
            I/O error, dev sda, sector 1
            I/O error, dev mmcblk01, sector 1
            EXT4-fs (mmcblk0p2): mounted filesystem
        """.trimIndent()
        assertEquals(3, PiSystemMonitor.countErrors(log, "mmcblk0"))
    }

    private companion object {
        const val PMIC = "     3V7_WL_SW_A current(0)=0.50000000A\n" +
            "     VDD_CORE_A current(7)=1.00000000A\n" +
            "   3V7_WL_SW_V volt(8)=1.00000000V\n" +
            "     VDD_CORE_V volt(15)=2.00000000V\n" +
            "        EXT5V_V volt(24)=5.15000000V\n" +
            "         BATT_V volt(25)=0.00000000V"
    }
}
