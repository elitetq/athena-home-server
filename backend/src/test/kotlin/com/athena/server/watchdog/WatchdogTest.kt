package com.athena.server.watchdog

import com.athena.server.metrics.FakeWorld
import com.athena.server.metrics.SdWearService
import com.athena.server.metrics.StorageHealth
import com.athena.server.metrics.breakTable
import com.athena.server.metrics.launchLoop
import com.athena.server.metrics.repair
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.services.AlertLevel
import com.athena.server.services.ConnectorHealth
import com.athena.server.services.SdRaw
import com.athena.server.services.ServiceState
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingNotifier
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

class WatchdogTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val notifier = RecordingNotifier()
    private val storage = StorageHealth()
    private val world = FakeWorld(clock)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val sd = SdWearService(db, SettingsRepository(db, clock), world.pi, clock, storage)
    private var alerts = newAlerts()
    private var watchdog = newWatchdog()

    private fun newAlerts() = AlertService(AlertRepository(db), notifier, clock, storage, scope, dbTimeout = 300.milliseconds)
    private fun newWatchdog(hourly: List<NamedJob> = emptyList(), timeout: Duration = 5.seconds) =
        Watchdog(world.monitors, sd, alerts, storage, db, clock, scope, hourly, timeout)

    @AfterTest
    fun close() {
        scope.cancel()
        db.close()
    }

    private suspend fun ticks(n: Int) = repeat(n) {
        watchdog.tick()
        clock.advance(30.seconds)
    }

    /** The open alerts as `rule` or `rule:subject`, after two checks. */
    private suspend fun settled(): Set<String> {
        ticks(2)
        return open()
    }

    private suspend fun open() = alerts.open().mapTo(HashSet()) { if (it.key.subject.isEmpty()) it.key.rule else "${it.key.rule}:${it.key.subject}" }

    @Test
    fun `nothing to report on a healthy Pi with the PC asleep`() = runBlocking<Unit> {
        assertEquals(emptySet(), settled())
    }

    @Test
    fun `a condition alerts at the second check and resolves at the first good one`() = runBlocking<Unit> {
        world.pihole.blocking = false
        ticks(1)
        assertEquals(emptySet(), open())
        ticks(1)
        assertEquals(setOf("pihole_paused"), open())
        val a = alerts.open().single()
        assertEquals("Pi-hole is paused", a.text.title)
        assertEquals("hole", a.text.node)
        assertTrue(a.live)
        world.pihole.blocking = true
        ticks(1)
        assertEquals(emptySet(), open())
    }

    @Test
    fun `a condition that comes and goes between checks never alerts`() = runBlocking<Unit> {
        repeat(4) {
            world.mailRuns = false
            ticks(1)
            world.mailRuns = true
            ticks(1)
        }
        assertEquals(emptySet(), open())
    }

    @Test
    fun `not knowing neither opens nor closes an alert`() = runBlocking<Unit> {
        world.mailRuns = null
        assertEquals(emptySet(), settled())
        world.mailRuns = false
        assertEquals(setOf("service_stopped:mail-mcp"), settled())
        world.mailRuns = null
        assertEquals(setOf("service_stopped:mail-mcp"), settled())
    }

    @Test
    fun `each live condition of the design`() = runBlocking<Unit> {
        suspend fun check(expected: String, level: AlertLevel, bad: () -> Unit, good: () -> Unit) {
            bad()
            assertEquals(setOf(expected), settled())
            assertEquals(level, alerts.open().single().text.level, expected)
            good()
            ticks(1)
            assertEquals(emptySet(), open(), "$expected resolves")
        }
        val pi = world.pi
        val healthy = pi.reading!!
        fun restore() {
            pi.reading = healthy
        }
        check("pi_hot", AlertLevel.WARN, { pi.set { copy(cpuTempC = 81.0) } }, ::restore)
        check("pi_hot", AlertLevel.CRIT, { pi.set { copy(cpuTempC = 86.0) } }, ::restore)
        check("pi_throttled", AlertLevel.WARN, { pi.set { copy(throttledNow = true) } }, ::restore)
        check("pi_under_voltage", AlertLevel.WARN, { pi.set { copy(underVoltageSinceBoot = true) } }, ::restore)
        check("disk_full", AlertLevel.WARN, { pi.set { copy(diskUsedPercent = 85.0) } }, ::restore)
        check("disk_full", AlertLevel.CRIT, { pi.set { copy(diskUsedPercent = 97.0) } }, ::restore)
        check("clock_unsynced", AlertLevel.WARN, { pi.set { copy(clockSynced = false) } }, ::restore)
        check("sd_read_only", AlertLevel.CRIT, { pi.set { copy(sd = SdRaw(1_000, "boot-1", 0, false)) } }, ::restore)
        check("pihole_down", AlertLevel.WARN, { world.pihole.blocking = null }, { world.pihole.blocking = true })
        check("lhm_down", AlertLevel.WARN, {
            world.pc.awake(null)
            world.connectors = listOf(FakeWorld.status("lhm", ConnectorHealth.DOWN))
        }, { world.pc.awake(100.0) })
        check("connector_down:ntfy", AlertLevel.WARN, { world.connectors = listOf(FakeWorld.status("ntfy", ConnectorHealth.AUTH_FAILED)) }, { world.connectors = emptyList() })
        check("backup_old", AlertLevel.WARN, { world.backupConfigured = true; world.newestBackup = clock.millis() - 49.hours.inWholeMilliseconds }, { world.newestBackup = clock.millis() })
        check("backup_old", AlertLevel.WARN, { world.newestBackup = null }, { world.backupConfigured = false })
        check("kill_switch", AlertLevel.CRIT, { world.killSwitch = true; world.tunnelUp = true }, { world.tunnelUp = false })
    }

    @Test
    fun `a worn card is reported at 80 and 100 percent`() = runBlocking<Unit> {
        world.pi.sectors(0)
        sd.observe()
        world.pi.sectors(12_100_000_000_000 / 512)
        sd.observe()
        assertEquals(setOf("sd_worn"), settled())
        assertEquals(0, notifier.sent.size)
        world.pi.sectors(15_100_000_000_000 / 512)
        sd.observe()
        assertEquals(setOf("sd_worn"), settled())
        assertEquals(AlertLevel.CRIT, alerts.open().single().text.level)
        assertEquals(1, notifier.sent.size)
    }

    @Test
    fun `a value at the limit doesn't flap`() = runBlocking<Unit> {
        world.pi.set { copy(cpuTempC = 80.0) }
        assertEquals(setOf("pi_hot"), settled())
        world.pi.set { copy(cpuTempC = 78.0) }
        assertEquals(setOf("pi_hot"), settled())
        world.pi.set { copy(cpuTempC = 76.0) }
        assertEquals(emptySet(), settled())
        world.pi.set { copy(cpuTempC = 78.0) }
        assertEquals(emptySet(), settled())
    }

    @Test
    fun `one spike over the critical limit doesn't ring the phone`() = runBlocking<Unit> {
        world.pi.set { copy(cpuTempC = 82.0) }
        ticks(2)
        world.pi.set { copy(cpuTempC = 86.0) }
        ticks(1)
        world.pi.set { copy(cpuTempC = 82.0) }
        ticks(2)
        assertEquals(0, notifier.sent.size)
        assertEquals(AlertLevel.WARN, alerts.open().single().text.level)
    }

    @Test
    fun `a critical condition rings the phone once, not at every check`() = runBlocking<Unit> {
        world.killSwitch = true
        world.tunnelUp = true
        ticks(300) // two and a half hours
        assertEquals(1, notifier.sent.size)
    }

    @Test
    fun `what runs on the PC may be down while the PC sleeps`() = runBlocking<Unit> {
        world.connectors = listOf(FakeWorld.status("sunshine", ConnectorHealth.DOWN), FakeWorld.status("lhm", ConnectorHealth.DOWN))
        assertEquals(emptySet(), settled())
        world.pc.awake(120.0)
        assertEquals(setOf("connector_down:sunshine"), settled())
    }

    @Test
    fun `protection that is missing around Athena is reported, not knowing isn't`() = runBlocking<Unit> {
        world.portsOpen = null
        world.swaps = null
        assertEquals(emptySet(), settled())
        world.portsOpen = true
        world.swaps = true
        assertEquals(setOf("ports_open", "keys_in_swap"), settled())
        assertEquals("Athena's firewall rules are gone", notifier.sent.single().title)
    }

    @Test
    fun `a check of the PC that hangs is reported`() = runBlocking<Unit> {
        world.pc.stale = true
        assertEquals(emptySet(), settled(), "just started")
        clock.advance(5.minutes)
        assertEquals(setOf("pc_unwatched"), settled())
        world.pc.configured = false
        assertEquals(emptySet(), settled())
    }

    @Test
    fun `LibreHardwareMonitor that refuses the password says so`() = runBlocking<Unit> {
        world.connectors = listOf(FakeWorld.status("lhm", ConnectorHealth.AUTH_FAILED))
        world.pc.awake(null)
        assertEquals(setOf("lhm_down"), settled())
        assertEquals("LibreHardwareMonitor refused Athena's password", alerts.open().single().text.title)
    }

    @Test
    fun `a PC that stopped answering is not a LibreHardwareMonitor fault`() = runBlocking<Unit> {
        world.connectors = listOf(FakeWorld.status("lhm", ConnectorHealth.DEGRADED))
        world.pc.awake(null)
        world.pc.sunshineUp = false
        assertEquals(emptySet(), settled())
    }

    @Test
    fun `LibreHardwareMonitor that was never set up isn't missed`() = runBlocking<Unit> {
        world.connectors = listOf(FakeWorld.status("lhm", ConnectorHealth.DISABLED))
        world.pc.awake(null)
        assertEquals(emptySet(), settled())
    }

    @Test
    fun `an alert about something that was taken out of the settings goes away`() = runBlocking<Unit> {
        world.otherServices = listOf(ServiceState("web", "Web", false, clock.millis()))
        assertEquals(setOf("service_stopped:web"), settled())
        world.otherServices = emptyList()
        ticks(1)
        assertEquals(emptySet(), open())
    }

    @Test
    fun `alerts survive a restart without ringing again, and still resolve`() = runBlocking<Unit> {
        world.pi.set { copy(cpuTempC = 90.0) }
        ticks(2)
        alerts = newAlerts()
        watchdog = newWatchdog()
        ticks(3)
        assertEquals(setOf("pi_hot"), open())
        assertEquals(1, notifier.sent.size)
        world.pi.set { copy(cpuTempC = 50.0) }
        ticks(1)
        assertEquals(emptySet(), open())
    }

    @Test
    fun `a rule that throws doesn't stop the others or close its alert`() = runBlocking<Unit> {
        world.backupConfigured = true
        world.newestBackup = 0
        world.pihole.blocking = false
        assertEquals(setOf("backup_old", "pihole_paused"), settled())
        world.failBackup = true
        world.pihole.blocking = true
        assertEquals(setOf("backup_old"), settled())
    }

    @Test
    fun `a database that can't be written goes straight to the phone, with a cooldown`() = runBlocking<Unit> {
        db.breakTable("alerts")
        ticks(1)
        assertEquals(0, notifier.sent.size)
        ticks(3)
        assertEquals("Athena can't use its storage", notifier.sent.single().title)
        ticks(120) // an hour
        assertEquals(1, notifier.sent.size)
        clock.advance(5.hours)
        ticks(1)
        assertEquals(2, notifier.sent.size)

        db.repair("alerts")
        ticks(3)
        assertEquals(emptySet(), open())
        assertTrue(storage.ok)
    }

    @Test
    fun `a full card is still reported when the database can't be written`() = runBlocking<Unit> {
        db.breakTable("alerts")
        world.pi.set { copy(diskUsedPercent = 99.0) }
        ticks(4)
        assertEquals(setOf("Athena can't use its storage", "The SD card is full"), notifier.sent.map { it.title }.toSet())
        assertEquals(2, notifier.sent.size)
    }

    @Test
    fun `a hanging database is reported too`() = runBlocking<Unit> {
        watchdog = newWatchdog(timeout = 300.milliseconds)
        ticks(1)
        val release = CountDownLatch(1)
        scope.launch { db.read { release.await() } }
        try {
            withTimeout(10.seconds) { ticks(3) }
            assertEquals("Athena can't use its storage", notifier.sent.single().title)
        } finally {
            release.countDown()
        }
    }

    @Test
    fun `housekeeping runs once an hour and one bad job doesn't stop the rest`() = runBlocking<Unit> {
        val runs = AtomicInteger()
        watchdog = newWatchdog(
            hourly = listOf(
                NamedJob("throws") { error("no") },
                NamedJob("cancels itself") { throw CancellationException("no") },
                NamedJob("counts") { runs.incrementAndGet() },
            ),
        )
        watchdog.housekeeping()
        watchdog.housekeeping()
        assertEquals(1, runs.get())
        clock.advance(59.seconds * 60)
        watchdog.housekeeping()
        assertEquals(1, runs.get())
        clock.advance(1.hours)
        watchdog.housekeeping()
        assertEquals(2, runs.get())
        clock.advance((-48).hours) // the clock was wrong and is set back: don't wait two days
        watchdog.housekeeping()
        assertEquals(3, runs.get())
    }

    @Test
    fun `a loop survives failures and ends when it is cancelled`() = runBlocking<Unit> {
        val runs = AtomicInteger()
        val fifth = CompletableDeferred<Unit>()
        val job = scope.launchLoop("test", { 1.milliseconds }) {
            when (runs.incrementAndGet()) {
                1 -> error("no")
                2 -> throw CancellationException("from inside")
                3 -> throw NoClassDefFoundError()
                4 -> Unit
                else -> {
                    fifth.complete(Unit)
                    awaitCancellation()
                }
            }
        }
        withTimeout(5.seconds) {
            fifth.await()
            job.cancelAndJoin()
        }
        assertEquals(5, runs.get())
    }
}
