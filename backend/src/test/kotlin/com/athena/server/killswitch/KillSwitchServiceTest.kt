package com.athena.server.killswitch

import com.athena.server.config.UnitRef
import com.athena.server.models.Actor
import com.athena.server.models.Ingress
import com.athena.server.plugins.ApiException
import com.athena.server.repository.Database
import com.athena.server.repository.SettingKeys
import com.athena.server.repository.SettingsRepository
import com.athena.server.repository.queryOne
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.KillSwitchFlag
import com.athena.server.services.LockdownService
import com.athena.server.services.Priority
import com.athena.server.services.ServiceControl
import com.athena.server.services.SessionRevoker
import com.athena.server.services.VaultKeyHolder
import com.athena.server.testing.FakeServiceControl
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.io.path.exists
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

class KillSwitchServiceTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val dir: Path = Files.createTempDirectory("athena-kill")
    private val marker: Path = dir.resolve("killswitch")
    private val audit = RecordingAudit()
    private val notifier = RecordingNotifier()
    private val control = FakeServiceControl(setOf(TUNNEL, STREAM))
    private val vault = VaultKeyHolder().apply { put(1, ByteArray(32) { 7 }) }
    private val sessions = FakeRevoker()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /** One process: its own settings cache, flag and service over the shared database and marker file. */
    private inner class Process(
        control: ServiceControl = this@KillSwitchServiceTest.control,
        sessions: SessionRevoker = this@KillSwitchServiceTest.sessions,
        audit: AuditLog = this@KillSwitchServiceTest.audit,
        vault: VaultKeyHolder = this@KillSwitchServiceTest.vault,
        unitWait: Duration = 2.seconds,
    ) {
        val settings = SettingsRepository(db, clock)
        val flag = KillSwitchFlag(settings, marker)
        val lockdown = LockdownService(settings, audit, notifier)
        val service = KillSwitchService(
            flag, marker, settings, UnitRef(TUNNEL), UnitRef(STREAM), control, lockdown, sessions, vault, audit, notifier, scope, unitWait,
        )
    }

    private class FakeRevoker : SessionRevoker {
        val calls = AtomicInteger()
        var broken = false
        override suspend fun revokeAllOnIngress(ingress: Ingress, reason: String): Int {
            check(ingress == Ingress.TUNNEL)
            if (broken) throw java.sql.SQLException("disk full")
            calls.incrementAndGet()
            return 1
        }
        override suspend fun revokeAllForUser(userId: Long, exceptPublicId: String?, reason: String): Int = error("not used")
    }

    @AfterTest
    fun close() {
        scope.cancel()
        db.close()
        dir.toFile().deleteRecursively()
    }

    private suspend fun KillSwitchService.releaseNow(actor: Actor) = release(actor, presses())

    private suspend fun unlock(p: Process) = p.lockdown.turnOffVerified(Actor.SYSTEM)

    private suspend fun row(): String? = SettingsRepository(db, clock).get(SettingKeys.KILL_SWITCH)

    @Test
    fun `engaging closes everything and says so`(): Unit = runBlocking {
        val server = Process()
        unlock(server)
        val result = server.service.engage(OWNER, "button")

        assertEquals(UnitState.STOPPED, result.tunnel)
        assertEquals(UnitState.STOPPED, result.stream)
        assertTrue(result.lockdown)
        assertEquals(emptyList(), result.problems)
        assertTrue(server.flag.engaged)
        assertTrue(marker.exists())
        assertEquals("true", row())
        assertTrue(server.lockdown.isOn())
        assertFalse(vault.isUnlocked(1))
        assertEquals(1, sessions.calls.get())
        assertFalse(server.service.tunnelStillUp)
        assertEquals(OWNER, audit.entries.single { it.type == AuditType.KILL_SWITCH_ON }.actor)
        assertTrue(notifier.sent.any { it.title == "The kill switch is on" && it.priority == Priority.URGENT })
    }

    @Test
    fun `the listener is closed before systemd is asked`(): Unit = runBlocking {
        lateinit var server: Process
        val engagedAtStop = mutableListOf<Boolean>()
        val spy = object : ServiceControl by control {
            override suspend fun stop(unit: String): Boolean {
                synchronized(engagedAtStop) { engagedAtStop += server.flag.engaged }
                return control.stop(unit)
            }
        }
        server = Process(control = spy)
        server.service.engage(OWNER, "button")
        assertEquals(listOf(true, true), engagedAtStop)
    }

    @Test
    fun `every step runs even when the others fail`(): Unit = runBlocking {
        val brokenAudit = object : AuditLog {
            override suspend fun record(type: AuditType, actor: Actor, detail: Map<String, String>) = throw java.sql.SQLException("disk full")
        }
        val brokenControl = object : ServiceControl by control {
            override suspend fun stop(unit: String): Boolean = throw IllegalStateException("no systemd")
        }
        sessions.broken = true
        readOnly(dir)
        val server = Process(control = brokenControl, audit = brokenAudit)
        server.settings.put(SettingKeys.LOCKDOWN, "false")

        val result = server.service.engage(OWNER, "button")

        assertTrue(server.flag.engaged)
        assertFalse(marker.exists())
        assertEquals("true", row(), "the database is still tried after the file failed")
        assertFalse(vault.isUnlocked(1))
        assertTrue(server.lockdown.isOn())
        assertEquals(UnitState.RUNNING, result.tunnel)
        assertEquals(UnitState.RUNNING, result.stream)
        assertTrue(server.service.tunnelStillUp)
        assertTrue(result.problems.any { "remote desktop tunnel is still running" in it })
        assertTrue(result.problems.any { "couldn't be signed out" in it })
        assertTrue(result.lockdown, "it is on, even though it couldn't be audited")
        assertTrue(result.problems.any { "may not last through a restart" in it })
        assertTrue(notifier.sent.any { it.title == "A tunnel is still running" })
    }

    @Test
    fun `a stuck systemctl delays nothing else and is reported as still running`(): Unit = runBlocking {
        val gate = CompletableDeferred<Unit>()
        val slow = object : ServiceControl by control {
            override suspend fun stop(unit: String): Boolean {
                gate.await()
                return control.stop(unit)
            }
        }
        val server = Process(control = slow, unitWait = 50.milliseconds)
        unlock(server)
        val result = withTimeout(5.seconds) { server.service.engage(OWNER, "button") }
        assertEquals(UnitState.RUNNING, result.tunnel)
        assertFalse(vault.isUnlocked(1))
        assertTrue(server.lockdown.isOn())
        assertTrue(server.service.tunnelStillUp)

        // The stop itself was never given up, and the watch loop notices when it worked.
        gate.complete(Unit)
        server.service.holdUnitsDown()
        assertFalse(server.service.tunnelStillUp)
        assertTrue(control.active.isEmpty())
    }

    @Test
    fun `it finishes when the request that asked for it is cut off`(): Unit = runBlocking {
        val gate = CompletableDeferred<Unit>()
        val started = CompletableDeferred<Unit>()
        val slowRevoker = object : SessionRevoker by sessions {
            override suspend fun revokeAllOnIngress(ingress: Ingress, reason: String): Int {
                started.complete(Unit)
                gate.await()
                return sessions.revokeAllOnIngress(ingress, reason)
            }
        }
        val server = Process(sessions = slowRevoker)
        unlock(server)
        val request = launch(Dispatchers.Default) { server.service.engage(OWNER, "button") }
        started.await()
        val cut = launch { request.cancelAndJoin() }
        gate.complete(Unit)
        cut.join()
        assertFalse(vault.isUnlocked(1), "the steps after the cut still ran")
        assertTrue(control.active.isEmpty())
        assertTrue(AuditType.KILL_SWITCH_ON in audit.types())
    }

    @Test
    fun `presses at the same moment share one run`(): Unit = runBlocking {
        val gate = CompletableDeferred<Unit>()
        val slow = object : ServiceControl by control {
            override suspend fun stop(unit: String): Boolean {
                gate.await()
                return control.stop(unit)
            }
        }
        val server = Process(control = slow)
        val presses = List(20) { launch(Dispatchers.Default) { server.service.engage(OWNER, "button") } }
        delay(50)
        gate.complete(Unit)
        presses.forEach { it.join() }
        assertEquals(1, audit.types().count { it == AuditType.KILL_SWITCH_ON })
        assertEquals(2, control.calls.count { it.startsWith("stop") }, "one stop for each unit")
    }

    @Test
    fun `a unit that comes back is stopped again while engaged and left alone after release`(): Unit = runBlocking {
        val server = Process()
        server.service.engage(OWNER, "button")
        control.active += TUNNEL
        server.service.holdUnitsDown()
        assertFalse(TUNNEL in control.active)

        server.service.releaseNow(OWNER)
        server.service.holdUnitsDown()
        assertTrue(TUNNEL in control.active)
    }

    @Test
    fun `the server does its part when the CLI engages`(): Unit = runBlocking {
        val server = Process()
        unlock(server)
        server.service.sync()
        val cli = Process(vault = VaultKeyHolder())
        cli.service.engage(Actor.SYSTEM, "athena-admin")
        assertFalse(server.flag.engaged)
        assertFalse(server.lockdown.isOn(), "the server's settings cache can't see the other process")
        assertTrue(vault.isUnlocked(1))

        server.service.sync()
        assertTrue(server.flag.engaged)
        assertFalse(vault.isUnlocked(1))
        assertTrue(server.lockdown.isOn())
    }

    @Test
    fun `the marker file alone engages it`(): Unit = runBlocking {
        val server = Process()
        server.service.sync()
        Files.createFile(marker)
        server.service.sync()
        assertTrue(server.flag.engaged)
        assertTrue(control.active.isEmpty())
        server.service.sync()
        assertEquals("true", row())
        assertEquals(1, audit.types().count { it == AuditType.KILL_SWITCH_ON })
    }

    @Test
    fun `the server notices when the CLI releases it`(): Unit = runBlocking {
        val server = Process()
        server.service.engage(OWNER, "button")
        val cli = Process().apply { flag.load() }
        cli.service.releaseNow(Actor.SYSTEM)
        assertTrue(server.flag.engaged)
        server.service.sync()
        assertFalse(server.flag.engaged)
        assertFalse(server.service.tunnelStillUp)
        assertEquals("false", row())
        assertTrue(server.lockdown.isOn(), "only the master password turns Lockdown off")
    }

    @Test
    fun `the tunnel the CLI just started again is not stopped before the server notices the release`(): Unit = runBlocking {
        val server = Process()
        server.service.engage(OWNER, "button")
        val cli = Process()
        cli.flag.load()
        cli.service.releaseNow(OWNER)
        assertTrue(server.flag.engaged && TUNNEL in control.active)
        server.service.holdUnitsDown()
        assertTrue(TUNNEL in control.active)
    }

    @Test
    fun `a press right after a release elsewhere counts`(): Unit = runBlocking {
        val server = Process()
        server.service.engage(OWNER, "button")
        val cli = Process()
        cli.flag.load()
        cli.service.releaseNow(OWNER)
        server.service.engage(OWNER, "button")
        assertTrue(marker.exists())
        repeat(3) { server.service.sync() }
        assertTrue(server.flag.engaged)
        assertFalse(TUNNEL in control.active)
    }

    @Test
    fun `a press during a release wins`(): Unit = runBlocking {
        val gate = AtomicReference<CompletableDeferred<Unit>?>()
        val checking = CompletableDeferred<Unit>()
        val slow = object : ServiceControl by control {
            override suspend fun isActive(unit: String): Boolean? {
                gate.getAndSet(null)?.let { checking.complete(Unit); it.await() }
                return control.isActive(unit)
            }
        }
        val server = Process(control = slow)
        server.service.engage(OWNER, "button")
        // The watch loop is busy, so the release waits. The press comes while the switch is still on.
        val goOn = CompletableDeferred<Unit>().also(gate::set)
        val watch = launch(Dispatchers.Default) { server.service.holdUnitsDown() }
        withTimeout(5.seconds) { checking.await() }
        val release = async(Dispatchers.Default) { runCatching { server.service.releaseNow(OWNER) } }
        delay(20.milliseconds)
        val press = launch(Dispatchers.Default) { server.service.engage(OWNER, "button") }
        until { server.flag.pressed == 2L }
        val opened = AtomicBoolean()
        val look = launch(Dispatchers.Default) { while (isActive) if (!server.flag.engaged) opened.set(true) }
        goOn.complete(Unit)
        withTimeout(5.seconds) { listOf(watch, release, press).forEach { it.join() } }
        look.cancel()
        assertEquals("pressed_again", (release.await().exceptionOrNull() as? ApiException)?.code)
        assertFalse(opened.get(), "it never opened after the press")
        assertFalse(control.calls.any { it == "start $TUNNEL" }, "${control.calls}")
        assertTrue(server.flag.engaged)
        assertTrue(marker.exists())
        assertFalse(TUNNEL in control.active)
    }

    @Test
    fun `a press at the last moment of a release still wins, and is in the log after it`(): Unit = runBlocking {
        var server: Process? = null
        var press: kotlinx.coroutines.Job? = null
        val pressing = object : AuditLog by audit {
            override suspend fun record(type: AuditType, actor: Actor, detail: Map<String, String>) {
                audit.record(type, actor, detail)
                if (type != AuditType.KILL_SWITCH_OFF || press != null) return
                press = scope.launch { server!!.service.engage(OWNER, "button") }
                until { server!!.flag.pressed == 2L }
            }
        }
        server = Process(audit = pressing)
        server.service.engage(OWNER, "button")
        assertEquals("pressed_again", assertFailsWith<ApiException> { server.service.releaseNow(OWNER) }.code)
        withTimeout(5.seconds) { press!!.join() }
        assertTrue(server.flag.engaged && marker.exists())
        assertEquals("true", row())
        assertEquals(listOf(AuditType.KILL_SWITCH_ON, AuditType.KILL_SWITCH_OFF, AuditType.KILL_SWITCH_ON), onAndOff())
    }

    private fun onAndOff() = audit.types().filter { it == AuditType.KILL_SWITCH_ON || it == AuditType.KILL_SWITCH_OFF }

    @Test
    fun `a press on the server while athena-admin releases it wins, and is in the log`(): Unit = runBlocking {
        val server = Process()
        server.service.engage(OWNER, "button")
        server.service.sync()
        val pressing = object : AuditLog by audit {
            override suspend fun record(type: AuditType, actor: Actor, detail: Map<String, String>) {
                audit.record(type, actor, detail)
                if (type == AuditType.KILL_SWITCH_OFF) assertEquals(emptyList(), server.service.engage(OWNER, "button").problems)
            }
        }
        val cli = Process(audit = pressing).apply { flag.load() }
        assertEquals("pressed_again", assertFailsWith<ApiException> { cli.service.releaseNow(Actor.SYSTEM) }.code)
        repeat(3) { server.service.sync() }
        assertTrue(server.flag.engaged && marker.exists())
        assertEquals("true", row())
        assertFalse(control.calls.any { it == "start $TUNNEL" }, "${control.calls}")
        assertEquals(listOf(AuditType.KILL_SWITCH_ON, AuditType.KILL_SWITCH_OFF, AuditType.KILL_SWITCH_ON), onAndOff())
    }

    @Test
    fun `clearing notices a press from any process, however it was saved`(): Unit = runBlocking {
        val here = Process().flag
        val elsewhere = Process().flag
        here.saveFile()
        assertFalse(here.saveRow())
        val before = here.presses()

        assertTrue(elsewhere.saveRow())
        assertFalse(here.clear(before))
        assertEquals("true", row())
        assertTrue(marker.exists())

        // `athena-admin kill` without a database can only touch the file.
        val again = here.presses()
        Files.setLastModifiedTime(marker, java.nio.file.attribute.FileTime.fromMillis(12_345))
        assertFalse(here.clear(again))
        assertTrue(marker.exists())

        assertTrue(here.clear(here.presses()))
        assertFalse(marker.exists())
        assertEquals("false", row())
    }

    @Test
    fun `a press on its way to the SD card isn't taken for a release elsewhere`(): Unit = runBlocking {
        val server = Process()
        server.service.engage(OWNER, "button")
        Process().apply { flag.load() }.service.releaseNow(Actor.SYSTEM)
        server.flag.press()
        server.service.sync()
        assertTrue(server.flag.engaged)
    }

    @Test
    fun `a switch that only the file remembers can be released`(): Unit = runBlocking {
        Files.createFile(marker)
        val cli = Process().apply { flag.load() }
        assertEquals(UnitState.RUNNING, cli.service.releaseNow(Actor.SYSTEM).tunnel)
        assertFalse(cli.flag.engaged || marker.exists())
    }

    @Test
    fun `a press after a release elsewhere stays on although it can't be saved, and is announced`(): Unit = runBlocking {
        val server = Process()
        server.service.engage(OWNER, "button")
        server.service.sync()
        Process().apply { flag.load() }.service.releaseNow(Actor.SYSTEM)
        notifier.sent.clear()
        readOnly(dir)
        db.read { c -> c.createStatement().use { it.execute("CREATE TRIGGER full BEFORE UPDATE ON settings BEGIN SELECT RAISE(ABORT, 'disk full'); END") } }
        val result = server.service.engage(OWNER, "button")
        assertTrue(result.problems.any { "couldn't be saved" in it }, "${result.problems}")
        assertTrue(notifier.sent.any { it.title == "The kill switch is on" })
        repeat(3) { server.service.sync() }
        assertTrue(server.flag.engaged)

        writable(dir)
        db.read { c -> c.createStatement().use { it.execute("DROP TRIGGER full") } }
        server.service.sync()
        assertEquals("true", row())
        assertTrue(marker.exists())
    }

    @Test
    fun `after a release that failed the log says that it is still on`(): Unit = runBlocking {
        val server = Process()
        server.service.engage(OWNER, "button")
        readOnly(dir)
        assertFailsWith<ApiException> { server.service.releaseNow(OWNER) }
        writable(dir)
        assertEquals(listOf(AuditType.KILL_SWITCH_ON, AuditType.KILL_SWITCH_OFF, AuditType.KILL_SWITCH_ON), onAndOff())
        server.service.sync()
        assertEquals("true", row())
        server.service.releaseNow(OWNER)
        assertFalse(server.flag.engaged)
    }

    @Test
    fun `a press right after a release on the Pi is a new one`(): Unit = runBlocking {
        val server = Process()
        server.service.engage(OWNER, "button")
        Process().run {
            flag.load()
            service.releaseNow(Actor.SYSTEM)
        }
        notifier.sent.clear()
        // The running server hasn't noticed the release yet.
        assertTrue(server.flag.engaged)
        server.service.engage(OWNER, "button")
        assertEquals(AuditType.KILL_SWITCH_ON, audit.types().last { it == AuditType.KILL_SWITCH_ON || it == AuditType.KILL_SWITCH_OFF })
        assertTrue(notifier.sent.any { it.title == "The kill switch is on" })
        assertTrue(marker.exists())
        assertFalse(TUNNEL in control.active)
    }

    private suspend fun until(what: () -> Boolean) = withTimeout(5.seconds) { while (!what()) delay(1.milliseconds) }

    @Test
    fun `a switch that could not be saved is not mistaken for a release`(): Unit = runBlocking {
        val server = Process()
        unlock(server)
        server.service.sync()
        readOnly(dir)
        db.read { c -> c.createStatement().use { it.execute("ALTER TABLE settings RENAME TO settings_gone") } }
        val result = server.service.engage(OWNER, "button")
        assertTrue(result.problems.any { "couldn't be saved" in it })
        assertTrue(result.lockdown, "it works from memory until it can be saved")
        repeat(3) { server.service.sync() }
        assertTrue(server.flag.engaged)

        // Storage comes back: the loop saves it, and a missed Lockdown is made up for.
        writable(dir)
        db.read { c -> c.createStatement().use { it.execute("ALTER TABLE settings_gone RENAME TO settings") } }
        repeat(2) { server.service.sync() }
        server.lockdown.sync()
        assertTrue(marker.exists())
        assertEquals("true", row())
        assertTrue(Process().lockdown.isOn())
    }

    @Test
    fun `a hanging SD card holds up nothing that closes`(): Unit = runBlocking {
        val server = Process()
        unlock(server)
        server.service.sync()
        val hang = CountDownLatch(1)
        val stuck = launch(Dispatchers.Default) { db.read { hang.await() } }
        delay(50.milliseconds)
        // The watch loop is caught by it first, and holds its lock.
        val watch = launch(Dispatchers.Default) { server.service.sync() }
        delay(50.milliseconds)
        val press = async(Dispatchers.Default) { server.service.engage(OWNER, "button") }
        try {
            withTimeout(1.seconds) {
                while (!server.flag.engaged || vault.isUnlocked(1) || control.active.isNotEmpty()) delay(10.milliseconds)
            }
            val result = withTimeout(30.seconds) { press.await() }
            assertTrue(result.lockdown, "from memory")
            assertTrue(result.problems.any { "may not last through a restart" in it }, "${result.problems}")
            assertTrue(marker.exists(), "the file could be written, so it lasts through a restart")
            val refused = assertFailsWith<ApiException> { withTimeout(10.seconds) { server.service.releaseNow(OWNER) } }
            assertEquals(503, refused.status.value)
            assertTrue(server.flag.engaged)
        } finally {
            hang.countDown()
        }
        stuck.join()
        watch.join()
        repeat(3) { server.service.sync() }
        server.lockdown.sync()
        assertTrue(server.flag.engaged)
        assertEquals("true", row())
        assertTrue(Process().lockdown.isOn())
        assertTrue(sessions.calls.get() > 0)
    }

    @Test
    fun `noticing a release writes nothing, so it can't undo a new kill`(): Unit = runBlocking {
        val server = Process()
        server.service.engage(OWNER, "button")
        server.service.sync()
        Process().apply { flag.load() }.service.releaseNow(Actor.SYSTEM)
        val writtenAt = clock.millis()
        clock.advance(5.seconds)
        server.service.sync()
        assertFalse(server.flag.engaged)
        assertEquals(writtenAt, db.read { c -> c.queryOne("SELECT updated_at FROM settings WHERE key = ?", SettingKeys.KILL_SWITCH) { it.getLong(1) } })
    }

    @Test
    fun `one missing half is put back, but not at the first look`(): Unit = runBlocking {
        val server = Process()
        server.service.engage(OWNER, "button")
        server.service.sync()
        Files.delete(marker)
        server.service.sync()
        assertFalse(marker.exists(), "it could be a release that is under way")
        server.service.sync()
        assertTrue(marker.exists())
        assertTrue(server.flag.engaged)
    }

    @Test
    fun `a restart while engaged closes everything again without new alerts`(): Unit = runBlocking {
        Process().service.engage(OWNER, "button")
        val sent = notifier.sent.size
        control.active += TUNNEL
        vault.put(1, ByteArray(32))
        val restarted = Process().apply { flag.load() }
        assertTrue(restarted.flag.engaged)
        restarted.service.sync()
        assertTrue(control.active.isEmpty())
        assertFalse(vault.isUnlocked(1))
        assertEquals(sent, notifier.sent.size)
        assertEquals(1, audit.types().count { it == AuditType.KILL_SWITCH_ON })
    }

    @Test
    fun `releasing starts only Athena's tunnel, keeps Lockdown and drops the vault key`(): Unit = runBlocking {
        val server = Process()
        server.service.engage(OWNER, "button")
        val released = server.service.releaseNow(OWNER)
        assertEquals(UnitState.RUNNING, released.tunnel)
        assertEquals(setOf(TUNNEL), control.active.toSet())
        assertFalse(server.flag.engaged)
        assertFalse(marker.exists())
        assertEquals("false", row())
        assertTrue(server.lockdown.isOn())
        assertFalse(vault.isUnlocked(1))
        assertTrue(AuditType.KILL_SWITCH_OFF in audit.types())
    }

    @Test
    fun `it stays on when releasing fails`(): Unit = runBlocking {
        val server = Process()
        server.service.engage(OWNER, "button")
        readOnly(dir)
        assertFailsWith<ApiException> { server.service.releaseNow(OWNER) }
        assertTrue(server.flag.engaged)
        assertFalse(TUNNEL in control.active)

        writable(dir)
        sessions.broken = true
        assertFailsWith<java.sql.SQLException> { server.service.releaseNow(OWNER) }
        assertTrue(server.flag.engaged, "old sessions from the internet would have come back")
    }

    @Test
    fun `releasing a switch that is off starts nothing`(): Unit = runBlocking {
        control.active.clear()
        assertFailsWith<ApiException> { Process().service.releaseNow(OWNER) }
        assertTrue(control.active.isEmpty())
        assertTrue(AuditType.KILL_SWITCH_OFF !in audit.types())
    }

    private fun readOnly(path: Path) = Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("r-x------"))
    private fun writable(path: Path) = Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwx------"))

    private companion object {
        const val TUNNEL = "cloudflared-athena.service"
        const val STREAM = "cloudflared-stream.service"
        val OWNER = Actor(1, "session", "100.100.1.2", Ingress.PRIVATE)
    }
}
