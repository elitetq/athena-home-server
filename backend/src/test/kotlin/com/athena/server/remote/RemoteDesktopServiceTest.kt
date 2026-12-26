package com.athena.server.remote

import com.athena.server.config.RemoteConfig
import com.athena.server.config.UnitRef
import com.athena.server.killswitch.UnitState
import com.athena.server.models.Actor
import com.athena.server.models.ClientContext
import com.athena.server.models.Ingress
import com.athena.server.models.Place
import com.athena.server.models.UserPrincipal
import com.athena.server.plugins.ApiException
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.repository.insert
import com.athena.server.repository.query
import com.athena.server.services.AlertLevel
import com.athena.server.services.AuditLog
import com.athena.server.services.AuditType
import com.athena.server.services.KillSwitchStatus
import com.athena.server.services.LockdownService
import com.athena.server.services.Notification
import com.athena.server.services.Notifier
import com.athena.server.services.PcPowerState
import com.athena.server.services.ServiceControl
import com.athena.server.testing.FakeServiceControl
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAlerts
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.net.URI
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

class RemoteDesktopServiceTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val audit = RecordingAudit()
    private val alerts = RecordingAlerts()
    private val control = FakeServiceControl()
    private val pc = FakePc(clock)
    private val kill = FakeKillSwitch()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val lockdown = LockdownService(SettingsRepository(db, clock), audit, RecordingNotifier())

    private class FakeKillSwitch : KillSwitchStatus {
        override var engaged = false
        override val tunnelStillUp = false
    }

    private fun service(
        config: RemoteConfig = READY,
        notifier: Notifier = RecordingNotifier(),
        control: ServiceControl = this.control,
        audit: AuditLog = this.audit,
        access: Boolean = true,
        answers: Boolean = access,
    ) = RemoteDesktopService(config, FakeStreamAccess(access, answers), db, clock, control, pc, lockdown, kill, notifier, audit, alerts, scope)

    init {
        runBlocking {
            db.read { c ->
                c.insert(
                    "INSERT INTO users(id, username, display_name, password_hash, master_wrap, webauthn_handle, created_at, password_changed_at) " +
                        "VALUES (1, 'owner', 'Owner', '', '', ?, 0, 0)", ByteArray(32),
                )
            }
            lockdown.turnOffVerified(Actor.SYSTEM)
        }
    }

    @AfterTest
    fun close() {
        scope.cancel()
        db.close()
    }

    private fun user(elevated: Boolean = true) =
        UserPrincipal(1, "owner", "Owner", "session-1", "csrf", if (elevated) clock.millis() + 300_000 else 0, Ingress.PRIVATE)

    private suspend fun rows(): List<Pair<Long?, String?>> = db.read { c ->
        c.query("SELECT ended_at, end_reason FROM remote_sessions ORDER BY id") { rs -> rs.getLong(1).takeIf { !rs.wasNull() } to rs.getString(2) }
    }

    private suspend fun refused(service: RemoteDesktopService, user: UserPrincipal = user()): String =
        assertFailsWith<ApiException> { service.launch(user, CLIENT) }.code

    @Test
    fun `a launch tells the phone, opens the tunnel and returns the address`(): Unit = runBlocking {
        val startsWhenTold = mutableListOf<Int>()
        val notifier = object : Notifier {
            override val configured = true
            override fun send(notification: Notification) = Unit
            override suspend fun sendAndConfirm(notification: Notification): Boolean {
                startsWhenTold += control.calls.size
                return true
            }
        }
        val remote = service(notifier = notifier)
        val launched = remote.launch(user(), CLIENT)
        assertEquals("https://stream.example.com/", launched.url)
        assertEquals(listOf(0), startsWhenTold, "the phone comes before systemd")
        assertTrue(UNIT in control.active)
        assertNotNull(remote.open())
        assertEquals(listOf<Pair<Long?, String?>>(null to null), rows())
        assertTrue(AuditType.REMOTE_LAUNCH in audit.types())
        assertFalse(audit.entries.any { e -> e.detail.values.any { "stream.example.com" in it } })
    }

    @Test
    fun `nothing opens unless the phone accepted the alert`(): Unit = runBlocking {
        pc.set(state = PcPowerState.ASLEEP)
        val remote = service(notifier = RecordingNotifier(confirm = false))
        assertEquals("unavailable", refused(remote))
        assertFalse(control.calls.any { it.startsWith("start") })
        assertEquals(0, pc.wakes)
        assertNull(remote.open())
        assertEquals(emptyList(), rows())
    }

    @Test
    fun `every gate closes the launch by itself and gives its reason`(): Unit = runBlocking {
        val cases = mapOf(
            "enabled" to service(READY.copy(enabled = false)),
            "checklist" to service(READY.copy(checklistAck = "yes")),
            "https" to service(READY.copy(streamUrl = URI("http://stream.example.com/"))),
            "closable" to service(READY.copy(streamTunnel = null)),
            "access" to service(access = false),
            "phone" to service(notifier = RecordingNotifier(configured = false)),
        )
        cases.forEach { (id, remote) ->
            val failed = remote.gates(user()).filter { !it.ok }
            assertEquals(listOf(id), failed.map { it.id })
            assertTrue(failed.single().reason!!.isNotBlank())
            assertEquals("remote_not_ready", refused(remote), id)
        }
        assertEquals("https", service(READY.copy(streamUrl = null)).gates(user()).single { !it.ok }.id)
        assertEquals("step_up_required", refused(service(), user(elevated = false)))
        kill.engaged = true
        assertEquals(listOf("kill_switch"), service().gates(user()).filter { !it.ok }.map { it.id })
        assertEquals("remote_not_ready", refused(service()))
        kill.engaged = false
        lockdown.turnOn(Actor.SYSTEM, "test")
        assertEquals("lockdown", refused(service()))
        assertTrue(control.calls.none { it.startsWith("start") })
    }

    @Test
    fun `a stream unit in the settings needs Access even if the Cloudflare flag was forgotten`(): Unit = runBlocking {
        val remote = service(READY.copy(streamViaCloudflare = false), access = false)
        assertEquals(listOf("access"), remote.gates(user()).filter { !it.ok }.map { it.id })
    }

    @Test
    fun `an address on the tailnet needs no tunnel`(): Unit = runBlocking {
        val remote = service(READY.copy(streamUrl = URI("https://pc.tail1234.ts.net/"), streamViaCloudflare = false, streamTunnel = null), access = false)
        assertEquals("https://pc.tail1234.ts.net/", remote.launch(user(), CLIENT).url)
        assertTrue(control.calls.isEmpty())
        assertEquals(UnitState.NOT_SET_UP, remote.stop(ACTOR))
        assertEquals("stopped", rows().single().second)
    }

    @Test
    fun `any step that fails leaves the tunnel closed`(): Unit = runBlocking {
        val wontStart = object : ServiceControl by control {
            override suspend fun start(unit: String): Boolean {
                control.start(unit)
                return false
            }
        }
        assertEquals("unavailable", refused(service(control = wontStart)))
        assertTrue(control.active.isEmpty())
        assertEquals("launch_failed", rows().last().second)

        val brokenAudit = object : AuditLog {
            override suspend fun record(type: AuditType, actor: Actor, detail: Map<String, String>) = throw java.sql.SQLException("disk full")
        }
        assertFailsWith<java.sql.SQLException> { service(audit = brokenAudit).launch(user(), CLIENT) }
        assertTrue(control.active.isEmpty())

        pc.set(state = PcPowerState.ASLEEP)
        pc.wakeFails = true
        assertFailsWith<java.io.IOException> { service().launch(user(), CLIENT) }
        assertTrue(control.active.isEmpty())
        assertTrue(rows().all { it.first != null })
    }

    @Test
    fun `a launch that is cut off is closed again`(): Unit = runBlocking {
        val opened = CompletableDeferred<Unit>()
        val hangs = object : AuditLog {
            override suspend fun record(type: AuditType, actor: Actor, detail: Map<String, String>) {
                opened.complete(Unit)
                awaitCancellation()
            }
        }
        val remote = service(audit = hangs)
        val request = launch(Dispatchers.Default) { remote.launch(user(), CLIENT) }
        opened.await()
        assertTrue(UNIT in control.active)
        request.cancelAndJoin()
        assertFalse(UNIT in control.active)
        assertNull(remote.open())
    }

    @Test
    fun `a stop or Lockdown during a launch wins`(): Unit = runBlocking {
        for (interrupt in listOf<suspend (RemoteDesktopService) -> Unit>({ it.stop(ACTOR) }, { lockdown.turnOn(Actor.SYSTEM, "test") })) {
            lockdown.turnOffVerified(Actor.SYSTEM)
            val asked = CompletableDeferred<Unit>()
            val answer = CompletableDeferred<Boolean>()
            val slowPhone = object : Notifier {
                override val configured = true
                override fun send(notification: Notification) = Unit
                override suspend fun sendAndConfirm(notification: Notification): Boolean {
                    asked.complete(Unit)
                    return answer.await()
                }
            }
            val remote = service(notifier = slowPhone)
            val launch = scope.async { runCatching { remote.launch(user(), CLIENT) } }
            asked.await()
            assertEquals("remote_busy", refused(remote))
            interrupt(remote)
            answer.complete(true)
            assertTrue(launch.await().isFailure)
            assertTrue(control.active.isEmpty())
            assertNull(remote.open())
        }
    }

    @Test
    fun `lockdown, the kill switch and stop close an open launch`(): Unit = runBlocking {
        val remote = service()
        remote.launch(user(), CLIENT)
        lockdown.turnOn(Actor.SYSTEM, "button")
        assertTrue(control.active.isEmpty())
        assertNull(remote.open())
        assertEquals("lockdown", rows().last().second)

        lockdown.turnOffVerified(Actor.SYSTEM)
        remote.launch(user(), CLIENT)
        kill.engaged = true
        lockdown.turnOn(Actor.SYSTEM, "kill switch") // What the kill switch does.
        assertEquals("kill_switch", rows().last().second)
        assertTrue(control.active.isEmpty())

        kill.engaged = false
        lockdown.turnOffVerified(Actor.SYSTEM)
        remote.launch(user(), CLIENT)
        kill.engaged = true // Its Lockdown step failed, so no hook ran.
        remote.tick()
        assertTrue(control.active.isEmpty())

        kill.engaged = false
        remote.launch(user(), CLIENT)
        assertEquals(UnitState.STOPPED, remote.stop(ACTOR))
        assertEquals("stopped", rows().last().second)
        assertEquals(ACTOR, audit.entries.last { it.type == AuditType.REMOTE_STOP }.actor)
    }

    @Test
    fun `the tunnel closes after ten minutes without a stream`(): Unit = runBlocking {
        val remote = service()
        remote.launch(user(), CLIENT)
        pc.set(streaming = true)
        repeat(30) {
            clock.advance(1.minutes)
            pc.touch()
            remote.tick()
        }
        assertTrue(UNIT in control.active, "a running stream keeps it open")
        pc.set(streaming = false)
        clock.advance(9.minutes)
        pc.touch()
        remote.tick()
        assertTrue(UNIT in control.active)
        clock.advance(1.minutes)
        remote.tick()
        assertFalse(UNIT in control.active)
        assertEquals("idle", rows().last().second)
    }

    @Test
    fun `a launch ends after four hours, whatever the PC says and whatever the clock does`(): Unit = runBlocking {
        val remote = service()
        remote.launch(user(), CLIENT)
        pc.set(streaming = true)
        repeat(23) {
            clock.advance(10.minutes)
            pc.touch()
            remote.tick()
        }
        clock.advance((-60).minutes)
        pc.touch()
        remote.tick()
        assertTrue(UNIT in control.active)
        assertEquals(clock.millis() + 10.minutes.inWholeMilliseconds, remote.open()?.closesAt)
        clock.advance(10.minutes)
        pc.touch()
        remote.tick()
        assertFalse(UNIT in control.active)
        assertEquals("time_limit", rows().last().second)
    }

    @Test
    fun `not knowing whether a stream runs does not keep the tunnel open`(): Unit = runBlocking {
        val remote = service()
        remote.launch(user(), CLIENT)
        pc.set(streaming = null)
        clock.advance(10.minutes)
        pc.touch()
        remote.tick()
        assertFalse(UNIT in control.active)

        // An old reading is not knowledge either: the poller may have died while a stream ran.
        remote.launch(user(), CLIENT)
        pc.set(streaming = true)
        clock.advance(11.minutes)
        remote.tick()
        assertFalse(UNIT in control.active)
    }

    @Test
    fun `a clock set back does not hold the tunnel open for longer`(): Unit = runBlocking {
        val remote = service()
        remote.launch(user(), CLIENT)
        clock.advance((-600).minutes)
        remote.tick()
        clock.advance(10.minutes)
        remote.tick()
        assertFalse(UNIT in control.active)
    }

    @Test
    fun `start-up closes what an earlier run left open`(): Unit = runBlocking {
        service().launch(user(), CLIENT)
        assertTrue(UNIT in control.active)
        val restarted = service()
        restarted.tick()
        assertFalse(UNIT in control.active)
        assertEquals("restart", rows().single().second)
        assertEquals(UnitState.STOPPED, restarted.tunnelState)
    }

    @Test
    fun `a tunnel opened by hand is closed and audited`(): Unit = runBlocking {
        val remote = service()
        remote.tick()
        control.active += UNIT
        repeat(3) { remote.tick() }
        assertFalse(UNIT in control.active)
        assertEquals("open without a launch", audit.entries.single { it.type == AuditType.REMOTE_STOP }.detail["reason"])
    }

    @Test
    fun `a tunnel that will not close raises one alert and is retried`(): Unit = runBlocking {
        val remote = service()
        remote.launch(user(), CLIENT)
        control.failStop = true
        assertEquals(UnitState.RUNNING, remote.stop(ACTOR))
        repeat(5) { remote.tick() }
        assertEquals(1, alerts.raised.count { it.rule == "stream_tunnel_open" && it.level == AlertLevel.CRIT })
        assertTrue(control.calls.count { it == "stop $UNIT" } >= 5)
        control.failStop = false
        remote.tick()
        assertFalse(UNIT in control.active)
        assertEquals(UnitState.STOPPED, remote.tunnelState)
    }

    @Test
    fun `a stream without a launch is a critical alert and one after a launch is a message`(): Unit = runBlocking {
        val notifier = RecordingNotifier()
        val remote = service(notifier = notifier)
        remote.tick()
        pc.set(streaming = true)
        remote.tick()
        assertEquals(listOf("stream_without_launch"), alerts.raised.map { it.rule })
        assertEquals(AlertLevel.CRIT, alerts.raised.single().level)
        assertEquals("false", audit.entries.single { it.type == AuditType.REMOTE_STREAM_SEEN }.detail["launched"])

        pc.set(streaming = false)
        remote.tick()
        remote.launch(user(), CLIENT)
        clock.advance(1.minutes)
        pc.set(streaming = true)
        remote.tick()
        assertEquals(1, alerts.raised.size)
        assertTrue(notifier.sent.any { it.title == "Remote desktop stream started" })
    }

    @Test
    fun `a stream without a launch raises its alert even if it can't be audited`(): Unit = runBlocking {
        val broken = object : AuditLog {
            override suspend fun record(type: AuditType, actor: Actor, detail: Map<String, String>) = throw java.sql.SQLException("disk full")
        }
        val remote = service(audit = broken)
        pc.set(streaming = true)
        remote.tick()
        assertEquals(listOf("stream_without_launch"), alerts.raised.map { it.rule })
    }

    @Test
    fun `launching again ends the earlier record and keeps the tunnel open`(): Unit = runBlocking {
        val remote = service()
        remote.launch(user(), CLIENT)
        clock.advance(1.minutes)
        remote.launch(user(), CLIENT)
        assertEquals(listOf("relaunched", null), rows().map { it.second })
        assertTrue(UNIT in control.active)
    }

    @Test
    fun `a stream long after the launch is not covered by it`(): Unit = runBlocking {
        val remote = service()
        remote.launch(user(), CLIENT)
        clock.advance(4.minutes)
        pc.set(streaming = true)
        remote.tick()
        assertEquals(listOf("stream_without_launch"), alerts.raised.map { it.rule })
    }

    @Test
    fun `the time a launch gets starts when the PC it woke is up`(): Unit = runBlocking {
        pc.set(state = PcPowerState.ASLEEP)
        val remote = service()
        assertTrue(remote.launch(user(), CLIENT).pcWaking)
        assertEquals(1, pc.wakes)
        clock.advance(3.minutes)
        pc.set(state = PcPowerState.AWAKE)
        clock.advance(30.seconds)
        pc.set(streaming = true)
        remote.tick()
        assertTrue(alerts.raised.isEmpty())
    }

    @Test
    fun `a missed reading in the middle of a stream is not a new stream`(): Unit = runBlocking {
        val remote = service()
        pc.set(streaming = true)
        remote.tick()
        pc.set(streaming = null)
        remote.tick()
        pc.set(streaming = true)
        remote.tick()
        assertEquals(1, audit.types().count { it == AuditType.REMOTE_STREAM_SEEN })
    }

    @Test
    fun `flickering answers from the network can't flood the phone or the audit log`(): Unit = runBlocking {
        val remote = service()
        repeat(200) {
            pc.set(streaming = it % 2 == 0)
            remote.tick()
        }
        assertTrue(audit.types().count { it == AuditType.REMOTE_STREAM_SEEN } <= 20)
        assertEquals(1, alerts.raised.map { it.subject }.toSet().size, "the same alert, which the sink raises once")
    }

    private companion object {
        const val UNIT = "cloudflared-stream.service"
        val READY = RemoteConfig(true, "25", URI("https://stream.example.com/"), true, UnitRef(UNIT), 10)
        val CLIENT = ClientContext("100.100.1.2", Ingress.PRIVATE, Place.TAILNET, "test")
        val ACTOR = Actor(1, "session-1", "100.100.1.2", Ingress.PRIVATE)
    }
}
