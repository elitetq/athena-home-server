package com.athena.server.services

import com.athena.server.models.Actor
import com.athena.server.plugins.ApiException
import com.athena.server.repository.Database
import com.athena.server.repository.SettingsRepository
import com.athena.server.testing.MutableClock
import com.athena.server.testing.RecordingAudit
import com.athena.server.testing.RecordingNotifier
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

class LockdownServiceTest {
    private val clock = MutableClock()
    private val db = Database.inMemory()
    private val audit = RecordingAudit()
    private var wiped = 0

    /** One process: the server or athena-admin, each with its own settings cache. */
    private fun process() = LockdownService(SettingsRepository(db, clock), audit, RecordingNotifier())

    private suspend fun rename(from: String, to: String) =
        db.read { c -> c.createStatement().use { it.execute("ALTER TABLE $from RENAME TO $to") } }

    @Test
    fun `a Lockdown that can't be saved still wipes the memory, counts as on, and is saved later`(): Unit = runBlocking {
        val server = process()
        server.turnOffVerified(Actor.SYSTEM)
        server.onLock { wiped++ }
        rename("settings", "settings_gone")

        assertFailsWith<ApiException> { server.turnOn(Actor.SYSTEM, "button") }
        assertEquals(1, wiped)
        assertTrue(server.isOn())

        rename("settings_gone", "settings")
        server.sync()
        assertTrue(process().isOn(), "saved, so a restart keeps it")
    }

    @Test
    fun `a password check from before Lockdown was turned on can't turn it off`(): Unit = runBlocking {
        val server = process()
        val before = server.timesTurnedOn()
        server.turnOn(Actor.SYSTEM, "button")
        var kept = 0
        assertEquals("lockdown", assertFailsWith<ApiException> { server.turnOffVerified(Actor.SYSTEM, before) { kept++ } }.code)
        assertTrue(server.isOn())
        assertEquals(0, kept)
        server.turnOffVerified(Actor.SYSTEM, server.timesTurnedOn()) { kept++ }
        assertFalse(server.isOn())
        assertEquals(1, kept)
    }

    @Test
    fun `nor can it undo athena-admin lockdown, noticed by the server or not`(): Unit = runBlocking {
        val server = process()
        // On all the time, off until the server notices, and off until just before.
        for (step in 1..3) {
            if (step > 1) server.turnOffVerified(Actor.SYSTEM)
            val before = server.timesTurnedOn()
            process().turnOn(Actor.SYSTEM, "athena-admin")
            if (step == 3) server.sync()
            var kept = 0
            assertEquals("lockdown", assertFailsWith<ApiException> { server.turnOffVerified(Actor.SYSTEM, before) { kept++ } }.code)
            assertEquals(0, kept)
            server.sync()
            assertTrue(server.isOn() && process().isOn())
        }
    }

    @Test
    fun `a hanging SD card doesn't keep the memory from being wiped`(): Unit = runBlocking {
        val server = process()
        server.turnOffVerified(Actor.SYSTEM)
        server.onLock { wiped++ }
        val hang = CountDownLatch(1)
        launch(Dispatchers.Default) { db.read { hang.await() } }
        delay(50.milliseconds)
        val watch = launch(Dispatchers.Default) { server.sync() }
        delay(50.milliseconds)
        val press = launch(Dispatchers.Default) { server.turnOn(Actor.SYSTEM, "button") }
        try {
            withTimeout(2.seconds) { while (wiped == 0 || !server.isOn()) delay(10.milliseconds) }
            assertTrue(press.isActive, "it is still trying to save it")
        } finally {
            hang.countDown()
        }
        listOf(watch, press).forEach { it.join() }
        assertTrue(process().isOn())
        assertEquals(1, audit.types().count { it == AuditType.LOCKDOWN_ON })
    }

    @Test
    fun `the vault key is kept only when Lockdown is surely off`(): Unit = runBlocking {
        val server = process()
        assertTrue(server.isOn())
        var kept = 0
        rename("settings", "settings_gone")
        assertFails { server.turnOffVerified(Actor.SYSTEM) { kept++ } }
        assertEquals(0, kept)
        assertTrue(server.isOn())
        rename("settings_gone", "settings")
        server.turnOffVerified(Actor.SYSTEM) { kept++ }
        server.turnOffVerified(Actor.SYSTEM) { kept++ }
        assertEquals(2, kept, "also when it already was off, as after a restart")
    }

    @Test
    fun `turning Lockdown on and off at the same moment never leaves a key behind`(): Unit = runBlocking {
        val server = process()
        val key = AtomicBoolean()
        server.onLock { key.set(false) }
        repeat(300) {
            listOf(
                launch(Dispatchers.Default) { server.turnOffVerified(Actor.SYSTEM) { key.set(true) } },
                launch(Dispatchers.Default) { server.turnOn(Actor.SYSTEM, "button") },
            ).forEach { it.join() }
            assertEquals(!server.isOn(), key.get())
        }
    }

    @Test
    fun `a Lockdown turned on by athena-admin reaches the running server`(): Unit = runBlocking {
        val server = process()
        server.turnOffVerified(Actor.SYSTEM)
        server.onLock { wiped++ }
        assertFalse(server.isOn())

        process().turnOn(Actor.SYSTEM, "athena-admin")
        server.sync()
        assertTrue(server.isOn())
        assertEquals(1, wiped)
        server.sync()
        assertEquals(1, wiped, "only once")
    }
}
